//! Compile HTTP map variables and evaluate only values read by a request.
use crate::{ConfigError, Directive, ProxyHeaderValue, routing, static_config::error};
use http::StatusCode;
use pcre2::bytes::{Captures, Regex};
use std::collections::HashMap;

#[derive(Clone, Debug)]
enum Part {
    Variable(ProxyHeaderValue),
    Capture(usize),
}

type Expression = Vec<Part>;

/// HTTP map declarations shared by a configuration generation.
#[derive(Clone, Debug, Default)]
pub struct HttpMaps {
    names: HashMap<Vec<u8>, usize>,
    assignments: HashMap<Vec<u8>, usize>,
    tables: Vec<Lookup>,
}

#[derive(Clone, Debug)]
enum Lookup {
    Map(Box<Table>),
    Geo(crate::geo::Geo),
}

#[derive(Clone, Debug, Default)]
struct Table {
    volatile: bool,
    source: Expression,
    exact: HashMap<Vec<u8>, usize>,
    hosts: Option<routing::Names>,
    patterns: Vec<(Regex, usize)>,
    values: Vec<Expression>,
    default: Option<usize>,
}

fn identifier(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

pub(crate) fn fragments<'a>(
    node: &Directive,
    mut bytes: &'a [u8],
) -> Result<Vec<&'a [u8]>, ConfigError> {
    let mut parts = Vec::new();
    while !bytes.is_empty() {
        if parts.len() >= 128 {
            return Err(error(node, "use at most 128 fragments per expression"));
        }
        let end = if bytes.starts_with(b"${") {
            bytes
                .iter()
                .position(|b| *b == b'}')
                .ok_or_else(|| error(node, "close the braced variable name"))?
                + 1
        } else if bytes.starts_with(b"$") {
            1 + bytes[1..]
                .iter()
                .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
                .count()
        } else {
            bytes.iter().position(|b| *b == b'$').unwrap_or(bytes.len())
        };
        parts.push(&bytes[..end]);
        bytes = &bytes[end..];
    }
    Ok(parts)
}

impl HttpMaps {
    pub(crate) fn compile(nodes: &[Directive]) -> Result<Self, ConfigError> {
        let mut maps = Self::default();
        let mut sources = Vec::new();
        for node in nodes
            .iter()
            .filter(|n| matches!(n.name.value.as_slice(), b"map" | b"geo"))
        {
            let (source, dest) = match node.arguments.as_slice() {
                [source, dest] => (source.value.as_slice(), dest),
                [dest] if node.name.value == b"geo" => (b"$remote_addr".as_slice(), dest),
                _ => {
                    return Err(error(
                        node,
                        "use map SOURCE $variable or geo [$source] $variable with a table block",
                    ));
                }
            };
            let name = dest
                .value
                .strip_prefix(b"$")
                .filter(|v| identifier(v) && !v[0].is_ascii_digit())
                .ok_or_else(|| error(node, "use a named output variable for map or geo"))?
                .to_ascii_lowercase();
            if sources.len() >= 64
                || ProxyHeaderValue::compile(node, &dest.value.to_ascii_lowercase()).is_ok()
                || maps.names.insert(name, sources.len()).is_some()
            {
                return Err(error(
                    node,
                    "declare up to 64 distinct map and geo variables with unused names",
                ));
            }
            sources.push((node, source));
        }
        maps.collect_assignments(nodes)?;
        for (node, source) in sources {
            if node.name.value == b"geo" {
                if !source.strip_prefix(b"$").is_some_and(identifier) {
                    return Err(error(node, "use a single named source variable in geo"));
                }
                let geo = crate::geo::Geo::compile(node, maps.proxy_value(node, source)?)?;
                maps.tables.push(Lookup::Geo(geo));
                continue;
            }
            let mut table = Table {
                source: maps.expression(node, source, None)?,
                ..Table::default()
            };
            for row in node
                .children
                .as_ref()
                .ok_or_else(|| error(node, "provide a map block"))?
            {
                table.add(&maps, node, row).map_err(|e| e.at_row(row))?;
            }
            maps.tables.push(Lookup::Map(Box::new(table)));
        }
        Ok(maps)
    }

    fn collect_assignments(&mut self, nodes: &[Directive]) -> Result<(), ConfigError> {
        for node in nodes {
            match node.name.value.as_slice() {
                b"server" | b"location" | b"if" => {
                    if let Some(children) = &node.children {
                        self.collect_assignments(children)?;
                    }
                }
                b"set" => {
                    let Some(dest) = node.arguments.first() else {
                        return Err(error(node, "specify set $variable VALUE"));
                    };
                    let name = dest
                        .value
                        .strip_prefix(b"$")
                        .filter(|v| identifier(v) && !v[0].is_ascii_digit())
                        .ok_or_else(|| error(node, "assign to a named request-local variable"))?
                        .to_ascii_lowercase();
                    let index = self.assignments.len();
                    if self.assignments.contains_key(&name) {
                        continue;
                    }
                    if index >= 64
                        || self.names.contains_key(&name)
                        || ProxyHeaderValue::compile(node, &dest.value.to_ascii_lowercase()).is_ok()
                    {
                        return Err(error(
                            node,
                            "use up to 64 request-local set variables with distinct non-builtin names",
                        ));
                    }
                    self.assignments.insert(name, index);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn name(bytes: &[u8]) -> Option<Vec<u8>> {
        let name = bytes
            .strip_prefix(b"${")
            .and_then(|b| b.strip_suffix(b"}"))
            .or_else(|| bytes.strip_prefix(b"$"))?;
        Some(name.to_ascii_lowercase())
    }

    pub(crate) fn assignment(&self, bytes: &[u8]) -> Option<usize> {
        self.assignments.get(&Self::name(bytes)?).copied()
    }

    fn variable(&self, bytes: &[u8]) -> Option<usize> {
        self.names.get(&Self::name(bytes)?).copied()
    }

    pub(crate) fn proxy_value(
        &self,
        node: &Directive,
        word: &[u8],
    ) -> Result<ProxyHeaderValue, ConfigError> {
        match self.variable(word) {
            Some(i) => Ok(ProxyHeaderValue::Map(i)),
            None => match self.assignment(word) {
                Some(i) => Ok(ProxyHeaderValue::Assigned(i)),
                None => ProxyHeaderValue::compile(node, word),
            },
        }
    }

    fn expression(
        &self,
        node: &Directive,
        bytes: &[u8],
        pattern: Option<&Regex>,
    ) -> Result<Expression, ConfigError> {
        fragments(node, bytes)?
            .into_iter()
            .map(|word| {
                if let Some(index) = self.variable(word) {
                    return Ok(Part::Variable(ProxyHeaderValue::Map(index)));
                }
                if let Some(name) = word.strip_prefix(b"$")
                    && let Some(regex) = pattern
                {
                    let name = name
                        .strip_prefix(b"{")
                        .and_then(|n| n.strip_suffix(b"}"))
                        .unwrap_or(name);
                    let index = match name {
                        [digit @ b'1'..=b'9'] => Some(usize::from(*digit - b'0')),
                        _ => regex
                            .capture_names()
                            .iter()
                            .position(|v| v.as_deref().is_some_and(|s| s.as_bytes() == name)),
                    };
                    if let Some(i) = index.filter(|i| *i < regex.captures_len()) {
                        return Ok(Part::Capture(i));
                    }
                }
                self.proxy_value(node, word).map(Part::Variable)
            })
            .collect()
    }

    /// Start lazy map evaluation for a new request.
    #[must_use]
    pub fn session(&self) -> MapSession<'_> {
        self.resume(MapCache::default())
    }

    /// Resume lazy map evaluation with the calling request's cache.
    #[must_use]
    pub fn resume(&self, cache: MapCache) -> MapSession<'_> {
        MapSession {
            maps: self,
            cache: cache.0,
            remaining: 8192,
        }
    }
}

impl Table {
    fn add(
        &mut self,
        maps: &HttpMaps,
        node: &Directive,
        row: &Directive,
    ) -> Result<(), ConfigError> {
        let key = row.name.value.as_slice();
        if row.children.is_some() {
            return Err(error(node, "use key/value rows terminated with semicolons"));
        }
        if key == b"volatile" && row.arguments.is_empty() {
            self.volatile = true;
            return Ok(());
        }
        if key == b"hostnames" && row.arguments.is_empty() && self.values.is_empty() {
            self.hosts = Some(routing::Names::default());
            return Ok(());
        }
        let [value] = row.arguments.as_slice() else {
            return Err(error(
                node,
                "use a map key and value, or place hostnames before the rows",
            ));
        };
        let index = self.values.len();
        if let Some(pat) = key.strip_prefix(b"~") {
            if self.patterns.len() >= 32 {
                return Err(error(node, "use at most 32 regular expressions per map"));
            }
            let insensitive = pat.strip_prefix(b"*");
            let regex = routing::regex(node, insensitive.unwrap_or(pat), insensitive.is_some())?;
            self.values
                .push(maps.expression(node, &value.value, Some(&regex))?);
            self.patterns.push((regex, index));
            return Ok(());
        }
        self.values.push(maps.expression(node, &value.value, None)?);
        if key == b"default" {
            if self.default.replace(index).is_some() {
                return Err(error(node, "use only one default per map"));
            }
        } else {
            let key = key.strip_prefix(b"\\").unwrap_or(key);
            if let Some(hosts) = &mut self.hosts {
                hosts.add_literal(node, key, index)?;
            } else if self.exact.insert(key.to_ascii_lowercase(), index).is_some() {
                return Err(error(node, "use distinct case-insensitive map keys"));
            }
        }
        Ok(())
    }

    fn select<'a>(
        &self,
        source: &'a [u8],
    ) -> Result<(Option<usize>, Option<Captures<'a>>), StatusCode> {
        let source = if self.hosts.is_some() {
            source.strip_suffix(b".").unwrap_or(source)
        } else {
            source
        };
        let lower = source.to_ascii_lowercase();
        let exact = if let Some(hosts) = &self.hosts {
            std::str::from_utf8(&lower)
                .ok()
                .map(|s| hosts.select(s, usize::MAX))
                .transpose()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .filter(|i| *i != usize::MAX)
        } else {
            self.exact.get(&lower).copied()
        };
        if exact.is_some() {
            return Ok((exact, None));
        }
        if !source.is_empty() {
            for (pattern, index) in &self.patterns {
                if let Some(found) = pattern
                    .captures(source)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                {
                    return Ok((Some(*index), Some(found)));
                }
            }
        }
        Ok((self.default, None))
    }
}

/// Previously evaluated values in one HTTP request, including internal redirects.
#[derive(Clone, Debug, Default)]
pub struct MapCache(HashMap<usize, Vec<u8>>);

impl MapCache {
    /// Whether the request has evaluated a map.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Map values evaluated for a single request.
pub struct MapSession<'a> {
    remaining: usize,
    maps: &'a HttpMaps,
    cache: HashMap<usize, Vec<u8>>,
}

impl MapSession<'_> {
    /// Preserve evaluated values for the next rewrite or upstream phase.
    #[must_use]
    pub fn finish(self) -> MapCache {
        MapCache(self.cache)
    }

    /// Expand a map reference or an ordinary upstream variable.
    ///
    /// # Errors
    /// Returns an HTTP error for oversized values, cyclic dependencies or a failed lookup.
    pub fn expand(
        &mut self,
        value: &ProxyHeaderValue,
        budget: usize,
        builtin: &impl Fn(&ProxyHeaderValue, usize) -> Result<Vec<u8>, StatusCode>,
    ) -> Result<Vec<u8>, StatusCode> {
        self.resolve(value, budget, 0, builtin)
    }

    fn resolve(
        &mut self,
        value: &ProxyHeaderValue,
        budget: usize,
        depth: u8,
        builtin: &impl Fn(&ProxyHeaderValue, usize) -> Result<Vec<u8>, StatusCode>,
    ) -> Result<Vec<u8>, StatusCode> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let ProxyHeaderValue::Map(index) = value else {
            return builtin(value, budget);
        };
        if depth >= 16 {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        if let Some(result) = self.cache.get(index) {
            return if result.len() <= budget {
                Ok(result.clone())
            } else {
                Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            };
        }
        let table = self
            .maps
            .tables
            .get(*index)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let value = match table {
            Lookup::Geo(geo) => {
                let source = self.resolve(&geo.source, 8192, depth + 1, builtin)?;
                let selected = geo.select(&source);
                if selected.len() > budget {
                    return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                }
                selected.to_vec()
            }
            Lookup::Map(table) => {
                let source = self.evaluate(&table.source, None, 8192, depth + 1, builtin)?;
                let (row, captures) = table.select(&source)?;
                match row {
                    Some(row) => self.evaluate(
                        &table.values[row],
                        captures.as_ref(),
                        budget,
                        depth + 1,
                        builtin,
                    )?,
                    None => Vec::new(),
                }
            }
        };
        if !matches!(table, Lookup::Map(map) if map.volatile) {
            self.cache.insert(*index, value.clone());
        }
        Ok(value)
    }

    fn evaluate(
        &mut self,
        expression: &Expression,
        captures: Option<&Captures<'_>>,
        budget: usize,
        depth: u8,
        builtin: &impl Fn(&ProxyHeaderValue, usize) -> Result<Vec<u8>, StatusCode>,
    ) -> Result<Vec<u8>, StatusCode> {
        let mut result = Vec::new();
        for part in expression {
            let room = budget - result.len();
            let expanded;
            let bytes = match part {
                Part::Capture(i) => captures
                    .and_then(|c| c.get(*i))
                    .map_or(&[][..], |v| v.as_bytes()),
                Part::Variable(v) => {
                    expanded = self.resolve(v, room, depth, builtin)?;
                    &expanded
                }
            };
            if bytes.len() > room {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            result.extend_from_slice(bytes);
        }
        Ok(result)
    }
}
