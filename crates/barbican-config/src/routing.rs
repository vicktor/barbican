//! Compiled selectors for a single listen address.

use std::collections::HashMap;

use crate::{ConfigError, Directive, static_config::error};
use pcre2::bytes::{Regex, RegexBuilder};

pub(crate) fn regex(
    node: &Directive,
    pattern: &[u8],
    caseless: bool,
) -> Result<Regex, ConfigError> {
    let source = std::str::from_utf8(pattern)
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or_else(|| error(node, "use a nonempty UTF-8 regex of at most 4096 bytes"))?;
    // Inline overrides could replace the limits prepended by the router.
    if source.contains("(*LIMIT_") {
        return Err(error(node, "leave PCRE2 resource limits to the server"));
    }
    RegexBuilder::new()
        .caseless(caseless)
        .build(&format!(
            "(*LIMIT_MATCH=10000)(*LIMIT_DEPTH=256)(*LIMIT_HEAP=512){source}"
        ))
        .map_err(|_| error(node, "use a valid bounded PCRE2 expression"))
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    exact: HashMap<String, usize>,
    suffix: HashMap<String, usize>,
    prefix: HashMap<String, usize>,
    patterns: Vec<(Regex, usize)>,
}

impl Names {
    pub(crate) fn add(
        &mut self,
        node: &Directive,
        name: &[u8],
        server: usize,
    ) -> Result<(), ConfigError> {
        if let Some(pattern) = name.strip_prefix(b"~") {
            if self.patterns.len() >= 32 {
                return Err(error(
                    node,
                    "use at most 32 regex server names per listener",
                ));
            }
            self.patterns.push((
                regex(node, pattern, pattern.iter().any(u8::is_ascii_uppercase))?,
                server,
            ));
            return Ok(());
        }
        self.add_literal(node, name, server)
    }

    pub(crate) fn add_literal(
        &mut self,
        node: &Directive,
        name: &[u8],
        server: usize,
    ) -> Result<(), ConfigError> {
        let name = std::str::from_utf8(name)
            .map_err(|_| error(node, "use ASCII or punycode server names"))?
            .to_ascii_lowercase();
        let bare = name
            .strip_prefix("*.")
            .or_else(|| name.strip_prefix('.'))
            .or_else(|| name.strip_suffix(".*"))
            .unwrap_or(&name);
        if (!name.is_empty() && bare.is_empty())
            || bare.starts_with('.')
            || bare.ends_with('.')
            || bare.contains("..")
            || !bare
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-:[]".contains(&b))
        {
            return Err(error(
                node,
                "use a literal hostname, .domain, *.domain, prefix.* or ~regex",
            ));
        }
        if name.starts_with('.') || name.starts_with("*.") {
            insert_name(&mut self.suffix, bare, server, node)?;
        }
        if name.ends_with(".*") {
            insert_name(&mut self.prefix, bare, server, node)?;
        } else if !name.starts_with("*.") {
            insert_name(&mut self.exact, bare, server, node)?;
        }
        Ok(())
    }

    pub(crate) fn implicit_empty(&mut self, server: usize) {
        self.exact.entry(String::new()).or_insert(server);
    }

    pub(crate) fn select(&self, host: &str, default: usize) -> Result<usize, pcre2::Error> {
        if let Some(index) = self.exact.get(host) {
            return Ok(*index);
        }
        for (i, _) in host.match_indices('.') {
            if let Some(index) = self.suffix.get(&host[i + 1..]) {
                return Ok(*index);
            }
        }
        for (i, _) in host.rmatch_indices('.') {
            if let Some(index) = self.prefix.get(&host[..i]) {
                return Ok(*index);
            }
        }
        if !host.is_empty() {
            for (pattern, index) in &self.patterns {
                if pattern.is_match(host.as_bytes())? {
                    return Ok(*index);
                }
            }
        }
        Ok(default)
    }
}

fn insert_name(
    map: &mut HashMap<String, usize>,
    key: &str,
    index: usize,
    node: &Directive,
) -> Result<(), ConfigError> {
    if map.insert(key.to_owned(), index).is_some() {
        return Err(error(
            node,
            "declare each explicit server name only once on the listener",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(crate) enum Matcher {
    Named(Vec<u8>),
    Exact(Vec<u8>),
    Prefix(Vec<u8>, bool),
    Pattern(Regex),
}

impl Matcher {
    pub(crate) fn parse(node: &Directive) -> Result<Self, ConfigError> {
        if let [argument] = node.arguments.as_slice()
            && argument.value.starts_with(b"@")
            && argument.value.len() > 1
        {
            return Ok(Self::Named(argument.value.clone()));
        }
        let (modifier, path) = match node.arguments.as_slice() {
            [path] => {
                let value = path.value.as_slice();
                [b"^~".as_slice(), b"~*", b"=", b"~"]
                    .iter()
                    .find_map(|m| value.strip_prefix(*m).map(|p| (*m, p)))
                    .unwrap_or((b"", value))
            }
            [modifier, path] => (modifier.value.as_slice(), path.value.as_slice()),
            _ => {
                return Err(error(
                    node,
                    "use a literal path or a modifier followed by its pattern",
                ));
            }
        };
        match modifier {
            b"~" | b"~*" => Ok(Self::Pattern(regex(
                node,
                path,
                modifier == b"~*" || cfg!(target_os = "macos"),
            )?)),
            b"" | b"=" | b"^~" if path.starts_with(b"/") => {
                let key = if cfg!(target_os = "macos") {
                    path.to_ascii_lowercase()
                } else {
                    path.to_vec()
                };
                if modifier == b"=" {
                    Ok(Self::Exact(key))
                } else {
                    Ok(Self::Prefix(key, modifier == b"^~"))
                }
            }
            _ => Err(error(
                node,
                "use /prefix, = /exact, ^~ /prefix, ~ regex or ~* regex",
            )),
        }
    }

    pub(crate) fn validate_child(&self, child: &Self, node: &Directive) -> Result<(), ConfigError> {
        match (self, child) {
            (Self::Named(_), _) | (_, Self::Named(_)) => Err(error(
                node,
                "declare named locations directly inside a server without children",
            )),
            (Self::Exact(_), _) => Err(error(
                node,
                "move nested locations outside an exact location",
            )),
            (Self::Prefix(parent, _), Self::Exact(path) | Self::Prefix(path, _))
                if !path.starts_with(parent) =>
            {
                Err(error(
                    node,
                    "use the full parent path as the prefix of a nested location",
                ))
            }
            (Self::Pattern(_), Self::Exact(_) | Self::Prefix(..)) => Err(error(
                node,
                "nest regex locations here or move literal locations to the server",
            )),
            _ => Ok(()),
        }
    }
}

/// Root or nested set of locations and the file policy inherited at this level.
#[derive(Clone, Debug)]
pub struct StaticServer {
    /// First configured server name, used by $host for requests without an authority.
    pub primary_name: Vec<u8>,
    /// Index into the listener's table of effective file settings.
    pub files: usize,
    exact: HashMap<Vec<u8>, Self>,
    named: HashMap<Vec<u8>, usize>,
    prefixes: Vec<(Vec<u8>, bool, Self)>,
    patterns: Vec<(Regex, Self)>,
}

impl StaticServer {
    pub(crate) fn new(files: usize) -> Self {
        Self {
            files,
            primary_name: Vec::new(),
            exact: HashMap::new(),
            named: HashMap::new(),
            prefixes: Vec::new(),
            patterns: Vec::new(),
        }
    }

    pub(crate) fn add(
        &mut self,
        matcher: Matcher,
        child: Self,
        node: &Directive,
    ) -> Result<(), ConfigError> {
        let duplicate = match matcher {
            Matcher::Named(name) => self.named.insert(name, child.files).is_some(),
            Matcher::Exact(path) => self.exact.insert(path, child).is_some(),
            Matcher::Prefix(path, stop) => {
                if self.prefixes.iter().any(|(key, _, _)| key == &path) {
                    true
                } else {
                    self.prefixes.push((path, stop, child));
                    false
                }
            }
            Matcher::Pattern(pattern) => {
                if self.patterns.len() >= 32 {
                    return Err(error(node, "use at most 32 regex locations per level"));
                }
                self.patterns.push((pattern, child));
                false
            }
        };
        if duplicate {
            return Err(error(
                node,
                "declare each exact or prefix location only once per level",
            ));
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) {
        self.prefixes
            .sort_unstable_by_key(|(key, _, _)| std::cmp::Reverse(key.len()));
    }

    /// Find a named location for an internal redirect within this server.
    #[must_use]
    pub fn named(&self, name: &[u8]) -> Option<usize> {
        self.named.get(name).copied()
    }

    /// Whether a normalized URI can select another file policy.
    #[must_use]
    pub fn has_locations(&self) -> bool {
        !(self.exact.is_empty() && self.prefixes.is_empty() && self.patterns.is_empty())
    }

    /// Select a policy for a decoded absolute URI path, excluding its query.
    ///
    /// # Errors
    /// Returns a PCRE2 error when a match exceeds its execution budget.
    pub fn select(&self, uri: &[u8]) -> Result<usize, pcre2::Error> {
        self.selected(uri, &mut |_| {})
    }

    pub(crate) fn selected<'a>(
        &'a self,
        uri: &[u8],
        matched: &mut impl FnMut(&'a Regex),
    ) -> Result<usize, pcre2::Error> {
        let folded;
        let literal = if cfg!(target_os = "macos") && uri.iter().any(u8::is_ascii_uppercase) {
            folded = uri.to_ascii_lowercase();
            &folded[..]
        } else {
            uri
        };
        Ok(self.find(literal, uri, matched)?.0)
    }

    // Only an exact or regex result terminates the search in enclosing scopes.
    fn find<'a>(
        &'a self,
        literal: &[u8],
        uri: &[u8],
        matched: &mut impl FnMut(&'a Regex),
    ) -> Result<(usize, bool), pcre2::Error> {
        if let Some(exact) = self.exact.get(literal) {
            return Ok((exact.files, true));
        }
        let mut fallback = self.files;
        if let Some((_, skip_regex, child)) = self
            .prefixes
            .iter()
            .find(|(p, _, _)| literal.starts_with(p))
        {
            let selected = child.find(literal, uri, matched)?;
            if selected.1 || *skip_regex {
                return Ok(selected);
            }
            fallback = selected.0;
        }
        for (pattern, child) in &self.patterns {
            if pattern.is_match(uri)? {
                matched(pattern);
                return Ok((child.find(literal, uri, matched)?.0, true));
            }
        }
        Ok((fallback, false))
    }
}
