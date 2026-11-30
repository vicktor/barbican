//! Compile location aliases relative to a fixed directory.
use crate::{ConfigError, Directive, StaticServer, routing::Matcher, static_config::error};
use pcre2::bytes::Captures;
use std::{
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

/// URI substitution beneath a directory opened at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticAlias {
    prefix_bytes: Option<usize>,
    parts: Vec<Part>,
    uses_captures: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(Vec<u8>),
    Number(usize),
    Name(String),
}

/// Failure computing a bounded path from a selected location.
#[derive(Debug, thiserror::Error)]
pub enum AliasError {
    /// An expanded filename exceeded the lookup limit.
    #[error("expanded alias exceeds path limit")]
    TooLong,
    /// The configured regex exceeded its execution budget.
    #[error("alias capture match failed")]
    Regex(#[from] pcre2::Error),
    /// The selected literal prefix exceeded the URI length.
    #[error("invalid location prefix length")]
    Prefix,
}

impl StaticAlias {
    pub(crate) fn compile(
        node: &Directive,
        bytes: &[u8],
        location: Option<&Matcher>,
        prefix: &Path,
    ) -> Result<(PathBuf, Self), ConfigError> {
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(error(node, "specify a nonempty alias path"));
        }
        let location = location.ok_or_else(|| error(node, "put alias inside a location"))?;
        let prefix_bytes = match location {
            Matcher::Exact(key) | Matcher::Prefix(key, _) => Some(key.len()),
            Matcher::Pattern(_) => None,
            Matcher::Named(_) => return Err(error(node, "use root in a named location")),
        };
        let constant = bytes.split(|&b| b == b'$').next().unwrap_or_default();
        let boundary = constant
            .iter()
            .rposition(|&b| b == b'/')
            .map_or(0, |i| i + 1);
        let uses_captures = constant.len() < bytes.len();
        if uses_captures && (boundary == 0 || !matches!(location, Matcher::Pattern(_))) {
            return Err(error(
                node,
                "use captures inside a regex location after a fixed directory prefix",
            ));
        }
        let root = prefix.join(std::ffi::OsStr::from_bytes(&bytes[..boundary]));
        let mut tail = &bytes[boundary..];
        if matches!(tail, b"." | b"..") {
            return Err(error(node, "end a directory alias with a slash"));
        }
        let mut parts = Vec::new();
        while !tail.is_empty() {
            if parts.len() >= 128 {
                return Err(error(node, "use at most 128 alias path fragments"));
            }
            if tail[0] != b'$' {
                let end = tail.iter().position(|&b| b == b'$').unwrap_or(tail.len());
                parts.push(Part::Literal(tail[..end].to_vec()));
                tail = &tail[end..];
                continue;
            }
            tail = &tail[1..];
            if let Some(&digit @ b'1'..=b'9') = tail.first() {
                parts.push(Part::Number(usize::from(digit - b'0')));
                tail = &tail[1..];
                continue;
            }
            let braced = tail.starts_with(b"{");
            if braced {
                tail = &tail[1..];
            }
            let end = tail
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            let name = std::str::from_utf8(&tail[..end]).unwrap_or_default();
            if name.is_empty()
                || !matches!(location, Matcher::Pattern(re) if re.capture_names().iter().flatten().any(|n| n == name))
            {
                return Err(error(
                    node,
                    "use a numbered capture or a name declared by this location regex",
                ));
            }
            parts.push(Part::Name(name.into()));
            tail = &tail[end..];
            if braced {
                tail = tail
                    .strip_prefix(b"}")
                    .ok_or_else(|| error(node, "close the braced alias capture name"))?;
            }
        }
        Ok((
            root,
            Self {
                prefix_bytes,
                parts,
                uses_captures,
            },
        ))
    }

    /// Length of the literal URI prefix replaced by a non-regex alias.
    #[must_use]
    pub fn prefix_len(&self) -> Option<usize> {
        self.prefix_bytes
    }

    /// Replace the selected location with its alias using the once-decoded URI.
    ///
    /// # Errors
    /// Returns an error on regex failure or if the result exceeds the path budget.
    pub fn map(
        &self,
        uri: &[u8],
        server: &StaticServer,
        limit: usize,
    ) -> Result<Vec<u8>, AliasError> {
        let mut matches = Vec::new();
        if self.uses_captures {
            let mut patterns = Vec::new();
            server.selected(uri, &mut |re| patterns.push(re))?;
            for re in patterns {
                if let Some(captures) = re.captures(uri)? {
                    matches.push((re, captures));
                }
            }
        }
        let mut mapped = Vec::new();
        let mut append = |bytes: &[u8]| {
            if bytes.len() > limit - mapped.len() {
                return Err(AliasError::TooLong);
            }
            mapped.extend_from_slice(bytes);
            Ok(())
        };
        for part in &self.parts {
            match part {
                Part::Literal(bytes) => append(bytes)?,
                Part::Number(n) => append(
                    matches
                        .last()
                        .and_then(|(_, caps)| caps.get(*n))
                        .map_or(&[], |m| m.as_bytes()),
                )?,
                Part::Name(name) => {
                    let caps: Option<&Captures<'_>> = matches
                        .iter()
                        .rev()
                        .find(|(re, _)| re.capture_names().iter().flatten().any(|n| n == name))
                        .map(|(_, caps)| caps);
                    append(
                        caps.and_then(|c| c.name(name))
                            .map_or(&[], |m| m.as_bytes()),
                    )?;
                }
            }
        }
        if let Some(n) = self.prefix_bytes {
            append(uri.get(n..).ok_or(AliasError::Prefix)?)?;
        }
        Ok(mapped)
    }
}
