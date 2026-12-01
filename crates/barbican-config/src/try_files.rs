//! Compile the ordered probes and final action of an nginx `try_files` directive.
use crate::{ConfigError, Directive, static_config::error};

/// An effective server or location's ordered filesystem probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TryFiles {
    /// Each candidate and whether its directive argument ended in a slash.
    pub candidates: Vec<(PathExpression, bool)>,
    /// Action taken after every probe misses.
    pub fallback: Fallback,
}

/// Terminal action of a `try_files` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fallback {
    /// Finish the request with this status code.
    Status(u16),
    /// Re-enter request processing in a named location.
    Named(Vec<u8>),
    /// Re-enter location selection with a new URI and optional query.
    Uri(PathExpression),
}

/// A compiled path with literal bytes and static-server request variables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathExpression(Vec<Piece>);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Bytes(Vec<u8>),
    Uri,
    Args,
    Host,
    Original,
    Scheme,
    Method,
}

impl PathExpression {
    pub(crate) fn parse(node: &Directive, mut bytes: &[u8]) -> Result<Self, ConfigError> {
        let mut pieces = Vec::new();
        if bytes.contains(&0) {
            return Err(error(node, "use a path without NUL"));
        }
        while !bytes.is_empty() {
            if pieces.len() >= 128 {
                return Err(error(
                    node,
                    "use at most 128 fragments per directive argument",
                ));
            }
            if bytes[0] != b'$' {
                let end = bytes.iter().position(|b| *b == b'$').unwrap_or(bytes.len());
                pieces.push(Piece::Bytes(bytes[..end].to_vec()));
                bytes = &bytes[end..];
                continue;
            }
            bytes = &bytes[1..];
            let braces = bytes.starts_with(b"{");
            if braces {
                bytes = &bytes[1..];
            }
            let end = bytes
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            pieces.push(match &bytes[..end] {
                b"uri" | b"document_uri" => Piece::Uri,
                b"args" | b"query_string" => Piece::Args,
                b"host" if node.name.value != b"try_files" => Piece::Host,
                b"scheme" if node.name.value != b"try_files" => Piece::Scheme,
                b"request_uri" if node.name.value != b"try_files" => Piece::Original,
                b"request_method" if node.name.value != b"try_files" => Piece::Method,
                _ if node.name.value != b"try_files" => {
                    return Err(error(
                        node,
                        "use $host, $scheme, $request_uri, $uri, $args or $request_method",
                    ));
                }
                _ => {
                    return Err(error(
                        node,
                        "use $uri, $document_uri, $args or $query_string in try_files",
                    ));
                }
            });
            bytes = &bytes[end..];
            if braces {
                bytes = bytes
                    .strip_prefix(b"}")
                    .ok_or_else(|| error(node, "close the braced variable name"))?;
            }
        }
        Ok(Self(pieces))
    }

    /// Whether nginx runs its variable-expansion path for this candidate.
    #[must_use]
    pub fn dynamic(&self) -> bool {
        self.0.iter().any(|p| !matches!(p, Piece::Bytes(_)))
    }

    /// Expand within the caller's path-size budget.
    #[must_use]
    pub fn expand(&self, uri: &[u8], args: &[u8], limit: usize) -> Option<Vec<u8>> {
        self.expand_request(uri, args, b"", b"", b"", limit)
    }

    /// Expand a return value with both original and internally redirected request data.
    #[must_use]
    pub fn expand_request(
        &self,
        uri: &[u8],
        args: &[u8],
        host: &[u8],
        original: &[u8],
        method: &[u8],
        limit: usize,
    ) -> Option<Vec<u8>> {
        self.expand_with_scheme(uri, args, host, original, method, b"http", limit)
    }

    /// Expand request variables for the negotiated frontend transport.
    #[must_use]
    #[allow(clippy::too_many_arguments)] // The request values are borrowed independently.
    pub fn expand_with_scheme(
        &self,
        uri: &[u8],
        args: &[u8],
        host: &[u8],
        original: &[u8],
        method: &[u8],
        scheme: &[u8],
        limit: usize,
    ) -> Option<Vec<u8>> {
        let mut result = Vec::new();
        for piece in &self.0 {
            let bytes = match piece {
                Piece::Bytes(b) => b.as_slice(),
                Piece::Uri => uri,
                Piece::Args => args,
                Piece::Host => host,
                Piece::Scheme => scheme,
                Piece::Original => original,
                Piece::Method => method,
            };
            if bytes.len() > limit - result.len() {
                return None;
            }
            result.extend_from_slice(bytes);
        }
        Some(result)
    }
}

impl TryFiles {
    pub(crate) fn compile(node: &Directive) -> Result<Self, ConfigError> {
        let Some((last, probes)) = node.arguments.split_last() else {
            return Err(error(node, "provide candidates followed by a fallback"));
        };
        if probes.is_empty() || probes.len() > 128 || node.children.is_some() {
            return Err(error(
                node,
                "use one to 128 candidates followed by a fallback",
            ));
        }
        let mut candidates = Vec::new();
        for probe in probes {
            let bytes = probe.value.as_slice();
            if !matches!(bytes.first(), Some(b'/' | b'$')) {
                return Err(error(
                    node,
                    "start each candidate with / or a supported variable",
                ));
            }
            let dir = bytes.strip_suffix(b"/");
            candidates.push((
                PathExpression::parse(node, dir.unwrap_or(bytes))?,
                dir.is_some(),
            ));
        }
        let value = last.value.as_slice();
        let fallback = match value.first() {
            Some(b'=') => {
                let code = std::str::from_utf8(&value[1..])
                    .ok()
                    .filter(|s| s.len() == 3 && s.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|s| s.parse().ok())
                    .filter(|n| (200..=599).contains(n) && !matches!(n, 444 | 494..=499))
                    .ok_or_else(|| {
                        error(
                            node,
                            "use an HTTP status from 200 to 599 excluding nginx internal codes",
                        )
                    })?;
                Fallback::Status(code)
            }
            Some(b'@') if value.len() > 1 && !value.contains(&b'$') => {
                Fallback::Named(value.to_vec())
            }
            Some(b'/' | b'$') => Fallback::Uri(PathExpression::parse(node, value)?),
            _ => {
                return Err(error(
                    node,
                    "end try_files with =status, @name or an absolute URI",
                ));
            }
        };
        Ok(Self {
            candidates,
            fallback,
        })
    }
}
