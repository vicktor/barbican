//! Compile bounded URI-changing rewrite instructions.
use crate::{
    ConfigError, Directive, HttpMaps, ProxyHeaderValue, http_map::fragments, routing::regex,
    static_config::error,
};
use http::StatusCode;
use pcre2::bytes::{Captures, Regex};

/// Control flow after a URI rewrite matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RewriteFlag {
    /// Continue with the next instruction in this scope.
    Continue,
    /// Select a location for the changed URI.
    Last,
    /// Use the content handler of the current location.
    Break,
    /// Send an HTTP redirect with this status.
    Redirect(StatusCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Capture(usize),
    Value(ProxyHeaderValue),
}

/// Compiled expression and replacement of a rewrite directive.
#[derive(Clone, Debug)]
pub struct RewriteRule {
    pattern: Regex,
    path: Vec<Piece>,
    args: Vec<Piece>,
    append_args: bool,
    /// Action taken on a successful match.
    pub flag: RewriteFlag,
}

impl PartialEq for RewriteRule {
    fn eq(&self, other: &Self) -> bool {
        self.pattern.as_str() == other.pattern.as_str()
            && self.path == other.path
            && self.args == other.args
            && self.append_args == other.append_args
            && self.flag == other.flag
    }
}
impl Eq for RewriteRule {}

/// Expanded URI and arguments, kept separate while constructing internal paths.
pub struct Replacement {
    /// Decoded internal path or redirect destination.
    pub path: Vec<u8>,
    /// Effective query string without its question mark.
    pub args: Vec<u8>,
}

impl RewriteRule {
    pub(crate) fn compile(node: &Directive, maps: &HttpMaps) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "specify rewrite REGEX REPLACEMENT with optional last, break, redirect or permanent",
            )
        };
        let [pattern, target, flags @ ..] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        if node.children.is_some() {
            return Err(invalid());
        }
        let mut flag = match flags {
            [] => RewriteFlag::Continue,
            [word] => match word.value.as_slice() {
                b"last" => RewriteFlag::Last,
                b"break" => RewriteFlag::Break,
                b"redirect" => RewriteFlag::Redirect(StatusCode::FOUND),
                b"permanent" => RewriteFlag::Redirect(StatusCode::MOVED_PERMANENTLY),
                _ => return Err(invalid()),
            },
            _ => return Err(invalid()),
        };
        let target = target.value.as_slice();
        if [b"http://".as_slice(), b"https://", b"$scheme://"]
            .iter()
            .any(|prefix| target.starts_with(prefix))
        {
            if !matches!(flag, RewriteFlag::Redirect(_)) {
                flag = RewriteFlag::Redirect(StatusCode::FOUND);
            }
        } else if !(target.starts_with(b"/")
            || (matches!(target, [b'$', b'1'..=b'9']) && !matches!(flag, RewriteFlag::Redirect(_))))
        {
            return Err(error(
                node,
                "use an absolute path, an internal path capture, or an HTTP(S) redirect",
            ));
        }
        let pattern = regex(node, &pattern.value, false)?;
        let append_args = !target.ends_with(b"?");
        let mut words = target
            .strip_suffix(b"?")
            .unwrap_or(target)
            .splitn(2, |b| *b == b'?');
        let pieces = |raw: &[u8]| -> Result<Vec<Piece>, ConfigError> {
            fragments(node, raw)?
                .into_iter()
                .map(|word| {
                    if let [b'$', digit @ b'1'..=b'9'] = word {
                        Ok(Piece::Capture(usize::from(*digit - b'0')))
                    } else {
                        maps.proxy_value(node, word).map(Piece::Value)
                    }
                })
                .collect()
        };
        let path = pieces(words.next().unwrap_or_default())?;
        let args = pieces(words.next().unwrap_or_default())?;
        Ok(Self {
            pattern,
            path,
            args,
            append_args,
            flag,
        })
    }

    /// Match the current normalized URI and expand its replacement.
    ///
    /// # Errors
    /// Returns an error on PCRE limits, expansion errors or oversized results.
    pub fn replace(
        &self,
        path: &[u8],
        args: &[u8],
        quoted: bool,
        mut value: impl FnMut(&ProxyHeaderValue, usize) -> Result<Vec<u8>, StatusCode>,
    ) -> Result<Option<Replacement>, StatusCode> {
        let Some(captures) = self
            .pattern
            .captures(path)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        else {
            return Ok(None);
        };
        let redirect = matches!(self.flag, RewriteFlag::Redirect(_));
        let path = expand(
            &self.path,
            &captures,
            quoted && redirect,
            redirect,
            &mut value,
        )?;
        let mut query = expand(&self.args, &captures, quoted, false, &mut value)?;
        if self.append_args && !args.is_empty() {
            if !query.is_empty() {
                query.push(b'&');
            }
            query.extend_from_slice(args);
        }
        if path.len() + query.len() > 8192 {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Ok(Some(Replacement { path, args: query }))
    }
}

fn expand(
    pieces: &[Piece],
    captures: &Captures<'_>,
    escape: bool,
    redirect_path: bool,
    value: &mut impl FnMut(&ProxyHeaderValue, usize) -> Result<Vec<u8>, StatusCode>,
) -> Result<Vec<u8>, StatusCode> {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = Vec::new();
    for piece in pieces {
        match piece {
            Piece::Capture(i) => {
                if let Some(found) = captures.get(*i) {
                    for &b in found.as_bytes() {
                        let special =
                            !(b'!'..=b'~').contains(&b) || b"\"#%&+;<>?\\^\x60{|}".contains(&b);
                        if escape && special && !(redirect_path && (b'&'..=b'~').contains(&b)) {
                            out.extend_from_slice(&[
                                b'%',
                                HEX[usize::from(b >> 4)],
                                HEX[usize::from(b & 15)],
                            ]);
                        } else {
                            out.push(b);
                        }
                    }
                }
            }
            Piece::Value(v) => out.extend_from_slice(&value(v, 8192 - out.len())?),
        }
        if out.len() > 8192 {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    Ok(out)
}
