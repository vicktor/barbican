//! An unconditional response in the server or location rewrite phase.
use crate::{ConfigError, Directive, HttpMaps, RequestExpression, static_config::error};
use http::StatusCode;

/// Compiled status and response body or redirect target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnRule {
    /// HTTP status, including nginx's connection-close code 444.
    pub status: StatusCode,
    /// Optional body or redirect destination.
    pub value: RequestExpression,
}

impl ReturnRule {
    pub(crate) fn compile(node: &Directive, maps: &HttpMaps) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use return CODE [text] or return URL with an HTTP(S) scheme",
            )
        };
        let (first, rest) = node.arguments.split_first().ok_or_else(invalid)?;
        if node.children.is_some() || rest.len() > 1 {
            return Err(invalid());
        }
        let bytes = first.value.as_slice();
        let shorthand = [b"http://".as_slice(), b"https://", b"$scheme"]
            .iter()
            .any(|prefix| bytes.starts_with(prefix));
        let (status, value) = if shorthand && rest.is_empty() {
            (StatusCode::FOUND, bytes)
        } else {
            let code = StatusCode::from_bytes(bytes).map_err(|_| invalid())?;
            if !(200..=599).contains(&code.as_u16()) || matches!(code.as_u16(), 494..=499) {
                return Err(error(
                    node,
                    "use a status from 200 to 599 excluding 494 through 499",
                ));
            }
            (code, rest.first().map_or(&[][..], |v| v.value.as_slice()))
        };
        Ok(Self {
            status,
            value: RequestExpression::compile(node, value, maps)?,
        })
    }
}
