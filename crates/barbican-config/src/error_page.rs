//! Compile special-response mappings at http, server and location scope.
use crate::{ConfigError, Directive, PathExpression, static_config::error};
use http::StatusCode;
use std::{collections::HashMap, sync::Arc};

/// How an internal error document selects its outward status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorStatus {
    /// Preserve the source error until the target raises another error.
    Original,
    /// Use the target handler's status.
    Target,
    /// Supply the configured status to the target's header filters.
    Fixed(StatusCode),
}

/// Target URI, named location or external redirect shared by one or more codes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorPage {
    /// Status policy.
    pub status: ErrorStatus,
    /// Compiled target with bounded request-variable expansion.
    pub target: PathExpression,
}

impl ErrorPage {
    pub(crate) fn add(
        node: &Directive,
        table: &mut HashMap<StatusCode, Arc<Self>>,
    ) -> Result<(), ConfigError> {
        let invalid = || error(node, "use error_page CODE [CODE ...] [= or =STATUS] URI");
        let (target, codes) = node.arguments.split_last().ok_or_else(invalid)?;
        let (status, codes) = match codes.split_last() {
            Some((modifier, codes)) if modifier.value.starts_with(b"=") => {
                let value = &modifier.value[1..];
                let policy = if value.is_empty() {
                    ErrorStatus::Target
                } else {
                    let status = StatusCode::from_bytes(value).map_err(|_| invalid())?;
                    if !(200..=599).contains(&status.as_u16())
                        || matches!(status.as_u16(), 444 | 494..=499)
                    {
                        return Err(invalid());
                    }
                    ErrorStatus::Fixed(status)
                };
                (policy, codes)
            }
            _ => (ErrorStatus::Original, codes),
        };
        if codes.is_empty() || node.children.is_some() {
            return Err(invalid());
        }
        let value = target.value.as_slice();
        if !matches!(value.first(), Some(b'/' | b'@' | b'$'))
            && !value.starts_with(b"http://")
            && !value.starts_with(b"https://")
        {
            return Err(error(
                node,
                "use a local URI, named location or HTTP(S) redirect target",
            ));
        }
        let page = Arc::new(Self {
            status,
            target: PathExpression::parse(node, value)?,
        });
        for code in codes {
            let code = StatusCode::from_bytes(&code.value).map_err(|_| invalid())?;
            if !(300..=599).contains(&code.as_u16()) || matches!(code.as_u16(), 494..=499) {
                return Err(error(
                    node,
                    "use error statuses from 300 to 599 excluding nginx internal codes 494 through 499",
                ));
            }
            table.entry(code).or_insert_with(|| Arc::clone(&page));
        }
        Ok(())
    }
}
