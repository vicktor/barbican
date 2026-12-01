//! Literal security headers for nginx's response header filter.
use crate::{ConfigError, Directive, static_config::error};
use http::{HeaderName, HeaderValue};
use std::sync::Arc;

/// One validated response header. Fields retain declaration order within a scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHeader {
    /// Case-insensitive HTTP field name.
    pub name: HeaderName,
    /// Literal field value. Empty values suppress emission.
    pub value: HeaderValue,
    /// Emit on errors as well as successful, conditional and redirect responses.
    pub always: bool,
}

impl ResponseHeader {
    pub(crate) fn add(
        slot: &mut Option<Arc<Vec<Self>>>,
        node: &Directive,
    ) -> Result<(), ConfigError> {
        let invalid = || {
            error(
                node,
                "use add_header with a supported security field, a literal value and optional always",
            )
        };
        let (key, value, always) = match node.arguments.as_slice() {
            [k, v] => (k, v, false),
            [k, v, flag] if flag.value == b"always" => (k, v, true),
            _ => return Err(invalid()),
        };
        let name = HeaderName::from_bytes(&key.value).map_err(|_| invalid())?;
        if node.children.is_some()
            || !matches!(
                name.as_str(),
                "strict-transport-security"
                    | "x-content-type-options"
                    | "x-frame-options"
                    | "referrer-policy"
                    | "permissions-policy"
                    | "content-security-policy"
                    | "content-security-policy-report-only"
                    | "cross-origin-opener-policy"
                    | "cross-origin-embedder-policy"
                    | "cross-origin-resource-policy"
                    | "reporting-endpoints"
            )
            || value.value.contains(&b'$')
        {
            return Err(invalid());
        }
        let value = HeaderValue::from_bytes(&value.value).map_err(|_| invalid())?;
        let headers = Arc::make_mut(slot.get_or_insert_with(Arc::default));
        let size = headers
            .iter()
            .map(|h| h.name.as_str().len() + h.value.len())
            .sum::<usize>();
        if headers.len() >= 64 || size + name.as_str().len() + value.len() > 32 * 1024 {
            return Err(error(
                node,
                "keep added security headers within 64 fields and 32 KiB per scope",
            ));
        }
        headers.push(Self {
            name,
            value,
            always,
        });
        Ok(())
    }
}
