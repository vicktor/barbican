//! Retry conditions for a buffered proxy request.
use crate::{ConfigError, Directive, static_config::error};
use http::StatusCode;

/// Event that can allow another origin attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryCondition {
    /// Origin refused the connection or closed it before sending headers.
    Error,
    /// Origin deadline elapsed before receiving headers.
    Timeout,
    /// Origin response header parsing failed.
    InvalidHeader,
    /// Allow another attempt for a POST, LOCK or PATCH already sent.
    NonIdempotent,
    /// Origin returned this status before a response reached the client.
    Status(StatusCode),
    /// Disable all retries in the effective configuration.
    Off,
}

/// The effective set of conditions from the nearest configuration scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy(Vec<RetryCondition>);

impl Default for RetryPolicy {
    fn default() -> Self {
        Self(vec![RetryCondition::Error, RetryCondition::Timeout])
    }
}

impl RetryPolicy {
    pub(crate) fn add(slot: &mut Option<Self>, node: &Directive) -> Result<(), ConfigError> {
        use RetryCondition::{Error, InvalidHeader, NonIdempotent, Off, Status, Timeout};
        if node.arguments.is_empty() || node.children.is_some() {
            return Err(error(
                node,
                "specify proxy_next_upstream followed by a list of retry conditions",
            ));
        }
        let policy = slot.get_or_insert_with(|| Self(Vec::new()));
        for word in &node.arguments {
            let condition = match word.value.as_slice() {
                b"error" => Error,
                b"timeout" => Timeout,
                b"invalid_header" => InvalidHeader,
                b"non_idempotent" => NonIdempotent,
                b"http_403" => Status(StatusCode::FORBIDDEN),
                b"http_404" => Status(StatusCode::NOT_FOUND),
                b"http_429" => Status(StatusCode::TOO_MANY_REQUESTS),
                b"http_500" => Status(StatusCode::INTERNAL_SERVER_ERROR),
                b"http_502" => Status(StatusCode::BAD_GATEWAY),
                b"http_503" => Status(StatusCode::SERVICE_UNAVAILABLE),
                b"http_504" => Status(StatusCode::GATEWAY_TIMEOUT),
                b"off" => Off,
                _ => {
                    return Err(error(
                        node,
                        "use error, timeout, invalid_header, non_idempotent, http_403/404/429/500/502/503/504 or off",
                    ));
                }
            };
            if !policy.0.contains(&condition) {
                policy.0.push(condition);
            }
        }
        Ok(())
    }

    /// Whether this condition is enabled in the effective configuration.
    #[must_use]
    pub fn allows(&self, condition: RetryCondition) -> bool {
        !self.0.contains(&RetryCondition::Off) && self.0.contains(&condition)
    }
}
