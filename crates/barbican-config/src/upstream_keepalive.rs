//! Idle connection settings for one named upstream.
use crate::{ConfigError, Directive, static_config::error};
use std::time::Duration;

/// Limits for a named group's idle origin connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keepalive {
    /// Maximum idle sockets shared across peer addresses.
    pub capacity: usize,
    /// Maximum exchanges over the lifetime of a socket.
    pub requests: u64,
    /// Maximum time an unused socket may remain open.
    pub idle: Duration,
    /// Check the socket age after a completed exchange.
    pub age: Duration,
}

#[derive(Default)]
pub(crate) struct Settings {
    capacity: Option<usize>,
    requests: Option<u64>,
    idle: Option<Duration>,
    age: Option<Duration>,
}

impl Settings {
    pub(crate) fn apply(&mut self, node: &Directive) -> Result<bool, ConfigError> {
        let name = node.name.value.as_slice();
        if !matches!(
            name,
            b"keepalive" | b"keepalive_requests" | b"keepalive_timeout" | b"keepalive_time"
        ) {
            if self.capacity.is_some() && matches!(name, b"hash" | b"least_conn" | b"ip_hash") {
                return Err(error(node, "declare the balancing method before keepalive"));
            }
            return Ok(false);
        }
        let invalid = || {
            error(
                node,
                "specify a single valid upstream keepalive setting; use a positive cache size",
            )
        };
        let [word] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        if node.children.is_some() {
            return Err(invalid());
        }
        let count = || crate::upstream::count(&word.value).ok_or_else(invalid);
        let duration = || crate::duration::milliseconds(&word.value).ok_or_else(invalid);
        let duplicate = match name {
            b"keepalive" => self
                .capacity
                .replace(
                    usize::try_from(count()?)
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(invalid)?,
                )
                .is_some(),
            b"keepalive_requests" => self.requests.replace(count()?).is_some(),
            b"keepalive_timeout" => self.idle.replace(duration()?).is_some(),
            _ => self.age.replace(duration()?).is_some(),
        };
        if duplicate {
            return Err(error(node, "declare each upstream keepalive setting once"));
        }
        Ok(true)
    }

    pub(crate) fn finish(self) -> Option<Keepalive> {
        Some(Keepalive {
            capacity: self.capacity?,
            requests: self.requests.unwrap_or(1000),
            idle: self.idle.unwrap_or(Duration::from_secs(60)),
            age: self.age.unwrap_or(Duration::from_secs(3600)),
        })
    }
}
