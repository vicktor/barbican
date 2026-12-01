//! Compile bounded per-client request zones for immediate admission decisions.
use crate::{ConfigError, Directive, static_config::error};
use std::collections::HashSet;

/// Named request state shared by listeners and compatible reloads.
#[derive(Clone, Debug)]
pub struct RateZone {
    /// Zone name used to reuse state on reload.
    pub name: String,
    /// Configured memory budget in bytes.
    pub bytes: usize,
    /// Allowed thousandths of a request per second.
    pub rate: u64,
}

/// Immediate per-IP rate limit effective in one scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitReq {
    /// Index into the generation's configured zones.
    pub zone: usize,
    /// Number of excess requests admitted immediately.
    pub burst: u32,
}

pub(super) fn zones(nodes: &[Directive]) -> Result<Vec<RateZone>, ConfigError> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    let mut budget: usize = 64 * 1024 * 1024;
    for node in nodes.iter().filter(|n| n.name.value == b"limit_req_zone") {
        let invalid = || {
            error(
                node,
                "use limit_req_zone $binary_remote_addr zone=NAME:SIZE rate=NUMBERr/s or NUMBERr/m in http",
            )
        };
        let [key, a, b] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        if key.value != b"$binary_remote_addr" || node.children.is_some() {
            return Err(invalid());
        }
        let (zone, rate) = if a.value.starts_with(b"zone=") {
            (&a.value, &b.value)
        } else {
            (&b.value, &a.value)
        };
        let (name, size) = zone
            .strip_prefix(b"zone=")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| v.split_once(':'))
            .ok_or_else(invalid)?;
        let bytes = crate::proxy_pass::parse_size(size.as_bytes())
            .filter(|n| *n >= 8 * rustix::param::page_size())
            .ok_or_else(invalid)?;
        if name.is_empty()
            || name.len() > 253 + 16
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            || !seen.insert(name.to_owned())
        {
            return Err(invalid());
        }
        budget = budget.checked_sub(bytes).ok_or_else(|| {
            error(
                node,
                "keep the configured limit_req zones within 64 MiB total",
            )
        })?;
        let rate = rate.strip_prefix(b"rate=").ok_or_else(invalid)?;
        let (digits, divisor) = rate.strip_suffix(b"r/m").map_or_else(
            || (rate.strip_suffix(b"r/s").unwrap_or(rate), 1),
            |v| (v, 60),
        );
        let rate = crate::upstream::count(digits)
            .filter(|n| *n > 0 && u32::try_from(*n).is_ok())
            .ok_or_else(invalid)?
            * 1000
            / divisor;
        result.push(RateZone {
            name: name.to_owned(),
            bytes,
            rate,
        });
    }
    Ok(result)
}

impl LimitReq {
    pub(super) fn parse(node: &Directive, zones: &[RateZone]) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use one limit_req zone=NAME, optionally with burst=N nodelay; delayed requests require nginx",
            )
        };
        if node.children.is_some() {
            return Err(invalid());
        }
        let mut zone = None;
        let mut burst = None;
        let mut nodelay = false;
        for word in &node.arguments {
            if let Some(name) = word.value.strip_prefix(b"zone=") {
                let idx = zones
                    .iter()
                    .position(|z| z.name.as_bytes() == name)
                    .ok_or_else(invalid)?;
                if zone.replace(idx).is_some() {
                    return Err(invalid());
                }
            } else if let Some(n) = word.value.strip_prefix(b"burst=") {
                let n = crate::upstream::count(n)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(invalid)?;
                if burst.replace(n).is_some() {
                    return Err(invalid());
                }
            } else if word.value == b"nodelay" && !nodelay {
                nodelay = true;
            } else {
                return Err(invalid());
            }
        }
        if burst.is_some() && !nodelay {
            return Err(invalid());
        }
        Ok(Self {
            zone: zone.ok_or_else(invalid)?,
            burst: burst.unwrap_or(0),
        })
    }
}
