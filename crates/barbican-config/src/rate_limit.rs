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
        let (name, bytes) = zone_size(zone).ok_or_else(invalid)?;
        if !seen.insert(name.to_owned()) {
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

fn zone_size(value: &[u8]) -> Option<(&str, usize)> {
    let (name, size) = std::str::from_utf8(value.strip_prefix(b"zone=")?)
        .ok()?
        .split_once(':')?;
    if name.is_empty()
        || name.len() > 269
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return None;
    }
    let bytes = crate::proxy_pass::parse_size(size.as_bytes())?;
    (bytes >= 8 * rustix::param::page_size()).then_some((name, bytes))
}

/// Binary-address zone shared by all listeners in a daemon.
#[derive(Clone, Debug)]
pub struct ConnectionZone {
    /// Name used by `limit_conn` and compatible reloads.
    pub name: String,
    /// Memory budget for active clients.
    pub bytes: usize,
}

/// Effective simultaneous request count per address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitConn {
    /// Index into the configured connection zones.
    pub zone: usize,
    /// Maximum concurrent requests per address.
    pub maximum: u16,
}

pub(super) fn connection_zones(
    nodes: &[Directive],
    rates: &[RateZone],
) -> Result<Vec<ConnectionZone>, ConfigError> {
    let mut budget = 64 * 1024 * 1024 - rates.iter().map(|z| z.bytes).sum::<usize>();
    let mut zones = Vec::new();
    let mut names: HashSet<_> = rates.iter().map(|z| z.name.as_str()).collect();
    for node in nodes.iter().filter(|n| n.name.value == b"limit_conn_zone") {
        let invalid = || {
            error(
                node,
                "use limit_conn_zone $binary_remote_addr zone=UNIQUE_NAME:SIZE in http",
            )
        };
        let [key, spec] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        let (name, bytes) = zone_size(&spec.value).ok_or_else(invalid)?;
        if node.children.is_some() || key.value != b"$binary_remote_addr" || !names.insert(name) {
            return Err(invalid());
        }
        budget = budget.checked_sub(bytes).ok_or_else(|| {
            error(
                node,
                "keep request and connection zones within 64 MiB total",
            )
        })?;
        zones.push(ConnectionZone {
            name: name.to_owned(),
            bytes,
        });
    }
    Ok(zones)
}

impl LimitConn {
    pub(super) fn parse(node: &Directive, zones: &[ConnectionZone]) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use limit_conn NAME COUNT with a declared connection zone and a count from 1 to 65535",
            )
        };
        let [name, maximum] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        if node.children.is_some() {
            return Err(invalid());
        }
        let zone = zones
            .iter()
            .position(|z| z.name.as_bytes() == name.value)
            .ok_or_else(invalid)?;
        let maximum = crate::upstream::count(&maximum.value)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        Ok(Self { zone, maximum })
    }
}
