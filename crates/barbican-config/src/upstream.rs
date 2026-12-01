//! Named groups of numeric TCP origins.
use crate::{ConfigError, Directive, static_config::error};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

/// Configured destination of a proxy location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// An individual IP address and port.
    Socket(SocketAddr),
    /// An absolute Unix-domain HTTP socket.
    Unix(Arc<std::path::Path>),
    /// A named group shared across referring locations.
    Group(Arc<UpstreamGroup>),
}

/// Peer selection method for a named upstream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    /// Smooth weighted round robin.
    #[default]
    RoundRobin,
    /// Fewest active connections relative to configured weight.
    LeastConn,
    /// Stable origin based on client address.
    IpHash,
    /// Hash a request key. Consistent mode uses a ketama ring.
    Hash {
        /// Compiled literal and variable fragments.
        key: Vec<crate::ProxyHeaderValue>,
        /// Maintain stable assignments when peers are added or removed.
        consistent: bool,
    },
}

/// Configured peers in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamGroup {
    /// Selection algorithm shared by the group.
    pub balance: Balance,
    /// Idle connection cache for this group.
    pub keepalive: Option<crate::Keepalive>,
    /// Case-insensitive lookup key.
    pub name: String,
    /// Primary and standby entries, including disabled ones.
    pub peers: Vec<Peer>,
}

/// One origin within a named group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Exact configured server spelling used for consistent hash points.
    pub identity: String,
    /// Numeric TCP socket.
    pub address: SocketAddr,
    /// Relative weight for smooth weighted round robin.
    pub weight: u32,
    /// Failed attempts before temporary exclusion, or zero to disable accounting.
    pub max_fails: u64,
    /// Failure window and period before another probe.
    pub fail_timeout: std::time::Duration,
    /// Maximum simultaneous origin exchanges, or zero for unlimited.
    pub max_conns: u64,
    /// Use only when no primary is available.
    pub backup: bool,
    /// Administratively disabled peer.
    pub down: bool,
}

#[derive(Default)]
pub(crate) struct Groups {
    pub(crate) tcp: HashMap<String, Arc<UpstreamGroup>>,
    pub(crate) local: HashMap<String, crate::fastcgi::Target>,
}

pub(crate) fn groups(nodes: &[Directive], maps: &crate::HttpMaps) -> Result<Groups, ConfigError> {
    let mut groups = Groups::default();
    let mut ring_weights = 4096_u32;
    for node in nodes.iter().filter(|n| n.name.value == b"upstream") {
        let [word] = node.arguments.as_slice() else {
            return Err(error(node, "specify one literal upstream name"));
        };
        let name = std::str::from_utf8(&word.value)
            .ok()
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            })
            .ok_or_else(|| error(node, "use an ASCII upstream name without a port"))?
            .to_ascii_lowercase();
        let children = node
            .children
            .as_ref()
            .ok_or_else(|| error(node, "declare server entries inside the upstream block"))?;
        if groups.local.contains_key(&name) || groups.tcp.contains_key(&name) {
            return Err(error(node, "declare an upstream name only once"));
        }
        let has_unix = children.iter().any(|d| {
            d.name.value == b"server"
                && d.arguments
                    .first()
                    .is_some_and(|w| w.value.starts_with(b"unix:"))
        });
        if let Some(target) = crate::fastcgi::local_group(node, &name, children, has_unix)? {
            groups.local.insert(name.clone(), target);
        }
        if has_unix {
            continue;
        }
        let mut balance = Balance::default();
        let mut peers = Vec::new();
        let mut keepalive = crate::upstream_keepalive::Settings::default();
        for child in children {
            if keepalive.apply(child)? {
                continue;
            }
            if matches!(child.name.value.as_slice(), b"least_conn" | b"ip_hash") {
                if child.children.is_some() || !child.arguments.is_empty() {
                    return Err(error(
                        child,
                        "use the balancing directive without arguments followed by a semicolon",
                    ));
                }
                balance = if child.name.value == b"least_conn" {
                    Balance::LeastConn
                } else {
                    Balance::IpHash
                };
            } else if child.name.value == b"hash" {
                balance = hash(child, maps)?;
            } else {
                if peers.len() >= 64 {
                    return Err(error(child, "use at most 64 servers per upstream"));
                }
                peers.push(peer(child)?);
            }
        }
        if peers.iter().all(|p| p.backup) {
            return Err(error(node, "declare at least one primary upstream server"));
        }
        if matches!(
            balance,
            Balance::Hash {
                consistent: true,
                ..
            }
        ) {
            ring_weights = ring_weights
                .checked_sub(peers.iter().map(|p| p.weight).sum())
                .ok_or_else(|| {
                    error(
                        node,
                        "keep the total weight across consistent hash rings at or below 4096",
                    )
                })?;
        }
        if matches!(balance, Balance::IpHash | Balance::Hash { .. })
            && peers.iter().any(|peer| peer.backup)
        {
            return Err(error(
                node,
                "use round robin or least_conn for backup servers",
            ));
        }
        let group = Arc::new(UpstreamGroup {
            keepalive: keepalive.finish(),
            balance,
            name: name.clone(),
            peers,
        });
        groups.tcp.insert(name, group);
    }
    Ok(groups)
}

fn peer(node: &Directive) -> Result<Peer, ConfigError> {
    let invalid = || {
        error(
            node,
            "use server with a numeric IP and port, optional weight=1..65535, max_conns, max_fails, fail_timeout, backup or down",
        )
    };
    let (address, flags) = node.arguments.split_first().ok_or_else(invalid)?;
    if node.name.value != b"server" || node.children.is_some() {
        return Err(invalid());
    }
    let identity = std::str::from_utf8(&address.value)
        .map_err(|_| invalid())?
        .to_owned();
    let address = std::str::from_utf8(&address.value)
        .ok()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|a| a.port() != 0)
        .ok_or_else(invalid)?;
    let mut peer = Peer {
        identity,
        address,
        weight: 1,
        max_fails: 1,
        fail_timeout: std::time::Duration::from_secs(10),
        max_conns: 0,
        backup: false,
        down: false,
    };
    for flag in flags {
        match flag.value.as_slice() {
            b"backup" => peer.backup = true,
            b"down" => peer.down = true,
            limit if limit.starts_with(b"max_conns=") => {
                peer.max_conns = count(&limit[b"max_conns=".len()..]).ok_or_else(invalid)?;
            }
            limit if limit.starts_with(b"max_fails=") => {
                peer.max_fails = count(&limit[b"max_fails=".len()..]).ok_or_else(invalid)?;
            }
            duration if duration.starts_with(b"fail_timeout=") => {
                peer.fail_timeout = crate::duration::seconds(&duration[b"fail_timeout=".len()..])
                    .ok_or_else(invalid)?;
            }
            other => {
                peer.weight = other
                    .strip_prefix(b"weight=")
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|n| (1..=65535).contains(n))
                    .ok_or_else(invalid)?;
            }
        }
    }
    Ok(peer)
}

fn hash(node: &Directive, maps: &crate::HttpMaps) -> Result<Balance, ConfigError> {
    let invalid = || {
        error(
            node,
            "specify hash KEY with an optional consistent argument",
        )
    };
    if node.children.is_some() {
        return Err(invalid());
    }
    let (word, rest) = node.arguments.split_first().ok_or_else(invalid)?;
    let consistent = match rest {
        [] => false,
        [flag] if flag.value == b"consistent" => true,
        _ => return Err(invalid()),
    };
    let key = crate::http_map::fragments(node, &word.value)?
        .into_iter()
        .map(|part| maps.proxy_value(node, part))
        .collect::<Result<_, _>>()?;
    Ok(Balance::Hash { key, consistent })
}

pub(crate) fn count(bytes: &[u8]) -> Option<u64> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|n| u64::try_from(n).ok())
}
