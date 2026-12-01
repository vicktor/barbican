//! Named groups of numeric TCP origins.
use crate::{ConfigError, Directive, static_config::error};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

/// Configured destination of a proxy location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Endpoint {
    /// An individual IP address and port.
    Socket(SocketAddr),
    /// A named group shared across referring locations.
    Group(Arc<UpstreamGroup>),
}

/// Peer selection method for a named upstream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    /// Smooth weighted round robin.
    #[default]
    RoundRobin,
    /// Fewest active connections relative to configured weight.
    LeastConn,
    /// Stable origin based on client address.
    IpHash,
}

/// Configured peers in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamGroup {
    /// Selection algorithm shared by the group.
    pub balance: Balance,
    /// Case-insensitive lookup key.
    pub name: String,
    /// Primary and standby entries, including disabled ones.
    pub peers: Vec<Peer>,
}

/// One origin within a named group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// Numeric TCP socket.
    pub address: SocketAddr,
    /// Relative weight for smooth weighted round robin.
    pub weight: u32,
    /// Maximum simultaneous origin exchanges, or zero for unlimited.
    pub max_conns: u64,
    /// Use only when no primary is available.
    pub backup: bool,
    /// Administratively disabled peer.
    pub down: bool,
}

pub(crate) type Groups = HashMap<String, Arc<UpstreamGroup>>;

pub(crate) fn groups(nodes: &[Directive]) -> Result<Groups, ConfigError> {
    let mut groups = Groups::new();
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
        let mut balance = Balance::default();
        let mut peers = Vec::new();
        for child in children {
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
        if balance == Balance::IpHash && peers.iter().any(|peer| peer.backup) {
            return Err(error(
                node,
                "use round robin or least_conn for backup servers",
            ));
        }
        let group = Arc::new(UpstreamGroup {
            balance,
            name: name.clone(),
            peers,
        });
        if groups.insert(name, group).is_some() {
            return Err(error(node, "declare an upstream name only once"));
        }
    }
    Ok(groups)
}

fn peer(node: &Directive) -> Result<Peer, ConfigError> {
    let invalid = || {
        error(
            node,
            "use server with a numeric IP and port, optional weight=1..65535, max_conns=number, backup or down",
        )
    };
    let (address, flags) = node.arguments.split_first().ok_or_else(invalid)?;
    if node.name.value != b"server" || node.children.is_some() {
        return Err(invalid());
    }
    let address = std::str::from_utf8(&address.value)
        .ok()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|a| a.port() != 0)
        .ok_or_else(invalid)?;
    let mut peer = Peer {
        address,
        weight: 1,
        max_conns: 0,
        backup: false,
        down: false,
    };
    for flag in flags {
        match flag.value.as_slice() {
            b"backup" => peer.backup = true,
            b"down" => peer.down = true,
            limit if limit.starts_with(b"max_conns=") => {
                let digits = &limit[b"max_conns=".len()..];
                peer.max_conns = std::str::from_utf8(digits)
                    .ok()
                    .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|s| s.parse::<i64>().ok())
                    .and_then(|n| u64::try_from(n).ok())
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
