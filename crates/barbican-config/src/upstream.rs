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

/// Configured peers in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamGroup {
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
            .filter(|c| (1..=64).contains(&c.len()))
            .ok_or_else(|| {
                error(
                    node,
                    "declare between one and 64 server entries in an upstream block",
                )
            })?;
        let peers = children.iter().map(peer).collect::<Result<Vec<_>, _>>()?;
        if peers.iter().all(|p| p.backup) {
            return Err(error(node, "declare at least one primary upstream server"));
        }
        let group = Arc::new(UpstreamGroup {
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
            "use server with a numeric IP and port, optional weight=1..65535, backup or down",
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
        backup: false,
        down: false,
    };
    for flag in flags {
        match flag.value.as_slice() {
            b"backup" => peer.backup = true,
            b"down" => peer.down = true,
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
