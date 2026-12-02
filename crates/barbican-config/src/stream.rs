//! Strict transport server configuration.
use crate::{
    AddressAccess, ConfigError, Directive, duration,
    static_config::{argument, block, error, set_once},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// A TCP relay with an operator-configured destination.
#[derive(Clone, Debug)]
pub struct StreamServer {
    /// Local listening socket.
    pub listen: SocketAddr,
    /// Fixed destination, independent of client bytes.
    pub upstream: SocketAddr,
    /// Time permitted to establish the origin connection.
    pub connect_timeout: Duration,
    /// Maximum idle interval across both directions.
    pub timeout: Duration,
    /// Optional ordered client IP access rules.
    pub access: Option<Arc<AddressAccess>>,
}

fn address(node: &Directive) -> Result<SocketAddr, ConfigError> {
    std::str::from_utf8(argument(node)?)
        .ok()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|s| s.ip().is_loopback() && s.port() != 0)
        .ok_or_else(|| error(node, "specify a numeric loopback IP and a nonzero port"))
}

#[derive(Default)]
struct Settings {
    connect: Option<Duration>,
    idle: Option<Duration>,
    access: Option<Arc<AddressAccess>>,
}

impl Settings {
    fn apply(&mut self, node: &Directive) -> Result<(), ConfigError> {
        let slot = match node.name.value.as_slice() {
            b"allow" | b"deny" => return AddressAccess::add(&mut self.access, node),
            b"proxy_connect_timeout" => &mut self.connect,
            b"proxy_timeout" => &mut self.idle,
            _ => {
                return Err(error(
                    node,
                    "use a supported stream setting or retain nginx for this directive",
                ));
            }
        };
        let duration = duration::milliseconds(argument(node)?)
            .filter(|d| !d.is_zero() && d.as_secs() <= 86400)
            .ok_or_else(|| error(node, "use a positive timeout no longer than one day"))?;
        set_once(slot, duration, node)
    }
}

pub(super) fn compile(node: &Directive) -> Result<Vec<StreamServer>, ConfigError> {
    let children = block(node)?;
    let mut defaults = Settings::default();
    for setting in children.iter().filter(|d| d.name.value != b"server") {
        defaults.apply(setting)?;
    }
    let mut servers = Vec::new();
    let mut addresses = std::collections::BTreeSet::new();
    for server in children.iter().filter(|d| d.name.value == b"server") {
        let mut settings = Settings::default();
        let mut listen = None;
        let mut upstream = None;
        for d in block(server)? {
            match d.name.value.as_slice() {
                b"listen" => set_once(&mut listen, address(d)?, d)?,
                b"proxy_pass" => set_once(&mut upstream, address(d)?, d)?,
                _ => settings.apply(d)?,
            }
        }
        let listen = listen.ok_or_else(|| error(server, "add a stream listen address"))?;
        if !addresses.insert(listen) {
            return Err(error(server, "use a unique stream listener"));
        }
        servers.push(StreamServer {
            listen,
            upstream: upstream
                .ok_or_else(|| error(server, "add a stream proxy_pass destination"))?,
            connect_timeout: settings
                .connect
                .or(defaults.connect)
                .unwrap_or(Duration::from_secs(60)),
            timeout: settings
                .idle
                .or(defaults.idle)
                .unwrap_or(Duration::from_secs(600)),
            access: settings.access.or_else(|| defaults.access.clone()),
        });
    }
    if servers.is_empty() {
        return Err(error(node, "add a stream server block"));
    }
    Ok(servers)
}
