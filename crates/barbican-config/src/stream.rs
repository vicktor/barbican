//! Strict transport server configuration.
use crate::{
    AddressAccess, ConfigError, Directive, duration,
    static_config::{argument, block, error, set_once},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// Socket type used by a stream listener.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamTransport {
    /// An ordered byte stream.
    Tcp,
    /// Message-oriented client sessions.
    Udp,
}

/// A transport relay with operator-configured destinations.
#[derive(Clone, Debug)]
pub struct StreamServer {
    /// Use a datagram listener and preserve client session affinity.
    pub transport: StreamTransport,
    /// Require a PROXY preamble from the frontend peer.
    pub receive_proxy: bool,
    /// Send a v1 PROXY preamble containing the transport endpoints.
    pub send_proxy: bool,
    /// Limits held for the life of each transport session.
    pub limits: Vec<crate::LimitConn>,
    /// Local listening socket.
    pub listen: SocketAddr,
    /// Fixed destination, independent of client bytes.
    pub upstream: crate::StreamRoute,
    /// Inspect an initial TLS `ClientHello` before connecting.
    pub preread: bool,
    /// Time permitted to establish the origin connection.
    pub connect_timeout: Duration,
    /// Maximum idle interval across both directions.
    pub timeout: Duration,
    /// Optional ordered client IP access rules.
    pub access: Option<Arc<AddressAccess>>,
}

pub(super) fn socket_address(value: &[u8]) -> Option<SocketAddr> {
    std::str::from_utf8(value)
        .ok()?
        .parse::<SocketAddr>()
        .ok()
        .filter(|s| s.ip().is_loopback() && s.port() != 0)
}
pub(super) fn address(node: &Directive) -> Result<SocketAddr, ConfigError> {
    socket_address(argument(node)?)
        .ok_or_else(|| error(node, "specify a numeric loopback IP and a nonzero port"))
}
#[derive(Default)]
struct Settings {
    preread: Option<bool>,
    send_proxy: Option<bool>,
    limits: Vec<crate::LimitConn>,
    connect: Option<Duration>,
    idle: Option<Duration>,
    access: Option<Arc<AddressAccess>>,
}

impl Settings {
    fn apply(
        &mut self,
        node: &Directive,
        zones: &[crate::ConnectionZone],
    ) -> Result<(), ConfigError> {
        let slot = match node.name.value.as_slice() {
            b"ssl_preread" | b"proxy_protocol" => {
                let enabled = match argument(node)? {
                    b"on" => true,
                    b"off" => false,
                    _ => return Err(error(node, "use on or off for this stream flag")),
                };
                return set_once(
                    if node.name.value == b"ssl_preread" {
                        &mut self.preread
                    } else {
                        &mut self.send_proxy
                    },
                    enabled,
                    node,
                );
            }
            b"limit_conn" => {
                let rule = crate::LimitConn::parse(node, zones)?;
                if self.limits.iter().any(|r| r.zone == rule.zone) {
                    return Err(error(node, "use each connection zone once per scope"));
                }
                self.limits.push(rule);
                return Ok(());
            }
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
            .filter(|d| !d.is_zero() && *d <= Duration::from_hours(24))
            .ok_or_else(|| error(node, "use a positive timeout no longer than one day"))?;
        set_once(slot, duration, node)
    }
}

fn listen_address(node: &Directive) -> Result<(SocketAddr, bool, bool), ConfigError> {
    if let [value, flag] = node.arguments.as_slice()
        && node.children.is_none()
        && matches!(flag.value.as_slice(), b"udp" | b"proxy_protocol")
    {
        return socket_address(&value.value)
            .map(|a| (a, flag.value == b"udp", flag.value == b"proxy_protocol"))
            .ok_or_else(|| error(node, "specify a numeric loopback UDP address"));
    }
    Ok((address(node)?, false, false))
}

pub(super) fn compile(
    node: &Directive,
    existing: &mut Vec<crate::ConnectionZone>,
    rates: &[crate::RateZone],
) -> Result<Vec<StreamServer>, ConfigError> {
    let children = block(node)?;
    let zones = crate::rate_limit::connection_zones(children, rates)?;
    if zones
        .iter()
        .any(|z| existing.iter().any(|a| a.name == z.name))
        || existing
            .iter()
            .chain(&zones)
            .map(|a| a.bytes)
            .sum::<usize>()
            + rates.iter().map(|r| r.bytes).sum::<usize>()
            > 64 * 1024 * 1024
    {
        return Err(error(
            node,
            "use unique HTTP and stream zone names and at most 64 MiB total",
        ));
    }

    let routes = crate::stream_routes::Routes::compile(children)?;
    let mut defaults = Settings::default();
    for setting in children.iter().filter(|d| {
        !matches!(
            d.name.value.as_slice(),
            b"server" | b"upstream" | b"map" | b"limit_conn_zone"
        )
    }) {
        defaults.apply(setting, &zones)?;
    }
    let mut servers = Vec::new();
    let mut addresses = std::collections::BTreeSet::new();
    for server in children.iter().filter(|d| d.name.value == b"server") {
        let mut settings = Settings::default();
        let mut listen = None;
        let mut upstream = None;
        for d in block(server)? {
            match d.name.value.as_slice() {
                b"listen" => set_once(&mut listen, listen_address(d)?, d)?,
                b"proxy_pass" => set_once(&mut upstream, routes.resolve(d)?, d)?,
                _ => settings.apply(d, &zones)?,
            }
        }
        let (listen, udp, receive_proxy) =
            listen.ok_or_else(|| error(server, "add a stream listen address"))?;
        if !addresses.insert((listen, udp)) {
            return Err(error(server, "use a unique stream listener"));
        }
        let preread = settings.preread.or(defaults.preread).unwrap_or(false);
        let send_proxy = settings.send_proxy.or(defaults.send_proxy).unwrap_or(false);
        if udp && (send_proxy || preread || matches!(upstream, Some(crate::StreamRoute::Sni(_)))) {
            return Err(error(server, "use a fixed UDP origin without TLS preread"));
        }
        let mut limits = if settings.limits.is_empty() {
            defaults.limits.clone()
        } else {
            settings.limits
        };
        for rule in &mut limits {
            rule.zone += existing.len();
        }
        servers.push(StreamServer {
            limits,
            transport: if udp {
                StreamTransport::Udp
            } else {
                StreamTransport::Tcp
            },
            receive_proxy,
            send_proxy,
            listen,
            preread,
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
    existing.extend(zones);
    Ok(servers)
}
