//! Compile stream upstream names and exact SNI maps to fixed destinations.
use crate::{
    ConfigError, Directive,
    static_config::{argument, error, set_once},
};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

/// Transport destinations are resolved at configuration time.
#[derive(Clone, Debug)]
pub enum StreamRoute {
    /// Single configured upstream.
    Fixed(SocketAddr),
    /// Exact, case-insensitive SNI entries and a configured fallback.
    Sni(Arc<SniMap>),
}

/// Precompiled server-name routing table.
#[derive(Debug)]
pub struct SniMap {
    entries: BTreeMap<String, SocketAddr>,
    default: SocketAddr,
}

impl SniMap {
    /// Resolve a client-provided name exclusively against configured endpoints.
    #[must_use]
    pub fn select(&self, name: Option<&str>) -> SocketAddr {
        name.and_then(|s| self.entries.get(&s.to_ascii_lowercase()))
            .copied()
            .unwrap_or(self.default)
    }
}

type Groups = BTreeMap<Vec<u8>, SocketAddr>;

fn destination(value: &[u8], node: &Directive, groups: &Groups) -> Result<SocketAddr, ConfigError> {
    groups
        .get(value)
        .copied()
        .or_else(|| super::stream::socket_address(value))
        .ok_or_else(|| {
            error(
                node,
                "specify a numeric loopback destination or a declared single-peer upstream",
            )
        })
}

#[derive(Default)]
pub(super) struct Routes {
    groups: Groups,
    maps: BTreeMap<Vec<u8>, Arc<SniMap>>,
}

impl Routes {
    pub(super) fn compile(nodes: &[Directive]) -> Result<Self, ConfigError> {
        let mut routes = Self::default();
        for group in nodes.iter().filter(|n| n.name.value == b"upstream") {
            let ([name], Some([peer])) = (group.arguments.as_slice(), group.children.as_deref())
            else {
                return Err(error(
                    group,
                    "use a named upstream with exactly one numeric server",
                ));
            };
            if peer.name.value != b"server" || !identifier(&name.value) {
                return Err(error(group, "use a simple upstream name and one server"));
            }
            if routes
                .groups
                .insert(name.value.clone(), super::stream::address(peer)?)
                .is_some()
            {
                return Err(error(group, "use unique stream upstream names"));
            }
        }
        for map in nodes.iter().filter(|n| n.name.value == b"map") {
            let [source, variable] = map.arguments.as_slice() else {
                return Err(error(map, "map the preread server name to a variable"));
            };
            if source.value != b"$ssl_preread_server_name"
                || !variable.value.strip_prefix(b"$").is_some_and(identifier)
            {
                return Err(error(map, "use map $ssl_preread_server_name $variable"));
            }
            let mut entries = BTreeMap::new();
            let mut default = None;
            for row in map
                .children
                .as_deref()
                .ok_or_else(|| error(map, "add a map block"))?
            {
                let target = destination(argument(row)?, row, &routes.groups)?;
                if row.name.value == b"default" {
                    set_once(&mut default, target, row)?;
                } else {
                    let name = std::str::from_utf8(&row.name.value)
                        .ok()
                        .filter(|s| {
                            !s.is_empty()
                                && s.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                        })
                        .ok_or_else(|| {
                            error(row, "use a literal DNS name or default in the stream map")
                        })?;
                    if entries.insert(name.to_ascii_lowercase(), target).is_some() {
                        return Err(error(row, "use a unique SNI key"));
                    }
                }
            }
            let default =
                default.ok_or_else(|| error(map, "configure a default stream destination"))?;
            if routes
                .maps
                .insert(
                    variable.value.clone(),
                    Arc::new(SniMap { entries, default }),
                )
                .is_some()
            {
                return Err(error(map, "use unique stream map variables"));
            }
        }
        Ok(routes)
    }

    pub(super) fn resolve(&self, node: &Directive) -> Result<StreamRoute, ConfigError> {
        let value = argument(node)?;
        if let Some(map) = self.maps.get(value) {
            return Ok(StreamRoute::Sni(Arc::clone(map)));
        }
        Ok(StreamRoute::Fixed(destination(value, node, &self.groups)?))
    }
}

fn identifier(value: &[u8]) -> bool {
    !value.is_empty()
        && value
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}
