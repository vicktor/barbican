//! Longest-prefix address classification for the HTTP geo directive.
use crate::{ConfigError, Directive, ProxyHeaderValue, cidr::Network, static_config::error};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Debug)]
pub(crate) struct Geo {
    pub(crate) source: ProxyHeaderValue,
    rows: HashMap<Network, Vec<u8>>,
    v4_prefixes: Vec<u8>,
    v6_prefixes: Vec<u8>,
}

impl Geo {
    pub(crate) fn compile(node: &Directive, source: ProxyHeaderValue) -> Result<Self, ConfigError> {
        let mut rows = HashMap::new();
        let children = node
            .children
            .as_ref()
            .ok_or_else(|| error(node, "provide a geo block with CIDR rows"))?;
        for row in children {
            Self::add_row(&mut rows, node, row).map_err(|e| e.at_row(row))?;
        }
        let mut v4_prefixes = Vec::new();
        let mut v6_prefixes = Vec::new();
        for key in rows.keys() {
            if key.address.is_ipv4() {
                &mut v4_prefixes
            } else {
                &mut v6_prefixes
            }
            .push(key.prefix);
        }
        for lengths in [&mut v4_prefixes, &mut v6_prefixes] {
            lengths.sort_unstable_by(|a, b| b.cmp(a));
            lengths.dedup();
        }
        Ok(Self {
            source,
            rows,
            v4_prefixes,
            v6_prefixes,
        })
    }

    fn add_row(
        rows: &mut HashMap<Network, Vec<u8>>,
        node: &Directive,
        row: &Directive,
    ) -> Result<(), ConfigError> {
        let [value] = row.arguments.as_slice() else {
            return Err(error(
                node,
                "use a numeric network and value, default VALUE or delete NETWORK",
            ));
        };
        if row.children.is_some() {
            return Err(error(node, "terminate each geo row with a semicolon"));
        }
        if row.name.value == b"default" {
            for ip in [
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            ] {
                rows.insert(Network::at(ip, 0), value.value.clone());
            }
        } else if row.name.value == b"delete" {
            let key = Network::parse(&value.value)
                .ok_or_else(|| error(node, "delete a numeric network from the geo table"))?;
            if rows.remove(&key).is_none() {
                return Err(error(
                    node,
                    "delete a network already defined in this geo table",
                ));
            }
        } else {
            let key = Network::parse(&row.name.value).ok_or_else(|| {
                error(
                    node,
                    "use numeric IPv4 or IPv6 addresses and CIDRs as geo keys",
                )
            })?;
            rows.insert(key, value.value.clone());
        }
        Ok(())
    }

    pub(crate) fn select(&self, source: &[u8]) -> &[u8] {
        let ip = std::str::from_utf8(source)
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map_or(IpAddr::V4(Ipv4Addr::BROADCAST), |v| v.to_canonical());
        let lengths = if ip.is_ipv4() {
            &self.v4_prefixes
        } else {
            &self.v6_prefixes
        };
        lengths
            .iter()
            .find_map(|&len| self.rows.get(&Network::at(ip, len)))
            .map_or(&[], Vec::as_slice)
    }
}
