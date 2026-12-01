//! Ordered nginx allow/deny rules for HTTP client addresses.
use crate::{ConfigError, Directive, cidr::Network, static_config::error};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

/// Address-family-specific access lists for one effective HTTP scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressAccess {
    ipv4: Vec<(Network, bool)>,
    ipv6: Vec<(Network, bool)>,
}

impl AddressAccess {
    pub(crate) fn add(slot: &mut Option<Arc<Self>>, node: &Directive) -> Result<(), ConfigError> {
        let rules = Arc::make_mut(slot.get_or_insert_with(Arc::default));
        let invalid = || {
            error(
                node,
                "specify one numeric IP address, CIDR or all for HTTP access",
            )
        };
        let [word] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        if node.children.is_some() {
            return Err(invalid());
        }
        let allow = node.name.value == b"allow";
        if word.value == b"all" {
            rules
                .ipv4
                .push((Network::at(Ipv4Addr::UNSPECIFIED.into(), 0), allow));
            rules
                .ipv6
                .push((Network::at(Ipv6Addr::UNSPECIFIED.into(), 0), allow));
        } else {
            let rule = Network::parse(&word.value).ok_or_else(invalid)?;
            let list = if rule.address.is_ipv4() {
                &mut rules.ipv4
            } else {
                &mut rules.ipv6
            };
            list.push((rule, allow));
        }
        Ok(())
    }

    /// The first matching entry decides. Unmatched addresses are admitted.
    #[must_use]
    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = if self.ipv4.is_empty() {
            ip
        } else {
            ip.to_canonical()
        };
        let list = if ip.is_ipv4() { &self.ipv4 } else { &self.ipv6 };
        list.iter()
            .find(|(network, _)| network.contains_exact(ip))
            .is_none_or(|(_, allow)| *allow)
    }
}
