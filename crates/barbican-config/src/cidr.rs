//! Numeric networks shared by trusted peer lists and geo prefix tables.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Network {
    pub(crate) address: IpAddr,
    pub(crate) prefix: u8,
}

impl Network {
    pub(crate) fn parse(word: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(word).ok()?;
        let (address, prefix) = text
            .split_once('/')
            .map_or((text, None), |(a, n)| (a, Some(n)));
        let address: IpAddr = address.parse().ok()?;
        let bits = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => bits,
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => {
                n.parse::<u8>().ok().filter(|n| *n <= bits)?
            }
            Some(_) => return None,
        };
        Some(Self::at(address, prefix))
    }

    pub(crate) fn at(address: IpAddr, prefix: u8) -> Self {
        let address = match address {
            IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from_bits(
                ip.to_bits() & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0),
            )),
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(
                ip.to_bits() & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0),
            )),
        };
        Self { address, prefix }
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        self.contains_exact(ip.to_canonical())
    }

    pub(crate) fn contains_exact(&self, ip: IpAddr) -> bool {
        let shared_bits = match (self.address, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        shared_bits >= u32::from(self.prefix)
    }
}
