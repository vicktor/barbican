//! Numeric trust lists and HTTP header selection for the nginx real IP module.
use crate::{ConfigError, Directive, static_config::error};
use http::{HeaderMap, HeaderName};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    fn parse(word: &[u8]) -> Option<Self> {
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
        Some(Self { address, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let shared_bits = match (self.address, ip.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).leading_zeros(),
            _ => return false,
        };
        shared_bits >= u32::from(self.prefix)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Protocol,
    Forwarded,
    Field(HeaderName),
}

impl Source {
    pub(crate) fn parse(node: &Directive, word: &[u8]) -> Result<Self, ConfigError> {
        match word {
            b"X-Forwarded-For" => Ok(Self::Forwarded),
            b"proxy_protocol" => Ok(Self::Protocol),
            _ => HeaderName::from_bytes(word)
                .map(Self::Field)
                .map_err(|_| error(node, "use a literal HTTP client-address header name")),
        }
    }
}

/// Inherited address policy for one HTTP server or location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RealIp {
    networks: Option<Arc<Vec<Network>>>,
    pub(crate) source: Option<Source>,
    pub(crate) recursive: Option<bool>,
}

impl RealIp {
    pub(crate) fn add(&mut self, node: &Directive, word: &[u8]) -> Result<(), ConfigError> {
        let network = Network::parse(word).ok_or_else(|| {
            error(
                node,
                "use a numeric IPv4 or IPv6 address or CIDR in set_real_ip_from",
            )
        })?;
        let nets = Arc::make_mut(self.networks.get_or_insert_with(Arc::default));
        if nets.len() >= 256 {
            return Err(error(node, "use at most 256 trusted networks per scope"));
        }
        nets.push(network);
        Ok(())
    }

    pub(crate) fn inherit(self, parent: &Self) -> Self {
        Self {
            networks: self.networks.or_else(|| parent.networks.clone()),
            source: self.source.or_else(|| parent.source.clone()),
            recursive: self.recursive.or(parent.recursive),
        }
    }

    /// Whether this scope trusts any transport peers.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.networks.is_some()
    }

    /// Select a forwarded numeric address by walking from the trusted transport end.
    #[must_use]
    pub fn client(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
        protocol: Option<IpAddr>,
    ) -> Option<IpAddr> {
        let nets = self.networks.as_ref()?;
        let default = Source::Field(HeaderName::from_static("x-real-ip"));
        let source = self.source.as_ref().unwrap_or(&default);
        let mut selected = None;
        let mut scan = |value: &[u8]| {
            for word in value
                .rsplit(|b| matches!(b, b' ' | b','))
                .filter(|w| !w.is_empty())
            {
                if !nets
                    .iter()
                    .any(|net| net.contains(selected.unwrap_or(peer)))
                {
                    return false;
                }
                let Some(ip) = parse_address(word) else {
                    return false;
                };
                selected = Some(ip);
                if !self.recursive.unwrap_or(false) {
                    return false;
                }
            }
            true
        };
        match source {
            Source::Protocol => {
                return protocol.filter(|_| nets.iter().any(|net| net.contains(peer)));
            }
            Source::Forwarded => {
                let values = headers
                    .get_all("x-forwarded-for")
                    .iter()
                    .collect::<Vec<_>>();
                for v in values.into_iter().rev() {
                    if v.is_empty() || !scan(v.as_bytes()) {
                        break;
                    }
                }
            }
            Source::Field(name) => {
                scan(headers.get(name)?.as_bytes());
            }
        }
        selected
    }
}

fn parse_address(bytes: &[u8]) -> Option<IpAddr> {
    let text = std::str::from_utf8(bytes).ok()?;
    text.parse().ok().or_else(|| {
        let address: SocketAddr = text.parse().ok()?;
        (address.port() != 0 && !text.contains('%')).then(|| address.ip())
    })
}
