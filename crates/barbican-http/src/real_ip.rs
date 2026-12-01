//! Keep forwarded client identity local to a single HTTP exchange.
use barbican_config::RealIp;
use hyper::http::request::Parts;
use std::{
    net::IpAddr,
    sync::{Arc, OnceLock},
};

#[derive(Clone)]
pub(super) struct Identity {
    pub(super) peer: IpAddr,
    client: Arc<OnceLock<IpAddr>>,
}

impl Identity {
    pub(super) fn new(peer: IpAddr) -> Self {
        Self {
            peer,
            client: Arc::default(),
        }
    }
    pub(super) fn effective(&self) -> IpAddr {
        self.client.get().copied().unwrap_or(self.peer)
    }
    pub(super) fn apply(policy: &RealIp, parts: &mut Parts) {
        if let Some(identity) = parts.extensions.get::<Self>()
            && identity.client.get().is_none()
            && let Some(address) = policy.client(
                identity.peer,
                &parts.headers,
                parts
                    .extensions
                    .get::<Arc<crate::proxy_protocol::Addresses>>()
                    .map(|a| a.source),
            )
        {
            let _ = identity.client.set(address);
            parts.extensions.insert(address);
        }
    }
}
