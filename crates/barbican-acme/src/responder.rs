//! Bound per-order challenge listeners.
use crate::{Error, http01, tls_alpn};
use instant_acme::{ChallengeType, KeyAuthorization};
use std::time::Duration;
use tokio::{net::TcpListener, task::JoinSet};

/// Domain validation protocol for a temporary standalone listener.
#[derive(Clone, Copy)]
pub enum StandaloneChallenge {
    /// Serve token responses on HTTP (normally port 80).
    Http,
    /// Serve challenge certificates on TLS (normally port 443).
    TlsAlpn,
}

#[derive(Clone)]
pub(super) enum Responder {
    Http(http01::Challenges),
    Tls(tls_alpn::Challenges),
}

impl Responder {
    pub(super) fn new(kind: StandaloneChallenge) -> Result<Self, Error> {
        Ok(match kind {
            StandaloneChallenge::Http => Self::Http(http01::Challenges::default()),
            StandaloneChallenge::TlsAlpn => Self::Tls(tls_alpn::Challenges::new()?),
        })
    }

    pub(super) fn kind(&self) -> ChallengeType {
        match self {
            Self::Http(_) => ChallengeType::Http01,
            Self::Tls(_) => ChallengeType::TlsAlpn01,
        }
    }

    pub(super) fn insert(
        &self,
        name: String,
        token: &str,
        key: &KeyAuthorization,
    ) -> Result<(), Error> {
        match self {
            Self::Http(table) => table.insert(name, token, key.as_str()),
            Self::Tls(table) => table.insert(
                name,
                key.digest()
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::Invalid("invalid challenge digest"))?,
            ),
        }
    }

    pub(super) async fn serve(&self, listener: TcpListener) -> Result<(), Error> {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = clients.join_next(), if !clients.is_empty() => {}
                socket = listener.accept(), if clients.len() < 32 => {
                    let stream = socket?.0;
                    let table = self.clone();
                    clients.spawn(async move {
                        let _ = tokio::time::timeout(Duration::from_secs(5), async {
                            match table {
                                Self::Http(table) => table.accept(stream).await,
                                Self::Tls(table) => table.accept(stream).await,
                            }
                        }).await;
                    });
                }
            }
        }
    }
}
