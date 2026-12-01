//! Versioned renewal settings shared by manual and scheduled certificate operations.
use crate::{Error, KeyType};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Where authorizations for this certificate are published.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", deny_unknown_fields, rename_all = "snake_case")]
pub enum Challenge {
    /// Existing daemon HTTP listener or standalone HTTP-01.
    Http,
    /// Standalone TLS-ALPN-01.
    TlsAlpn,
    /// Scoped Cloudflare DNS-01.
    Cloudflare {
        /// Zone name.
        zone: String,
        /// Provider's zone identifier.
        zone_id: String,
        /// Path to a private DNS token file.
        credentials: PathBuf,
    },
}

/// Private v1 renewal record. Secret keys and token contents are stored separately.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Schema version.
    pub version: u8,
    /// Exact ACME directory.
    pub directory: String,
    /// Optional external account binding used at registration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab: Option<crate::eab::Binding>,
    /// Optional PEM root bundle for a private CA.
    pub trust: Option<PathBuf>,
    /// DNS SANs. The first is the deployment name.
    pub names: Vec<String>,
    /// Renewal key type.
    pub key: KeyType,
    /// Authorization configuration.
    pub challenge: Challenge,
    /// True once this client's account has issued the installed certificate.
    pub native: bool,
    /// Skip automatic renewal after a successful explicit revocation.
    #[serde(default)]
    pub revoked: bool,
    /// Explicit deploy executable, invoked without a shell after verification.
    #[serde(default)]
    pub deploy_hook: Option<PathBuf>,
    /// Contact mailbox supplied by the administrator.
    #[serde(default)]
    pub email: Option<String>,
    /// Local origin-form resource to probe after each reload.
    #[serde(default = "root_path")]
    pub health_path: String,
    /// TCP port to add when installing into a plaintext virtual host.
    #[serde(default = "tls_port")]
    pub https_port: u16,
}

fn root_path() -> String {
    "/".into()
}
fn tls_port() -> u16 {
    443
}

impl Profile {
    /// Validate persisted settings before opening any credentials or contacting a CA.
    ///
    /// # Errors
    /// Fails for incompatible versions, malformed names, CA URLs or provider settings.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(binding) = &self.eab {
            binding.validate()?;
        }
        if self.https_port == 0
            || !self.health_path.starts_with('/')
            || self.health_path.starts_with("//")
            || self.health_path.len() > 2048
            || !self
                .health_path
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'#')
            || self.deploy_hook.as_ref().is_some_and(|p| !p.is_absolute())
            || self.email.as_ref().is_some_and(|s| {
                s.len() > 254
                    || !s.contains('@')
                    || !s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+')
                    })
            })
            || self.version != 1
            || !crate::secure_url(&self.directory)
            || self.trust.as_ref().is_some_and(|p| !p.is_absolute())
        {
            return Err(Error::Invalid(
                "invalid renewal profile version, CA or trust path",
            ));
        }
        let dns = matches!(&self.challenge, Challenge::Cloudflare { .. });
        let names = crate::issuance::names(&self.names, dns)?;
        if names.len() != self.names.len() || !self.names.iter().all(|n| names.contains(n)) {
            return Err(Error::Invalid(
                "renewal DNS names must be distinct and lowercase",
            ));
        }
        if let Challenge::Cloudflare {
            zone,
            zone_id,
            credentials,
        } = &self.challenge
            && (!credentials.is_absolute()
                || zone_id.len() != 32
                || !zone_id.bytes().all(|b| b.is_ascii_hexdigit())
                || zone.is_empty()
                || !self.names.iter().all(|name| {
                    let host = name.strip_prefix("*.").unwrap_or(name);
                    host == zone
                        || host
                            .strip_suffix(zone)
                            .is_some_and(|prefix| prefix.ends_with('.'))
                }))
        {
            return Err(Error::Invalid(
                "invalid DNS renewal zone or credential path",
            ));
        }
        Ok(())
    }
}

impl Profile {
    /// Obtain the account against precisely this profile's issuing directory.
    ///
    /// # Errors
    /// Fails for invalid settings, unreadable private trust or a rejected account.
    pub async fn account(&self, state: &std::path::Path) -> Result<instant_acme::Account, Error> {
        self.validate()?;
        let trust = self
            .trust
            .as_deref()
            .map(crate::transport::read_roots)
            .transpose()?;
        let name = self
            .eab
            .as_ref()
            .map_or_else(|| "default".to_owned(), crate::eab::Binding::account_name);
        crate::account_with_binding(
            state,
            &self.directory,
            &name,
            trust.as_deref(),
            self.eab.as_ref(),
        )
        .await
    }

    /// Issue through the selected publisher, using an ARI replacement when the
    /// existing leaf was issued by the same native account.
    ///
    /// # Errors
    /// Returns any account, validation or certificate error. A present but
    /// unauthenticated control endpoint must never trigger standalone fallback.
    pub async fn obtain(
        &self,
        account: &instant_acme::Account,
        socket: &std::path::Path,
        old: Option<&str>,
    ) -> Result<crate::Certificate, Error> {
        self.validate()?;
        let old = if self.native { old } else { None };
        match &self.challenge {
            Challenge::Http
                if std::fs::symlink_metadata(socket)
                    .map_or_else(|e| e.kind() != std::io::ErrorKind::NotFound, |_| true) =>
            {
                crate::issue_daemon_http(account, &self.names, self.key, old, socket).await
            }
            Challenge::Http | Challenge::TlsAlpn => {
                let (port, kind) = if self.challenge == Challenge::Http {
                    (80, crate::StandaloneChallenge::Http)
                } else {
                    (443, crate::StandaloneChallenge::TlsAlpn)
                };
                let listener =
                    tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).await?;
                crate::issue_standalone(account, &self.names, self.key, listener, kind, old).await
            }
            Challenge::Cloudflare {
                zone,
                zone_id,
                credentials,
            } => {
                crate::cloudflare::Cloudflare::new(zone, zone_id, credentials)?
                    .issue(account, &self.names, self.key, old)
                    .await
            }
        }
    }
}
