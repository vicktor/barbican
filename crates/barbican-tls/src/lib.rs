//! Server-side TLS for HTTP listeners.
#![forbid(unsafe_code)]

pub mod inventory;
pub mod observation;
mod ocsp;
pub mod probe;
mod sessions;
mod tickets;
pub use sessions::SessionZones;

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::Arc,
};
use tokio_rustls::rustls::{
    self, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
pub use tokio_rustls::server::TlsStream;
use zeroize::Zeroizing;

/// Failure to load public certificates or their associated private key.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The OCSP proof, issuing certificate or trust path is invalid.
    #[error(
        "invalid OCSP response or issuer; check the status, validity and trusted certificate chain"
    )]
    Ocsp,
    /// An authenticated virtual server needs a trust store.
    #[error("ssl_verify_client requires a client CA or trusted CA file")]
    ClientTrust,
    /// A named cache must have a consistent size.
    #[error("TLS session cache zone has conflicting sizes")]
    SessionZone,
    /// The cryptographic provider could not initialize ticket keys.
    #[error("TLS session ticket initialization failed")]
    Tickets,
    /// Certificate inventory filter is invalid.
    #[error("invalid DNS name or IP address")]
    Name,
    /// Opening or reading the configured file failed.
    #[error("reading {0}: {1}")]
    Read(std::path::PathBuf, io::Error),
    /// Malformed, absent or mismatched certificate material.
    #[error("invalid certificate chain or private key for {0}")]
    Invalid(std::path::PathBuf),
}

fn pem(path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    use rustix::fs::{Mode, OFlags, open};
    const LIMIT: usize = 1024 * 1024;
    let read = || -> io::Result<_> {
        let mut file = File::from(open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let stat = file.metadata()?;
        let size = usize::try_from(stat.len())
            .ok()
            .filter(|n| *n <= LIMIT && stat.is_file())
            .ok_or_else(|| io::Error::other("expected a regular PEM file up to 1 MiB"))?;
        let mut bytes = Zeroizing::new(vec![0; size]);
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::other("PEM file changed while reading"));
        }
        Ok(bytes)
    };
    read().map_err(|e| Error::Read(path.into(), e))
}

fn certificate(cert: &Path, key: &Path) -> Result<Arc<rustls::sign::CertifiedKey>, Error> {
    let invalid = || Error::Invalid(cert.into());
    let chain = CertificateDer::pem_slice_iter(&pem(cert)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let key = Zeroizing::new(PrivateKeyDer::from_pem_slice(&pem(key)?).map_err(|_| invalid())?);
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| invalid())?;
    let certified = rustls::sign::CertifiedKey::new(chain, signer);
    certified.keys_match().map_err(|_| invalid())?;
    Ok(Arc::new(certified))
}

/// Complete handshake settings indexed by the same server names used for HTTP routing.
pub struct Listener {
    names: barbican_config::StaticListener,
    servers: Vec<Arc<ServerConfig>>,
}

impl Listener {
    /// Negotiate TLS using the client's requested virtual server.
    ///
    /// # Errors
    /// Returns an error for an invalid handshake or bounded name lookup failure.
    pub async fn accept(
        &self,
        stream: tokio::net::TcpStream,
    ) -> io::Result<TlsStream<tokio::net::TcpStream>> {
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await?;
        let name = start
            .client_hello()
            .server_name()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
        let index = self
            .names
            .server_index(name.as_deref())
            .map_err(io::Error::other)?;
        let config = self
            .servers
            .get(index)
            .ok_or_else(|| io::Error::other("missing TLS virtual server"))?;
        start.into_stream(Arc::clone(config)).await
    }
}

fn suite(cipher: barbican_config::TlsCipher) -> rustls::SupportedCipherSuite {
    use barbican_config::TlsCipher as C;
    use rustls::crypto::aws_lc_rs::cipher_suite as aws;
    match cipher {
        C::EcdsaAes128 => aws::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        C::EcdsaAes256 => aws::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        C::EcdsaChacha => aws::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        C::RsaAes128 => aws::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        C::RsaAes256 => aws::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        C::RsaChacha => aws::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    }
}

fn client_verifier(
    policy: &barbican_config::ClientAuth,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<Arc<dyn rustls::server::danger::ClientCertVerifier>, Error> {
    use rustls::server::WebPkiClientVerifier;
    let mut roots = rustls::RootCertStore::empty();
    let mut hints = Vec::new();
    for (path, advertise) in [(&policy.client_ca, true), (&policy.trusted_ca, false)] {
        let Some(path) = path else { continue };
        let count = roots.len();
        for cert in CertificateDer::pem_slice_iter(&pem(path)?) {
            roots
                .add(cert.map_err(|_| Error::Invalid(path.clone()))?)
                .map_err(|_| Error::Invalid(path.clone()))?;
        }
        if roots.len() == count {
            return Err(Error::Invalid(path.clone()));
        }
        if advertise {
            hints = roots.subjects();
        }
    }
    if policy.mode == barbican_config::ClientVerification::Off {
        return Ok(WebPkiClientVerifier::no_client_auth());
    }
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
        .clear_root_hint_subjects()
        .add_root_hint_subjects(hints)
        .allow_unauthenticated()
        .build()
        .map_err(|_| Error::ClientTrust)
}

fn configured_provider(policy: &barbican_config::TlsPolicy) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !policy.ciphers.is_empty() {
        provider
            .cipher_suites
            .retain(|suite| suite.version() == &rustls::version::TLS13);
        provider
            .cipher_suites
            .extend(policy.ciphers.iter().copied().map(suite));
    }
    provider
}

/// A cipher suite enabled by this virtual host's protocol and provider policy.
pub struct ConfiguredSuite {
    /// Name used for reporting rustls handshakes.
    pub name: String,
    /// Protocol version that negotiates this suite.
    pub version: &'static str,
    /// Whether this suite meets the managed AEAD policy.
    pub approved: bool,
}

fn approved(suite: rustls::CipherSuite) -> bool {
    use rustls::CipherSuite as C;
    matches!(
        suite,
        C::TLS13_AES_128_GCM_SHA256
            | C::TLS13_AES_256_GCM_SHA384
            | C::TLS13_CHACHA20_POLY1305_SHA256
            | C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            | C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            | C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            | C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    )
}

/// Describe the effective provider list before certificate and client selection.
#[must_use]
pub fn configured_suites(
    policy: &barbican_config::TlsPolicy,
    versions: barbican_config::TlsVersions,
) -> Vec<ConfiguredSuite> {
    use barbican_config::TlsVersions;
    configured_provider(policy)
        .cipher_suites
        .into_iter()
        .filter_map(|s| {
            let version = if s.version() == &rustls::version::TLS13 {
                if versions == TlsVersions::V12 {
                    return None;
                }
                "TLSv1.3"
            } else {
                if versions == TlsVersions::V13 {
                    return None;
                }
                "TLSv1.2"
            };
            let cipher = s.suite();
            Some(ConfiguredSuite {
                name: format!("{cipher:?}"),
                version,
                approved: approved(cipher),
            })
        })
        .collect()
}

fn server(
    identity: &barbican_config::TlsIdentity,
    versions: barbican_config::TlsVersions,
    zones: &mut SessionZones,
) -> Result<Arc<ServerConfig>, Error> {
    let key = certificate(&identity.certificate, &identity.key)?;
    let provider = configured_provider(&identity.policy);
    let v12 = [&rustls::version::TLS12];
    let v13 = [&rustls::version::TLS13];
    let provider = Arc::new(provider);
    let verifier = client_verifier(&identity.policy.client_auth, Arc::clone(&provider))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(match versions {
            barbican_config::TlsVersions::V12 => &v12,
            barbican_config::TlsVersions::V13 => &v13,
            barbican_config::TlsVersions::Both => rustls::DEFAULT_VERSIONS,
        })
        .map_err(|_| Error::Invalid(identity.certificate.clone()))?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(ocsp::resolver(key, identity)?);
    let storage = zones.storage(&identity.policy)?;
    if identity.policy.client_auth.mode == barbican_config::ClientVerification::Off {
        config.session_storage = storage;
        if identity.policy.tickets {
            config.ticketer = Arc::new(tickets::Rotating::new(identity.policy.session_timeout)?);
        }
    } else {
        // Require a fresh client proof and chain validity check on every connection.
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }
    config.ignore_client_order = identity.policy.prefer_server;
    if identity.policy.http2 {
        config.alpn_protocols.push(b"h2".to_vec());
    }
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(Arc::new(config))
}

/// Prepare all certificates and policies before publishing the listener.
///
/// # Errors
/// Returns an error if any configured certificate, key or protocol policy is invalid.
pub fn listener(endpoint: &barbican_config::StaticListener) -> Result<Option<Listener>, Error> {
    listener_with_zones(endpoint, &mut SessionZones::default())
}

/// Prepare a listener using session cache budgets shared across a configuration generation.
///
/// # Errors
/// Rejects invalid TLS material or conflicting declarations for a shared cache.
pub fn listener_with_zones(
    endpoint: &barbican_config::StaticListener,
    zones: &mut SessionZones,
) -> Result<Option<Listener>, Error> {
    if endpoint.tls.is_empty() {
        return Ok(None);
    }
    let servers = endpoint
        .tls
        .iter()
        .map(|id| server(id, endpoint.tls_versions, zones))
        .collect::<Result<_, _>>()?;
    Ok(Some(Listener {
        names: endpoint.clone(),
        servers,
    }))
}
