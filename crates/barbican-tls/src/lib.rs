//! Server-side TLS for HTTP listeners.
#![forbid(unsafe_code)]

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
pub use tokio_rustls::{TlsAcceptor, server::TlsStream};
use zeroize::Zeroizing;

/// Failure to load public certificates or their associated private key.
#[derive(Debug, thiserror::Error)]
pub enum Error {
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

struct Certificates {
    names: barbican_config::StaticListener,
    keys: Vec<Arc<rustls::sign::CertifiedKey>>,
}

impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates")
            .field("count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for Certificates {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = hello
            .server_name()
            .map(|name| name.trim_end_matches('.').to_ascii_lowercase());
        let index = self.names.server_index(name.as_deref()).ok()?;
        self.keys.get(index).cloned()
    }
}

/// Prepare an HTTP/1.1 TLS 1.2/1.3 endpoint and verify each configured certificate/key pair.
///
/// # Errors
/// Returns an error before publication if a chain or key cannot be loaded.
pub fn listener(endpoint: &barbican_config::StaticListener) -> Result<Option<TlsAcceptor>, Error> {
    let Some((first, _)) = endpoint.tls.first() else {
        return Ok(None);
    };
    let keys = endpoint
        .tls
        .iter()
        .map(|(cert, key)| certificate(cert, key))
        .collect::<Result<Vec<_>, _>>()?;
    let resolver = Certificates {
        names: endpoint.clone(),
        keys,
    };
    let v12 = [&rustls::version::TLS12];
    let v13 = [&rustls::version::TLS13];
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(match endpoint.tls_versions {
        barbican_config::TlsVersions::V12 => &v12,
        barbican_config::TlsVersions::V13 => &v13,
        barbican_config::TlsVersions::Both => rustls::DEFAULT_VERSIONS,
    })
    .map_err(|_| Error::Invalid(first.clone()))?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}
