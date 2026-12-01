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

/// Prepare an HTTP/1.1 TLS 1.2/1.3 endpoint and verify the certificate/key pair.
///
/// # Errors
/// Returns an error before publication if the chain or key cannot be loaded.
pub fn listener(cert: &Path, key: &Path) -> Result<TlsAcceptor, Error> {
    let invalid = || Error::Invalid(cert.into());
    let chain = CertificateDer::pem_slice_iter(&pem(cert)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let key = Zeroizing::new(PrivateKeyDer::from_pem_slice(&pem(key)?).map_err(|_| invalid())?);
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|_| invalid())?;
    let certified = rustls::sign::CertifiedKey::new(chain, signer);
    certified.keys_match().map_err(|_| invalid())?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| invalid())?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(TlsAcceptor::from(Arc::new(config)))
}
