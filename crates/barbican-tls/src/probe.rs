//! Probe a loopback HTTP endpoint and verify the exact certificate installed for its SNI.
use crate::pem;
use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, DigitallySignedStruct, SignatureScheme,
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_name,
        },
        crypto::{verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
        server::ParsedCertificate,
    },
};

#[derive(Debug)]
struct Pin(
    CertificateDer<'static>,
    rustls::crypto::WebPkiSupportedAlgorithms,
);
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end != &self.0 {
            return Err(rustls::Error::General(
                "local endpoint has a different leaf".into(),
            ));
        }
        let parsed = ParsedCertificate::try_from(end)?;
        verify_server_name(&parsed, name)?;
        let (_, cert) = x509_parser::parse_x509_certificate(end)
            .map_err(|_| rustls::Error::General("invalid pinned leaf".into()))?;
        let timestamp = i64::try_from(now.as_secs())
            .map_err(|_| rustls::Error::General("invalid clock".into()))?;
        if timestamp < cert.validity().not_before.timestamp()
            || timestamp > cert.validity().not_after.timestamp()
        {
            return Err(rustls::Error::General(
                "pinned leaf is outside its validity period".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, sig, &self.1)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, sig, &self.1)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.1.supported_schemes()
    }
}

async fn http(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    name: &str,
    path: &str,
) -> io::Result<u16> {
    let request = format!("HEAD {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut line = Vec::new();
    BufReader::new(stream.take(8192))
        .read_until(b'\n', &mut line)
        .await?;
    if !line.ends_with(b"\r\n")
        || !(line.starts_with(b"HTTP/1.1 ") || line.starts_with(b"HTTP/1.0 "))
        || !matches!(
            line.get(9..13),
            Some([b'1'..=b'5', b'0'..=b'9', b'0'..=b'9', b' '])
        )
    {
        return Err(io::Error::other("invalid HTTP health response"));
    }
    Ok(u16::from(line[9] - b'0') * 100
        + u16::from(line[10] - b'0') * 10
        + u16::from(line[11] - b'0'))
}

/// Send a bounded HEAD request on a local socket. For HTTPS the peer must
/// prove ownership of the exact configured leaf for the requested DNS name.
///
/// # Errors
/// Returns an error on an unsafe destination, invalid response or TLS mismatch.
pub async fn health(
    address: SocketAddr,
    name: &str,
    path: &str,
    certificate: Option<&Path>,
) -> io::Result<()> {
    if (200..400).contains(&status(address, name, path, certificate).await?) {
        Ok(())
    } else {
        Err(io::Error::other(
            "local health check requires an HTTP 2xx or 3xx response",
        ))
    }
}

/// Read the HTTP status from a bounded local HEAD probe.
///
/// # Errors
/// Returns an error on an unsafe destination, malformed response or TLS mismatch.
pub async fn status(
    address: SocketAddr,
    name: &str,
    path: &str,
    certificate: Option<&Path>,
) -> io::Result<u16> {
    if !address.ip().is_loopback()
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || !path.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        || name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(io::Error::other("invalid local health target"));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        let stream = tokio::net::TcpStream::connect(address).await?;
        if let Some(path_cert) = certificate {
            let bytes = pem(path_cert).map_err(io::Error::other)?;
            let leaf = CertificateDer::from_pem_slice(&bytes).map_err(io::Error::other)?;
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let verifier = Pin(leaf, provider.signature_verification_algorithms);
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();
            let tls = TlsConnector::from(Arc::new(config))
                .connect(
                    ServerName::try_from(name.to_owned()).map_err(io::Error::other)?,
                    stream,
                )
                .await?;
            http(tls, name, path).await
        } else {
            http(stream, name, path).await
        }
    })
    .await?
}
