//! Observe a site's authenticated HTTPS root response using one TLS version at a time.
use http_body_util::Empty;
use hyper::{Request, Uri, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        self, RootCertStore,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

/// Evidence from a hostname-verified handshake and the root HEAD response.
pub struct Observation {
    /// Actual connected TCP peer.
    pub peer: SocketAddr,
    /// Negotiated cipher suite.
    pub cipher: String,
    /// Whether the negotiated suite meets the managed AEAD baseline.
    pub approved: bool,
    /// HTTP status of the response.
    pub status: u16,
    /// Collected policy fields, preserving duplicates.
    pub headers: hyper::HeaderMap,
}

/// Per-version observations from one operator-selected HTTPS origin.
pub struct Observations {
    /// TLS 1.2 result.
    pub tls12: io::Result<Observation>,
    /// TLS 1.3 result.
    pub tls13: io::Result<Observation>,
}

async fn inspect(
    uri: &Uri,
    resolve: Option<IpAddr>,
    roots: &RootCertStore,
    version: &'static rustls::SupportedProtocolVersion,
) -> io::Result<Observation> {
    let host = uri
        .host()
        .ok_or_else(|| io::Error::other("missing hostname"))?;
    let port = uri.port_u16().unwrap_or(443);
    let name = ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let socket = match resolve {
        Some(ip) => tokio::net::TcpStream::connect((ip, port)).await?,
        None => tokio::net::TcpStream::connect((host, port)).await?,
    };
    let peer = socket.peer_addr()?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .map_err(io::Error::other)?
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(name, socket)
        .await?;
    let cipher = tls
        .get_ref()
        .1
        .negotiated_cipher_suite()
        .ok_or_else(|| io::Error::other("missing negotiated cipher"))?
        .suite();
    let (mut client, connection) = http1::Builder::new()
        .max_buf_size(16384)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    let head = Request::head("/")
        .header(
            "host",
            uri.authority()
                .ok_or_else(|| io::Error::other("missing authority"))?
                .as_str(),
        )
        .header("connection", "close")
        .body(Empty::new())
        .map_err(io::Error::other)?;
    // Drive I/O in the same future so a deadline drops the connection and the request together.
    let response = async { client.send_request(head).await.map_err(io::Error::other) };
    tokio::pin!(response);
    let response = tokio::select! {
        result=&mut response=>result?,
        closed=connection=>{closed.map_err(io::Error::other)?;response.await?}
    };
    Ok(Observation {
        peer,
        cipher: format!("{cipher:?}"),
        approved: super::approved(cipher),
        status: response.status().as_u16(),
        headers: response.into_parts().0.headers,
    })
}

/// Check TLS 1.2 and 1.3 separately at an HTTPS origin. A loopback override preserves SNI and hostname verification.
///
/// # Errors
/// Returns an error for an invalid target or unreadable trust store. Connection and HTTP errors are reported per version.
pub async fn observe(
    url: &str,
    resolve: Option<IpAddr>,
    ca: Option<&Path>,
) -> io::Result<Observations> {
    let uri: Uri = url.parse().map_err(io::Error::other)?;
    if uri.scheme_str() != Some("https")
        || !uri
            .authority()
            .is_some_and(|a| !a.as_str().contains('@') && a.port().is_none_or(|p| p.as_u16() != 0))
        || uri.path() != "/"
        || uri.query().is_some()
        || url.contains('#')
        || resolve.is_some_and(|ip| !ip.is_loopback())
    {
        return Err(io::Error::other(
            "use an HTTPS origin and a loopback address for an optional local resolution override",
        ));
    }
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca {
        let pem = crate::pem(path).map_err(io::Error::other)?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            roots
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
        if roots.is_empty() {
            return Err(io::Error::other("empty CA bundle"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let check = async |version| {
        tokio::time::timeout(
            Duration::from_secs(8),
            inspect(&uri, resolve, &roots, version),
        )
        .await
        .map_err(io::Error::other)?
    };
    let tls12 = check(&rustls::version::TLS12).await;
    let tls13 = check(&rustls::version::TLS13).await;
    Ok(Observations { tls12, tls13 })
}
