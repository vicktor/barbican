//! Verified HTTPS requests with bounded response bodies and wall-clock deadlines.
use crate::Error;
use http::{Request, Response};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use instant_acme::{Account, AccountBuilder, BodyWrapper, BytesResponse, HttpClient};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

#[derive(Clone)]
pub(super) struct Https(Client<HttpsConnector<HttpConnector>, BodyWrapper<Bytes>>);

impl HttpClient for Https {
    fn request(
        &self,
        req: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            if req.uri().scheme_str() != Some("https") {
                return Err("ACME endpoints require HTTPS".into());
            }
            tokio::time::timeout(Duration::from_secs(30), async move {
                let (parts, body) = client
                    .request(req)
                    .await
                    .map_err(|_| instant_acme::Error::from("ACME HTTPS request failed"))?
                    .into_parts();
                let bytes = Limited::new(body, 1024 * 1024)
                    .collect()
                    .await
                    .map_err(|_| instant_acme::Error::from("invalid or oversized ACME response"))?
                    .to_bytes();
                Ok(BytesResponse::from(Response::from_parts(
                    parts,
                    Full::new(bytes),
                )))
            })
            .await
            .map_err(|_| instant_acme::Error::from("ACME HTTPS deadline expired"))?
        })
    }
}

pub(super) fn builder(trust: Option<&[u8]>) -> Result<AccountBuilder, Error> {
    Ok(Account::builder_with_http(Box::new(https(trust)?)))
}

pub(super) fn https(trust: Option<&[u8]>) -> Result<Https, Error> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = trust {
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.map_err(|_| Error::Invalid("invalid CA trust anchor"))?)
                .map_err(|_| Error::Invalid("invalid CA trust anchor"))?;
        }
        if roots.is_empty() {
            return Err(Error::Invalid("missing CA trust anchor"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| Error::Invalid("invalid ACME TLS policy"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_only()
        .enable_http1()
        .build();
    let client = Client::builder(TokioExecutor::new()).build(connector);
    Ok(Https(client))
}

pub(super) fn read_roots(path: &std::path::Path) -> Result<Vec<u8>, Error> {
    use rustix::fs::{Mode, OFlags, open};
    use std::{fs::File, io::Read};
    let f = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !f.metadata()?.is_file() {
        return Err(Error::Invalid("CA bundle must be a regular file"));
    }
    let mut pem = Vec::new();
    f.take(1_048_577).read_to_end(&mut pem)?;
    if pem.len() > 1_048_576 {
        return Err(Error::Invalid("CA bundle exceeds 1 MiB"));
    }
    Ok(pem)
}
