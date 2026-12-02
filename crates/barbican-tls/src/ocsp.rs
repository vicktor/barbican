//! Per-identity OCSP. Handshakes can use the current proof while its replacement is fetched.
mod proof;
use crate::{Error, pem};
use barbican_config::TlsIdentity;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Uri, body::Bytes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, UnixTime, pem::PemObject},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::{CertifiedKey, SingleCertAndKey},
};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::OID_PKIX_ACCESS_DESCRIPTOR_OCSP,
};

const LIMIT: usize = 64 * 1024;
static FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

#[derive(Debug)]
struct Status {
    key: Arc<CertifiedKey>,
    expires: u64,
}

#[derive(Debug)]
struct Remote {
    uri: Uri,
    body: Bytes,
    issuer: CertificateDer<'static>,
}

#[derive(Debug)]
struct State {
    status: Option<Status>,
    retry: Instant,
}

#[derive(Debug)]
struct Resolver {
    key: Arc<CertifiedKey>,
    remote: Option<Arc<Remote>>,
    state: Arc<Mutex<State>>,
}

impl Remote {
    async fn fetch(&self, key: &CertifiedKey) -> Option<Status> {
        let req = Request::post(self.uri.clone())
            .header("content-type", "application/ocsp-request")
            .header("accept", "application/ocsp-response")
            .body(Full::new(self.body.clone()))
            .ok()?;
        let client = Client::builder(TokioExecutor::new()).build_http();
        let reply = client.request(req).await.ok()?;
        if reply.status() != hyper::StatusCode::OK {
            return None;
        }
        let bytes = Limited::new(reply.into_body(), LIMIT)
            .collect()
            .await
            .ok()?
            .to_bytes();
        status(key, &self.issuer, &bytes)
    }
}

fn status(key: &CertifiedKey, issuer: &[u8], bytes: &[u8]) -> Option<Status> {
    let expires = proof::expires(bytes, key.cert.first()?, issuer, UnixTime::now().as_secs())?;
    let mut stapled = key.clone();
    stapled.ocsp = Some(bytes.to_owned());
    Some(Status {
        key: Arc::new(stapled),
        expires,
    })
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Ok(mut state) = self.state.lock() else {
            return Some(self.key.clone());
        };
        if let Some(remote) = &self.remote
            && Instant::now() >= state.retry
            && let Ok(handle) = tokio::runtime::Handle::try_current()
            && let Ok(permit) = FETCHES.try_acquire()
        {
            state.retry = Instant::now() + Duration::from_secs(30);
            let (remote, key, shared) = (remote.clone(), self.key.clone(), self.state.clone());
            handle.spawn(async move {
                let _permit = permit;
                let fresh = tokio::time::timeout(Duration::from_secs(5), remote.fetch(&key))
                    .await
                    .ok()
                    .flatten();
                if let Ok(mut state) = shared.lock() {
                    if let Some(status) = fresh {
                        let ttl = status.expires.saturating_sub(UnixTime::now().as_secs());
                        state.retry =
                            Instant::now() + Duration::from_secs((ttl / 2).clamp(1, 3600));
                        state.status = Some(status);
                    } else {
                        state.status = None;
                        tracing::warn!(
                            "OCSP refresh failed; serving the certificate without a staple"
                        );
                    }
                }
            });
        }
        let now = UnixTime::now().as_secs();
        Some(
            state
                .status
                .as_ref()
                .filter(|s| s.expires > now)
                .map_or(&self.key, |s| &s.key)
                .clone(),
        )
    }
}

pub(super) fn resolver(
    key: Arc<CertifiedKey>,
    identity: &TlsIdentity,
) -> Result<Arc<dyn ResolvesServerCert>, Error> {
    let policy = &identity.policy.stapling;
    if !policy.enabled {
        return Ok(Arc::new(SingleCertAndKey::from(key)));
    }
    let leaf_der = key.cert.first().ok_or(Error::Ocsp)?;
    let leaf = proof::parse(leaf_der).ok_or(Error::Ocsp)?;
    let uri = leaf.extensions().iter().find_map(|ext| {
        let ParsedExtension::AuthorityInfoAccess(info) = ext.parsed_extension() else {
            return None;
        };
        info.accessdescs.iter().find_map(|d| {
            let GeneralName::URI(value) = d.access_location else {
                return None;
            };
            let uri = value.parse::<Uri>().ok()?;
            (d.access_method == OID_PKIX_ACCESS_DESCRIPTOR_OCSP
                && uri.scheme_str() == Some("http")
                && uri.authority().is_some_and(|a| !a.as_str().contains('@')))
            .then_some(uri)
        })
    });
    if policy.file.is_none() && uri.is_none() {
        tracing::warn!("certificate has no HTTP OCSP responder; serving without a staple");
        return Ok(Arc::new(SingleCertAndKey::from(key)));
    }
    let mut trusted = Vec::new();
    if let Some(path) = &identity.policy.client_auth.trusted_ca {
        trusted = CertificateDer::pem_slice_iter(&pem(path)?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::Ocsp)?;
    }
    if policy.verify {
        let mut roots = rustls::RootCertStore::empty();
        for cert in &trusted {
            roots.add(cert.clone()).map_err(|_| Error::Ocsp)?;
        }
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(leaf_der).map_err(|_| Error::Ocsp)?,
            &roots,
            &key.cert[1..],
            UnixTime::now(),
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .all,
        )
        .map_err(|_| Error::Ocsp)?;
    }
    let (issuer_der, issuer) = key.cert[1..]
        .iter()
        .chain(&trusted)
        .find_map(|der| {
            let issuer = proof::parse(der)?;
            crate::inventory::issued_by(&leaf, &issuer).then_some((der, issuer))
        })
        .ok_or(Error::Ocsp)?;
    let (initial, remote) = if let Some(file) = &policy.file {
        let result = status(&key, issuer_der, &pem(file)?).ok_or(Error::Ocsp)?;
        (Some(result), None)
    } else {
        let remote = Remote {
            uri: uri.ok_or(Error::Ocsp)?,
            body: proof::request(&leaf, &issuer).ok_or(Error::Ocsp)?.into(),
            issuer: issuer_der.clone(),
        };
        (None, Some(Arc::new(remote)))
    };
    Ok(Arc::new(Resolver {
        key,
        remote,
        state: Arc::new(Mutex::new(State {
            status: initial,
            retry: Instant::now(),
        })),
    }))
}
