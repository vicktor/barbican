//! Serve only the active order's HTTP-01 challenges on a temporary listener.
use crate::Error;
use http::{Method, Request, Response, StatusCode, header::HOST, uri::Authority};
use http_body_util::Full;
use hyper::{body::Bytes, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinSet};

#[derive(Clone, Default)]
pub(super) struct Challenges(Arc<RwLock<BTreeMap<(String, String), Bytes>>>);

impl Challenges {
    pub(super) fn insert(&self, domain: String, token: &str, value: &str) -> Result<(), Error> {
        if !(22..=256).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Error::Invalid("invalid HTTP-01 token"));
        }
        self.0
            .write()
            .map_err(|_| Error::Invalid("unavailable HTTP-01 responder"))?
            .insert(
                (domain, token.to_owned()),
                Bytes::copy_from_slice(value.as_bytes()),
            );
        Ok(())
    }

    fn lookup<B>(&self, request: &Request<B>) -> Option<Bytes> {
        if request.method() != Method::GET
            || request.uri().authority().is_some()
            || request.uri().query().is_some()
        {
            return None;
        }
        let mut hosts = request.headers().get_all(HOST).iter();
        let host: Authority = hosts.next()?.to_str().ok()?.parse().ok()?;
        if hosts.next().is_some() || host.as_str().contains('@') {
            return None;
        }
        let token = request
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")?;
        self.0
            .read()
            .ok()?
            .get(&(host.host().to_ascii_lowercase(), token.to_owned()))
            .cloned()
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
                        let service = service_fn(move |request| {
                            let body = table.lookup(&request);
                            let mut response = Response::new(Full::new(body.clone().unwrap_or_default()));
                            if body.is_none() { *response.status_mut() = StatusCode::NOT_FOUND; }
                            async { Ok::<_, Infallible>(response) }
                        });
                        let connection = http1::Builder::new().max_buf_size(8192).max_headers(32)
                            .keep_alive(false).serve_connection(TokioIo::new(stream), service);
                        let _ = tokio::time::timeout(Duration::from_secs(5), connection).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_http_challenges_are_served() -> Result<(), Box<dyn std::error::Error>> {
        let table = Challenges::default();
        let token = "tokenBase64Url_123456789";
        table.insert("a.test".into(), token, "answer")?;
        let path = format!("/.well-known/acme-challenge/{token}");
        for (host, method, uri, found) in [
            ("A.test:80", "GET", path.as_str(), true),
            ("b.test", "GET", &path, false),
            ("a.test", "POST", &path, false),
            ("a.test", "GET", "/", false),
            ("a.test", "GET", &format!("{path}?extra"), false),
        ] {
            let req = Request::builder()
                .method(method)
                .header(HOST, host)
                .uri(uri)
                .body(())?;
            assert_eq!(table.lookup(&req).is_some(), found);
        }
        Ok(())
    }
}
