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
};
use tokio::net::TcpStream;

#[derive(Clone, Default)]
pub(super) struct Challenges(Arc<RwLock<BTreeMap<(String, String), Bytes>>>);

pub(super) fn validate_token(token: &str) -> Result<(), Error> {
    if !(22..=256).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(Error::Invalid("invalid HTTP-01 token"));
    }
    Ok(())
}

impl Challenges {
    pub(super) fn insert(&self, domain: String, token: &str, value: &str) -> Result<(), Error> {
        validate_token(token)?;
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

    pub(super) async fn accept(&self, stream: TcpStream) {
        let service = service_fn(|request| {
            let response = if let Some(body) = self.lookup(&request) {
                Response::new(Full::new(body))
            } else {
                let mut response = Response::new(Full::new(Bytes::new()));
                *response.status_mut() = StatusCode::NOT_FOUND;
                response
            };
            async { Ok::<_, Infallible>(response) }
        });
        let _ = http1::Builder::new()
            .max_buf_size(8192)
            .max_headers(32)
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), service)
            .await;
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
