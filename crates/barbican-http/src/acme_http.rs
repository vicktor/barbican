//! Short-lived, exact-host ACME proofs on existing plaintext listeners.
use super::{Bytes, Full, LogScope, Method, Request, Response, Site, StaticResponse};
use hyper::{
    header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, TRANSFER_ENCODING},
    http::uri::Authority,
};
use std::sync::{Arc, Mutex, Weak};

struct Entry {
    name: String,
    token: String,
    value: Bytes,
    lifetime: Weak<()>,
}

#[derive(Clone, Default)]
pub(super) struct Challenges(Arc<Mutex<Vec<Entry>>>);

const PATH: &str = "/.well-known/acme-challenge/";

fn base64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Challenges {
    pub(super) fn publish(&self, name: &str, token: &str, value: &str, lifetime: Weak<()>) -> bool {
        if name.len() > 253
            || name.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || !(22..=256).contains(&token.len())
            || !base64url(token)
            || !value.split_once('.').is_some_and(|(prefix, hash)| {
                prefix == token && hash.len() == 43 && base64url(hash)
            })
        {
            return false;
        }
        let Ok(mut live) = self.0.lock() else {
            return false;
        };
        live.retain(|entry| entry.lifetime.strong_count() > 0);
        if live.len() >= 100 || live.iter().any(|e| e.name == name && e.token == token) {
            return false;
        }
        live.push(Entry {
            name: name.into(),
            token: token.into(),
            value: Bytes::copy_from_slice(value.as_bytes()),
            lifetime,
        });
        true
    }

    pub(super) fn response<B>(
        &self,
        site: &Site,
        req: &Request<B>,
        authority: Option<&Authority>,
    ) -> Option<StaticResponse> {
        let token = req.uri().path().strip_prefix(PATH)?;
        if req.method() != Method::GET
            || req.uri().query().is_some()
            || site.tls.is_some()
            || req.headers().contains_key(TRANSFER_ENCODING)
            || req
                .headers()
                .get(CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes().iter().any(|b| *b != b'0'))
        {
            return None;
        }
        let host = authority?.host().trim_end_matches('.').to_ascii_lowercase();
        let body = self
            .0
            .lock()
            .ok()?
            .iter()
            .find(|e| e.name == host && e.token == token && e.lifetime.strong_count() > 0)?
            .value
            .clone();
        let server = site.routes.listener().named_server(&host)?;
        let mut reply = Response::new(Full::new(body));
        reply.extensions_mut().insert(LogScope(server.files));
        reply.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        reply
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Some(reply)
    }
}
