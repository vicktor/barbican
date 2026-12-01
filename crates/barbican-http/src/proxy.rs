//! Prepare a configured origin request after location selection and internal redirects.
use crate::{StaticResponse, returned::special, routing::RouteState};
use barbican_config::ProxyPass;
use barbican_proxy::{Origin, ProxyError};
use hyper::{
    Method, StatusCode, Version,
    body::Bytes,
    header::{HeaderValue, SERVER},
    http::{request::Parts, uri::PathAndQuery},
};
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct Payload(pub(super) Bytes);

pub(super) struct Upstream {
    pub(super) pass: Arc<ProxyPass>,
    pub(super) path: PathAndQuery,
    pub(super) parts: Parts,
    pub(super) forced: Option<StatusCode>,
}

impl Upstream {
    pub(super) async fn execute(mut self) -> StaticResponse {
        let body = self
            .parts
            .extensions
            .remove::<Payload>()
            .map_or_else(Bytes::new, |p| p.0);
        let method = self.parts.method;
        let origin = Origin::new(self.pass.endpoint, self.pass.host.clone()).response_headers(
            Arc::clone(&self.pass.hide_headers),
            Arc::clone(&self.pass.pass_headers),
        );
        let origin = if self.pass.http11 {
            origin.http11()
        } else {
            origin
        };
        let mut response = match origin
            .exchange(method.clone(), self.path, self.parts.headers, body)
            .await
        {
            Ok(response) => response,
            Err(error) => {
                let status = match error {
                    ProxyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
                    ProxyError::RequestSize => StatusCode::PAYLOAD_TOO_LARGE,
                    ProxyError::RequestTarget => StatusCode::METHOD_NOT_ALLOWED,
                    _ => StatusCode::BAD_GATEWAY,
                };
                return special(status, &method);
            }
        };
        *response.version_mut() = Version::HTTP_11;
        if let Some(status) = self.forced {
            *response.status_mut() = status;
        }
        response
            .headers_mut()
            .entry(SERVER)
            .or_insert(HeaderValue::from_static("Barbican"));
        response
    }
}

const HEX: &[u8] = b"0123456789ABCDEF";

pub(super) fn target(
    pass: &ProxyPass,
    route: &RouteState<'_>,
    parts: &Parts,
) -> Result<PathAndQuery, StatusCode> {
    if parts.method == Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let original = route.remaining == 10;
    if original && pass.replacement.is_none() {
        return parts
            .uri
            .path_and_query()
            .cloned()
            .ok_or(StatusCode::BAD_REQUEST);
    }
    let path = route.path.normalized();
    let (mut uri, skip) = pass.replacement.clone().unwrap_or_default();
    let suffix = path.get(skip..).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let quoted = !original || parts.uri.path().contains('%');
    for &byte in suffix {
        if quoted && (!(b'!'..=b'~').contains(&byte) || b"\"#%<>?\\^`{|}".contains(&byte)) {
            uri.push('%');
            uri.push(char::from(HEX[usize::from(byte >> 4)]));
            uri.push(char::from(HEX[usize::from(byte & 15)]));
        } else {
            uri.push(char::from(byte));
        }
    }
    if !route.query.is_empty() {
        uri.push('?');
        uri.push_str(&route.query);
    }
    uri.parse().map_err(|_| StatusCode::BAD_REQUEST)
}
