//! Prepare a configured origin request after location selection and internal redirects.
use crate::{StaticResponse, returned::special, routing::RouteState};
use barbican_config::{ProxyPass, RetryCondition};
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
    pub(super) pool: Option<Arc<crate::pool::Pool>>,
    pub(super) pass: Arc<ProxyPass>,
    pub(super) path: PathAndQuery,
    pub(super) parts: Parts,
    pub(super) forced: Option<StatusCode>,
    pub(super) overrides: hyper::HeaderMap,
    pub(super) hash_key: Vec<u8>,
    pub(super) resume: Option<crate::error_page::Resume>,
}

impl Upstream {
    pub(super) async fn execute(
        mut self,
        site: &crate::Site,
        scope: usize,
    ) -> (StaticResponse, Option<crate::error_page::Resume>) {
        let body = self
            .parts
            .extensions
            .remove::<Payload>()
            .map_or_else(Bytes::new, |p| p.0);
        let method = self.parts.method.clone();
        let mut response = match self.forward(&method, body, site, scope).await {
            Ok(response) => response,
            Err(ProxyError::BodyTimeout(parts, prefix)) => {
                let sent = prefix.len();
                let mut response =
                    hyper::Response::from_parts(*parts, http_body_util::Full::new(prefix));
                response
                    .extensions_mut()
                    .insert(crate::exchange::Incomplete(sent));
                response
            }
            Err(error) => {
                let status = match error {
                    ProxyError::Timeout | ProxyError::ConnectTimeout => StatusCode::GATEWAY_TIMEOUT,
                    ProxyError::RequestSize => StatusCode::PAYLOAD_TOO_LARGE,
                    ProxyError::RequestTarget => StatusCode::METHOD_NOT_ALLOWED,
                    _ => StatusCode::BAD_GATEWAY,
                };
                return (special(status, &method), self.resume);
            }
        };
        if rewrite_redirects(&self.pass.redirects, &mut response).is_err() {
            return (special(StatusCode::BAD_GATEWAY, &method), self.resume);
        }
        *response.version_mut() = Version::HTTP_11;
        let intercept = self.pass.intercept_errors && response.status().as_u16() >= 300;
        if !intercept && let Some(status) = self.forced {
            *response.status_mut() = status;
        }
        response
            .headers_mut()
            .entry(SERVER)
            .or_insert(HeaderValue::from_static("Barbican"));
        (response, if intercept { self.resume } else { None })
    }
    fn origin(&self, target: Origin) -> Origin {
        let origin = target
            .allow_websocket(self.parts.version == Version::HTTP_11)
            .connect_timeout(self.pass.connect_timeout)
            .send_timeout(self.pass.send_timeout)
            .read_timeout(self.pass.read_timeout)
            .response_headers(
                Arc::clone(&self.pass.hide_headers),
                Arc::clone(&self.pass.pass_headers),
            );
        if self.pass.http11 {
            origin.http11()
        } else {
            origin
        }
    }

    fn direct_origin(&self) -> Option<Origin> {
        match &self.pass.endpoint {
            barbican_config::Endpoint::Socket(address) => {
                Some(Origin::new(*address, self.pass.host.clone()))
            }
            barbican_config::Endpoint::Unix(path) => {
                Some(Origin::unix(Arc::clone(path), self.pass.host.clone()))
            }
            barbican_config::Endpoint::Group(_) => None,
        }
    }

    async fn forward(
        &mut self,
        method: &Method,
        body: Bytes,
        site: &crate::Site,
        scope: usize,
    ) -> Result<StaticResponse, ProxyError> {
        if let Some(target) = self.direct_origin() {
            let mut origin = self.origin(target);
            origin.set_headers(std::mem::take(&mut self.overrides));
            let response = origin
                .open(
                    method.clone(),
                    self.path.clone(),
                    std::mem::take(&mut self.parts.headers),
                    body,
                    |_| false,
                    None,
                )
                .await?;
            return crate::proxy_body::prepare(
                response,
                None,
                &self.pass,
                site,
                scope,
                &self.parts.extensions,
            )
            .await;
        }
        let unavailable =
            || ProxyError::Socket(std::io::Error::other("no available upstream peer"));
        let pool = self.pool.as_ref().ok_or_else(unavailable)?;
        let client = self
            .parts
            .extensions
            .get::<std::net::IpAddr>()
            .copied()
            .ok_or_else(unavailable)?;
        let policy = &self.pass.retry;
        let may_replay = !matches!(method.as_str(), "POST" | "PATCH" | "LOCK")
            || policy.allows(RetryCondition::NonIdempotent);
        let mut attempts = pool.attempts(
            client,
            &self.hash_key,
            self.pass.next_upstream_tries,
            self.pass.next_upstream_timeout,
        );
        while let Some(mut peer) = pool.select(&mut attempts) {
            let mut origin = self.origin(Origin::new(peer.address(), self.pass.host.clone()));
            origin.set_headers(self.overrides.clone());
            let response = origin
                .open(
                    method.clone(),
                    self.path.clone(),
                    self.parts.headers.clone(),
                    body.clone(),
                    |status| {
                        may_replay
                            && policy.allows(RetryCondition::Status(status))
                            && attempts.can_retry()
                    },
                    pool.cache.as_ref(),
                )
                .await;
            let error = match response {
                Ok(response) => {
                    return crate::proxy_body::prepare(
                        response,
                        Some(peer),
                        &self.pass,
                        site,
                        scope,
                        &self.parts.extensions,
                    )
                    .await;
                }
                Err(error) => error,
            };
            let (condition, sent) = match &error {
                ProxyError::Socket(_) => (RetryCondition::Error, false),
                ProxyError::ConnectTimeout => (RetryCondition::Timeout, false),
                ProxyError::Timeout => (RetryCondition::Timeout, true),
                ProxyError::Http(error) if error.is_parse() => {
                    (RetryCondition::InvalidHeader, true)
                }
                ProxyError::Http(_) => (RetryCondition::Error, true),
                ProxyError::RetryStatus(status) => {
                    peer.completed(matches!(
                        *status,
                        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                    ));
                    continue;
                }
                _ => return Err(error),
            };
            peer.completed(false);
            if !attempts.can_retry() || (sent && !may_replay) || !policy.allows(condition) {
                return Err(error);
            }
        }
        Err(unavailable())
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
    let original =
        route.remaining == 10 && route.rewrite_uri == crate::routing::RewriteUri::Original;
    if original && pass.replacement.is_none() {
        return parts
            .uri
            .path_and_query()
            .cloned()
            .ok_or(StatusCode::BAD_REQUEST);
    }
    let path = route.path.normalized();
    let (prefix, skip) = if route.rewrite_uri == crate::routing::RewriteUri::InPlace {
        ("", 0)
    } else {
        pass.replacement
            .as_ref()
            .map_or(("", 0), |(prefix, skip)| (prefix.as_str(), *skip))
    };
    let suffix = path.get(skip..).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let quoted = !original || parts.uri.path().contains('%');
    if !quoted && suffix.is_ascii() {
        // The normalized path already owns a byte buffer. Keep it through URI
        // validation for ordinary prefix replacements, including query strings.
        let mut uri = path;
        uri.splice(..skip, prefix.bytes());
        if !route.query.is_empty() {
            uri.push(b'?');
            uri.extend_from_slice(route.query.as_bytes());
        }
        return PathAndQuery::from_maybe_shared(Bytes::from(uri))
            .map_err(|_| StatusCode::BAD_REQUEST);
    }
    let mut uri = String::with_capacity(prefix.len() + suffix.len() + route.query.len() + 1);
    uri.push_str(prefix);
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
    PathAndQuery::from_maybe_shared(Bytes::from(uri)).map_err(|_| StatusCode::BAD_REQUEST)
}

pub(super) fn request_options(
    maps: &barbican_config::HttpMaps,
    pass: &ProxyPass,
    route: &RouteState<'_>,
    parts: &mut Parts,
) -> Result<(hyper::HeaderMap, Vec<u8>), StatusCode> {
    use barbican_config::{Balance, Endpoint};
    let mut fields = hyper::HeaderMap::new();
    let mut key = Vec::new();
    let fragments = match &pass.endpoint {
        Endpoint::Group(group) => match &group.balance {
            Balance::Hash { key, .. } => key.as_slice(),
            _ => &[],
        },
        Endpoint::Socket(_) | Endpoint::Unix(_) => &[],
    };
    if fragments.is_empty() && pass.request_headers.is_empty() {
        return Ok((fields, key));
    }
    crate::variables::evaluate(
        maps,
        route,
        parts,
        Some(pass.host.as_bytes()),
        |variables| {
            for fragment in fragments {
                let room = 8192 - key.len();
                let value = variables.piece(fragment, room)?;
                if value.len() > room {
                    return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
                }
                key.extend_from_slice(&value);
            }
            let mut budget = 8192_usize;
            for declaration in pass.request_headers.iter() {
                let value = variables.piece(&declaration.value, budget)?;
                budget = budget
                    .checked_sub(value.len() + declaration.name.as_str().len())
                    .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
                if declaration.name == hyper::header::CONNECTION
                    && !value.is_empty()
                    && !value.eq_ignore_ascii_case(b"close")
                    && !value.eq_ignore_ascii_case(b"upgrade")
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let value = HeaderValue::from_bytes(&value).map_err(|_| StatusCode::BAD_REQUEST)?;
                fields.append(declaration.name.clone(), value);
            }
            Ok((fields, key))
        },
    )
}

fn rewrite_redirects(
    rules: &[barbican_config::ProxyRedirect],
    response: &mut StaticResponse,
) -> Result<(), hyper::header::InvalidHeaderValue> {
    for name in [
        hyper::header::LOCATION,
        hyper::header::HeaderName::from_static("refresh"),
    ] {
        let Some(value) = response.headers().get(&name) else {
            continue;
        };
        let raw = value.as_bytes();
        let offset = if name == hyper::header::LOCATION {
            0
        } else {
            let Some(url) = raw.windows(4).position(|w| w.eq_ignore_ascii_case(b"url=")) else {
                continue;
            };
            url + 4
        };
        let Some((rule, suffix)) = rules.iter().find_map(|r| {
            raw[offset..]
                .strip_prefix(r.prefix.as_slice())
                .map(|s| (r, s))
        }) else {
            continue;
        };
        let rewritten = [&raw[..offset], rule.replacement.as_slice(), suffix].concat();
        if name == hyper::header::LOCATION && rewritten.starts_with(b"/") {
            response.headers_mut().remove(name);
            response
                .extensions_mut()
                .insert(crate::redirect::LocalLocation(rewritten));
        } else {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_bytes(&rewritten)?);
        }
    }
    Ok(())
}
