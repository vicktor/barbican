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
    fn origin(&self, addr: std::net::SocketAddr) -> Origin {
        let origin = Origin::new(addr, self.pass.host.clone())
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

    async fn forward(
        &mut self,
        method: &Method,
        body: Bytes,
        site: &crate::Site,
        scope: usize,
    ) -> Result<StaticResponse, ProxyError> {
        let spool = crate::proxy_body::spool::Spool::for_request(
            site,
            scope,
            &self.pass,
            self.parts.extensions.get(),
        )?;
        let clock = self
            .parts
            .extensions
            .get::<tokio::sync::watch::Sender<bool>>()
            .cloned();
        if let barbican_config::Endpoint::Socket(address) = self.pass.endpoint {
            let mut origin = self.origin(address);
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
            return crate::proxy_body::prepare(response, None, &self.pass, spool, clock).await;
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
            let mut origin = self.origin(peer.address());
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
                        spool,
                        clock,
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

pub(super) fn request_options(
    maps: &barbican_config::HttpMaps,
    pass: &ProxyPass,
    route: &RouteState<'_>,
    parts: &Parts,
) -> Result<(hyper::HeaderMap, Vec<u8>), StatusCode> {
    use barbican_config::{Balance, Endpoint, ProxyHeaderValue};
    let mut fields = hyper::HeaderMap::new();
    let mut key = Vec::new();
    let fragments = match &pass.endpoint {
        Endpoint::Group(group) => match &group.balance {
            Balance::Hash { key, .. } => key.as_slice(),
            _ => &[],
        },
        Endpoint::Socket(_) => &[],
    };
    if fragments.is_empty() && pass.request_headers.is_empty() {
        return Ok((fields, key));
    }
    let path = route.path.normalized();
    let original = parts.uri.path_and_query().map_or("/", |v| v.as_str());
    let builtin = |source: &ProxyHeaderValue, budget: usize| -> Result<Vec<u8>, StatusCode> {
        let peer = || {
            parts
                .extensions
                .get::<std::net::IpAddr>()
                .map(ToString::to_string)
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
        };
        Ok(match source {
            ProxyHeaderValue::Expression(expr) => expr
                .expand_request(
                    &path,
                    route.query.as_bytes(),
                    route.host,
                    original.as_bytes(),
                    parts.method.as_str().as_bytes(),
                    budget,
                )
                .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?,
            ProxyHeaderValue::Map(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
            ProxyHeaderValue::Origin => pass.host.as_bytes().to_vec(),
            ProxyHeaderValue::Protocol(field) => parts
                .extensions
                .get::<Arc<crate::proxy_protocol::Addresses>>()
                .map_or_else(Vec::new, |p| p.value(*field)),
            ProxyHeaderValue::OriginalRemote => {
                match parts.extensions.get::<crate::real_ip::Identity>() {
                    Some(identity) => identity.peer.to_string().into_bytes(),
                    None => peer()?.into_bytes(),
                }
            }
            ProxyHeaderValue::Remote => peer()?.into_bytes(),
            ProxyHeaderValue::BinaryRemote => match parts
                .extensions
                .get::<std::net::IpAddr>()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            {
                std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
            },
            ProxyHeaderValue::Argument(name) => argument(route.query.as_bytes(), name),
            ProxyHeaderValue::Client(name) => joined(&parts.headers, name),
            ProxyHeaderValue::Forwarded => {
                let mut value = joined(
                    &parts.headers,
                    &hyper::header::HeaderName::from_static("x-forwarded-for"),
                );
                if !value.is_empty() {
                    value.extend_from_slice(b", ");
                }
                value.extend_from_slice(peer()?.as_bytes());
                value
            }
        })
    };
    let mut session = maps.session();
    for fragment in fragments {
        let room = 8192 - key.len();
        let value = session.expand(fragment, room, &builtin)?;
        if value.len() > room {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        key.extend_from_slice(&value);
    }
    let mut budget = 8192_usize;
    for declaration in pass.request_headers.iter() {
        let value = session.expand(&declaration.value, budget, &builtin)?;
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
}

fn argument(query: &[u8], name: &[u8]) -> Vec<u8> {
    query
        .split(|b| *b == b'&')
        .find_map(|arg| {
            let eq = arg.iter().position(|b| *b == b'=')?;
            arg[..eq]
                .eq_ignore_ascii_case(name)
                .then(|| arg[eq + 1..].to_vec())
        })
        .unwrap_or_default()
}

fn joined(headers: &hyper::HeaderMap, name: &hyper::header::HeaderName) -> Vec<u8> {
    let values = headers
        .get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect::<Vec<_>>();
    values.join(if name == hyper::header::COOKIE {
        b"; ".as_slice()
    } else {
        b", ".as_slice()
    })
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
