//! Evaluate rewrite and proxy expressions against the same request-local state.
use crate::routing::RouteState;
use barbican_config::{HttpMaps, MapCache, MapSession, ProxyHeaderValue, RequestExpression};
use hyper::{StatusCode, header::HeaderValue, http::request::Parts};
use std::{collections::HashMap, sync::Arc};

#[derive(Clone, Default)]
struct Saved {
    locals: HashMap<usize, Vec<u8>>,
    maps: MapCache,
}

struct Inputs<'a, 'r> {
    route: &'a RouteState<'r>,
    parts: &'a Parts,
    origin: Option<&'a [u8]>,
    path: Vec<u8>,
}

impl Inputs<'_, '_> {
    fn builtin(
        &self,
        source: &ProxyHeaderValue,
        budget: usize,
        locals: &HashMap<usize, Vec<u8>>,
    ) -> Result<Vec<u8>, StatusCode> {
        let parts = self.parts;
        let peer = || {
            parts
                .extensions
                .get::<std::net::IpAddr>()
                .map(ToString::to_string)
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
        };
        Ok(match source {
            ProxyHeaderValue::Expression(expr) => expr
                .expand_with_scheme(
                    &self.path,
                    self.route.query.as_bytes(),
                    self.route.host,
                    parts
                        .uri
                        .path_and_query()
                        .map_or("/", |v| v.as_str())
                        .as_bytes(),
                    parts.method.as_str().as_bytes(),
                    if parts.extensions.get::<crate::Encrypted>().is_some() {
                        b"https"
                    } else {
                        b"http"
                    },
                    budget,
                )
                .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?,
            ProxyHeaderValue::Assigned(i) => locals.get(i).cloned().unwrap_or_default(),
            ProxyHeaderValue::FastcgiPathInfo => parts
                .extensions
                .get::<crate::fastcgi::PathInfo>()
                .map_or_else(Vec::new, |p| p.0.clone()),
            ProxyHeaderValue::Map(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
            ProxyHeaderValue::Origin => self.origin.unwrap_or_default().to_vec(),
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
            ProxyHeaderValue::Argument(name) => argument(self.route.query.as_bytes(), name),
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
    }
}

pub(super) struct Variables<'a, 'r> {
    inputs: Inputs<'a, 'r>,
    maps: MapSession<'a>,
    locals: HashMap<usize, Vec<u8>>,
}

impl Variables<'_, '_> {
    pub(super) fn piece(
        &mut self,
        source: &ProxyHeaderValue,
        budget: usize,
    ) -> Result<Vec<u8>, StatusCode> {
        self.maps.expand(source, budget, &|v, room| {
            self.inputs.builtin(v, room, &self.locals)
        })
    }
    pub(super) fn expression(
        &mut self,
        expression: &RequestExpression,
        budget: usize,
    ) -> Result<Vec<u8>, StatusCode> {
        let mut result = Vec::new();
        for piece in expression.pieces() {
            let room = budget - result.len();
            let bytes = self.piece(piece, room)?;
            if bytes.len() > room {
                return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
            }
            result.extend_from_slice(&bytes);
        }
        Ok(result)
    }
    pub(super) fn assign(
        &mut self,
        slot: usize,
        expr: &RequestExpression,
    ) -> Result<(), StatusCode> {
        let value = self.expression(expr, 8192)?;
        let used = self.locals.values().map(Vec::len).sum::<usize>()
            - self.locals.get(&slot).map_or(0, Vec::len);
        if used + value.len() > 65536 {
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        self.locals.insert(slot, value);
        Ok(())
    }
}

pub(super) fn evaluate<T>(
    maps: &HttpMaps,
    route: &RouteState<'_>,
    parts: &mut Parts,
    origin: Option<&[u8]>,
    op: impl FnOnce(&mut Variables<'_, '_>) -> Result<T, StatusCode>,
) -> Result<T, StatusCode> {
    let saved = parts.extensions.remove::<Saved>().unwrap_or_default();
    let mut variables = Variables {
        inputs: Inputs {
            route,
            parts,
            origin,
            path: route.path.normalized(),
        },
        locals: saved.locals,
        maps: maps.resume(saved.maps),
    };
    let result = op(&mut variables);
    let saved = Saved {
        locals: variables.locals,
        maps: variables.maps.finish(),
    };
    if !saved.locals.is_empty() || !saved.maps.is_empty() {
        parts.extensions.insert(saved);
    }
    result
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
