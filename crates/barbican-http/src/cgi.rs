//! Shared evaluation of configured CGI fields for local application protocols.
use crate::routing::RouteState;
use barbican_config::{FastcgiParam, FastcgiValue, HttpMaps};
use hyper::{StatusCode, Version, http::request::Parts};
use std::{net::SocketAddr, os::unix::ffi::OsStrExt, path::Path};

fn forwarded(
    parts: &Parts,
    fields: &[FastcgiParam],
    content_headers: bool,
    mut push: impl FnMut(&[u8], &[u8]) -> Result<(), StatusCode>,
) -> Result<(), StatusCode> {
    for name in parts.headers.keys() {
        let key = name.as_str();
        if !content_headers && matches!(key, "content-type" | "content-length")
            || key.contains('_')
            || matches!(key, "proxy" | "transfer-encoding")
        {
            continue;
        }
        let env = format!("HTTP_{}", key.replace('-', "_").to_ascii_uppercase());
        if fields.iter().any(|p| p.name == env.as_bytes()) {
            continue;
        }
        let mut value = Vec::new();
        for field in parts.headers.get_all(name) {
            if !value.is_empty() {
                value.extend_from_slice(if key == "cookie" { b"; " } else { b", " });
            }
            value.extend_from_slice(field.as_bytes());
        }
        push(env.as_bytes(), &value)?;
    }
    Ok(())
}

pub(super) struct Environment<'a> {
    pub(super) root: &'a Path,
    pub(super) script: &'a [u8],
    pub(super) address: SocketAddr,
    pub(super) maps: &'a HttpMaps,
    pub(super) body_len: usize,
}

impl Environment<'_> {
    pub(super) fn write(
        &self,
        fields: &[FastcgiParam],
        route: &RouteState<'_>,
        parts: &mut Parts,
        content_headers: bool,
        mut push: impl FnMut(&[u8], &[u8]) -> Result<(), StatusCode>,
    ) -> Result<(), StatusCode> {
        let absolute =
            std::path::absolute(self.root).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let root = absolute.as_path();

        for field in fields {
            let value = match &field.value {
                FastcgiValue::Filename => root
                    .join(std::ffi::OsStr::from_bytes(&self.script[1..]))
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
                FastcgiValue::Expression(expr) => {
                    crate::variables::evaluate(self.maps, route, parts, None, |v| {
                        v.expression(expr, 8192)
                    })?
                }
                FastcgiValue::RealFilename => root
                    .canonicalize()
                    .map_err(|_| StatusCode::NOT_FOUND)?
                    .join(std::ffi::OsStr::from_bytes(&self.script[1..]))
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
                FastcgiValue::Script => self.script.to_vec(),
                FastcgiValue::Uri => route.path.normalized(),
                FastcgiValue::Root => root.as_os_str().as_encoded_bytes().to_vec(),
                FastcgiValue::ServerAddress => self.address.ip().to_string().into_bytes(),
                FastcgiValue::ServerPort => self.address.port().to_string().into_bytes(),
                FastcgiValue::ServerName => route.server.primary_name.clone(),
                FastcgiValue::RemotePort => parts
                    .extensions
                    .get::<SocketAddr>()
                    .map_or_else(Vec::new, |a| a.port().to_string().into_bytes()),
                FastcgiValue::ContentType => parts
                    .headers
                    .get("content-type")
                    .map_or_else(Vec::new, |v| v.as_bytes().to_vec()),
                FastcgiValue::ContentLength => parts.headers.get("content-length").map_or_else(
                    || {
                        if self.body_len == 0 {
                            Vec::new()
                        } else {
                            self.body_len.to_string().into_bytes()
                        }
                    },
                    |v| v.as_bytes().to_vec(),
                ),
                FastcgiValue::Protocol => match parts.version {
                    Version::HTTP_10 => b"HTTP/1.0".to_vec(),
                    Version::HTTP_2 => b"HTTP/2.0".to_vec(),
                    _ => b"HTTP/1.1".to_vec(),
                },
                FastcgiValue::Https => {
                    if parts.extensions.get::<crate::Encrypted>().is_some() {
                        b"on".to_vec()
                    } else {
                        Vec::new()
                    }
                }
                FastcgiValue::Software => concat!("Barbican/", env!("CARGO_PKG_VERSION"))
                    .as_bytes()
                    .to_vec(),
            };
            if !field.if_not_empty || !value.is_empty() {
                push(&field.name, &value)?;
            }
        }
        forwarded(parts, fields, content_headers, push)
    }
}
