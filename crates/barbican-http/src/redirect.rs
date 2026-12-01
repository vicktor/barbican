//! Directory redirects use the effective URI and the validated request authority.
use super::{StaticResponse, empty};
use hyper::{
    Method, StatusCode,
    header::{HeaderValue, LOCATION},
    http::uri::Authority,
};
use std::net::SocketAddr;

#[derive(Clone)]
pub(super) struct LocalLocation(pub(super) Vec<u8>);

pub(super) fn directory(path: &[u8], query: Option<&str>, method: &Method) -> StaticResponse {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut location = Vec::with_capacity(path.len() + 1);
    for &byte in path {
        if !(b'!'..=b'~').contains(&byte) || b"\"#%<>?\\^`{|}".contains(&byte) {
            location.extend_from_slice(&[
                b'%',
                HEX[usize::from(byte >> 4)],
                HEX[usize::from(byte & 15)],
            ]);
        } else {
            location.push(byte);
        }
    }
    location.push(b'/');
    if let Some(args) = query.filter(|s| !s.is_empty()) {
        location.push(b'?');
        location.extend_from_slice(args.as_bytes());
    }
    let mut response = super::returned::special(StatusCode::MOVED_PERMANENTLY, method);
    response.extensions_mut().insert(LocalLocation(location));
    response
}

pub(super) fn set_location(
    response: &mut StaticResponse,
    listen: SocketAddr,
    encrypted: bool,
    authority: Option<&Authority>,
) {
    let Some(LocalLocation(path)) = response.extensions_mut().remove::<LocalLocation>() else {
        return;
    };
    let host = authority.map_or_else(
        || match listen {
            SocketAddr::V4(v4) => v4.ip().to_string(),
            SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
        },
        |authority| authority.host().trim_end_matches('.').to_ascii_lowercase(),
    );
    let (scheme, port) = if encrypted {
        ("https", 443)
    } else {
        ("http", 80)
    };
    let mut url = if listen.port() == port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{}", listen.port())
    }
    .into_bytes();
    url.extend_from_slice(&path);
    match HeaderValue::from_bytes(&url) {
        Ok(value) => {
            response.headers_mut().insert(LOCATION, value);
        }
        Err(_) => *response = empty(StatusCode::INTERNAL_SERVER_ERROR),
    }
}
