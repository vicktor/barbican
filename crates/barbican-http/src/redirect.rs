//! Directory redirects use the effective URI and the validated request authority.
use super::{StaticResponse, empty};
use http_body_util::Full;
use hyper::{
    Method, StatusCode,
    body::Bytes,
    header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION},
    http::uri::Authority,
};
use std::net::SocketAddr;

#[derive(Clone)]
struct LocalLocation(Vec<u8>);

const MOVED: &[u8] = b"<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>Barbican</center>\r\n</body>\r\n</html>\r\n";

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
    let mut response = empty(StatusCode::MOVED_PERMANENTLY);
    response.extensions_mut().insert(LocalLocation(location));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(MOVED.len()));
    if method != Method::HEAD {
        *response.body_mut() = Full::new(Bytes::from_static(MOVED));
    }
    response
}

pub(super) fn set_location(
    response: &mut StaticResponse,
    listen: SocketAddr,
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
    let mut url = if listen.port() == 80 {
        format!("http://{host}")
    } else {
        format!("http://{host}:{}", listen.port())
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
