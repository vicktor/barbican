//! Literal HTTP origin and optional replacement URI compiled at configuration time.
use crate::{ConfigError, Directive, routing::Matcher, static_config::error};
use http::{HeaderName, HeaderValue, uri::Authority};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Destination and optional prefix replacement for one proxy location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPass {
    /// Apply configured error pages to upstream error responses.
    pub intercept_errors: bool,
    /// Effective upstream request header declarations.
    pub request_headers: Arc<Vec<crate::ProxyHeader>>,
    /// Additional origin fields hidden from the client.
    pub hide_headers: Arc<[HeaderName]>,
    /// Origin fields to expose, overriding hidden fields.
    pub pass_headers: Arc<[HeaderName]>,
    /// Use HTTP/1.1 on the origin socket (the nginx 1.28 default is HTTP/1.0).
    pub http11: bool,
    /// Upstream TCP socket selected by the configuration.
    pub endpoint: SocketAddr,
    /// Host header value used for the upstream request.
    pub host: HeaderValue,
    /// Replacement URI and matched location length in normalized bytes.
    pub replacement: Option<(String, usize)>,
}

impl ProxyPass {
    pub(crate) fn compile(
        node: &Directive,
        value: &[u8],
        location: Option<&Matcher>,
    ) -> Result<Self, ConfigError> {
        let location = location.ok_or_else(|| error(node, "put proxy_pass in a location"))?;
        let invalid = || {
            error(
                node,
                "use http:// followed by a numeric IP, optional port and optional literal URI path",
            )
        };
        let value = std::str::from_utf8(value)
            .ok()
            .and_then(|v| v.strip_prefix("http://"))
            .ok_or_else(invalid)?;
        if value.contains(['$', '@', '?', '#']) {
            return Err(invalid());
        }
        let split = value.find('/').unwrap_or(value.len());
        let (authority, replacement) = value.split_at(split);
        let parsed: Authority = authority.parse().map_err(|_| invalid())?;
        let ip: IpAddr = parsed
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .map_err(|_| invalid())?;
        let port = if parsed.host() == authority {
            80
        } else {
            parsed.port_u16().filter(|n| *n != 0).ok_or_else(invalid)?
        };
        let host = HeaderValue::from_str(if port == 80 { parsed.host() } else { authority })
            .map_err(|_| invalid())?;
        let replacement = if replacement.is_empty() {
            None
        } else {
            let (Matcher::Prefix(path, _) | Matcher::Exact(path)) = location else {
                return Err(error(
                    node,
                    "omit the URI part of proxy_pass inside a regex or named location",
                ));
            };
            if !replacement
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
            {
                return Err(error(
                    node,
                    "use literal unreserved characters and slashes in the replacement URI",
                ));
            }
            Some((replacement.to_owned(), path.len()))
        };
        Ok(Self {
            intercept_errors: false,
            http11: false,
            request_headers: Arc::default(),
            hide_headers: Arc::default(),
            pass_headers: Arc::default(),
            endpoint: SocketAddr::new(ip, port),
            host,
            replacement,
        })
    }
}

pub(crate) fn add_response_header(
    list: &mut Option<Arc<Vec<HeaderName>>>,
    node: &Directive,
    bytes: &[u8],
) -> Result<(), ConfigError> {
    let name = HeaderName::from_bytes(bytes)
        .map_err(|_| error(node, "specify a literal HTTP response field name"))?;
    if matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "upgrade"
            | "keep-alive"
            | "transfer-encoding"
            | "content-length"
            | "trailer"
            | "te"
            | "x-accel-redirect"
    ) {
        return Err(error(
            node,
            "choose an end-to-end response field other than framing or X-Accel-Redirect",
        ));
    }
    let names = Arc::make_mut(list.get_or_insert_with(Arc::default));
    if !names.contains(&name) {
        if names.len() >= 128 {
            return Err(error(
                node,
                "use at most 128 distinct response field names per list",
            ));
        }
        names.push(name);
    }
    Ok(())
}
