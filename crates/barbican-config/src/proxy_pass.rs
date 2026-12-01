//! Literal HTTP origin and optional replacement URI compiled at configuration time.
use crate::{ConfigError, Directive, routing::Matcher, static_config::error};
use http::{HeaderName, HeaderValue, uri::Authority};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// One literal prefix rewrite for Location and Refresh response fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyRedirect {
    /// Origin redirect prefix.
    pub prefix: Vec<u8>,
    /// Public redirect prefix.
    pub replacement: Vec<u8>,
}

/// Destination and optional prefix replacement for one proxy location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPass {
    /// Collect origin bytes in batches before delivery.
    pub buffering: bool,
    /// Interval between writes while sending the origin request.
    pub send_timeout: std::time::Duration,
    /// Maximum time to establish a new origin TCP connection.
    pub connect_timeout: std::time::Duration,
    /// Interval for origin response headers and successive body reads.
    pub read_timeout: std::time::Duration,
    /// Effective upstream retry conditions.
    pub retry: crate::RetryPolicy,
    /// Elapsed time budget for beginning another attempt, or zero for unlimited.
    pub next_upstream_timeout: std::time::Duration,
    /// Maximum number of origin attempts per request, including the first. Zero is unlimited.
    pub next_upstream_tries: u64,
    /// Ordered redirect response rewrite rules.
    pub redirects: Arc<Vec<ProxyRedirect>>,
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
    pub endpoint: crate::Endpoint,
    /// Host header value used for the upstream request.
    pub host: HeaderValue,
    /// Replacement URI and matched location length in normalized bytes.
    pub replacement: Option<(String, usize)>,
}

impl ProxyPass {
    pub(crate) fn compile(
        node: &Directive,
        value: &[u8],
        location: Option<(&Matcher, &Directive)>,
        groups: &crate::upstream::Groups,
    ) -> Result<Self, ConfigError> {
        let (location, declaration) =
            location.ok_or_else(|| error(node, "put proxy_pass in a location"))?;
        let invalid = || {
            error(
                node,
                "use http:// followed by a named upstream or numeric IP, optional IP port and optional literal URI path",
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
        let (endpoint, host) = if let Some(group) = groups.get(&authority.to_ascii_lowercase()) {
            (
                crate::Endpoint::Group(Arc::clone(group)),
                HeaderValue::from_str(authority).map_err(|_| invalid())?,
            )
        } else {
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
            (crate::Endpoint::Socket(SocketAddr::new(ip, port)), host)
        };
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
        let mut prefix = format!("http://{value}").into_bytes();
        let public = if let Some((_, n)) = &replacement {
            // The matcher folds ASCII case on macOS. Use the spelling in the
            // configuration for the client-visible redirect.
            let name = &declaration.arguments.last().ok_or_else(invalid)?.value;
            name.get(name.len().checked_sub(*n).ok_or_else(invalid)?..)
                .ok_or_else(invalid)?
                .to_vec()
        } else {
            prefix.push(b'/');
            vec![b'/']
        };
        Ok(Self {
            redirects: Arc::new(vec![ProxyRedirect {
                prefix,
                replacement: public,
            }]),
            intercept_errors: false,
            buffering: true,
            next_upstream_tries: 0,
            read_timeout: std::time::Duration::from_secs(60),
            connect_timeout: std::time::Duration::from_secs(60),
            send_timeout: std::time::Duration::from_secs(60),
            next_upstream_timeout: std::time::Duration::ZERO,
            retry: crate::RetryPolicy::default(),
            http11: false,
            request_headers: Arc::default(),
            hide_headers: Arc::default(),
            pass_headers: Arc::default(),
            endpoint,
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

pub(crate) fn add_redirect(
    list: &mut Option<Arc<Vec<ProxyRedirect>>>,
    pass: Option<&ProxyPass>,
    node: &Directive,
) -> Result<(), ConfigError> {
    let invalid = || {
        error(
            node,
            "use proxy_redirect off, default after proxy_pass, or a literal prefix and replacement",
        )
    };
    if node.children.is_some() || list.as_ref().is_some_and(|rules| rules.is_empty()) {
        return Err(invalid());
    }
    let rule = match node.arguments.as_slice() {
        [flag] if flag.value == b"off" && list.is_none() => {
            *list = Some(Arc::default());
            return Ok(());
        }
        [flag] if flag.value == b"default" => pass
            .and_then(|p| p.redirects.first())
            .cloned()
            .ok_or_else(invalid)?,
        [prefix, replacement]
            if !prefix.value.is_empty()
                && !prefix.value.starts_with(b"~")
                && !prefix.value.contains(&b'$')
                && !replacement.value.contains(&b'$') =>
        {
            for value in [&prefix.value, &replacement.value] {
                HeaderValue::from_bytes(value).map_err(|_| invalid())?;
            }
            ProxyRedirect {
                prefix: prefix.value.clone(),
                replacement: replacement.value.clone(),
            }
        }
        _ => return Err(invalid()),
    };
    let rules = Arc::make_mut(list.get_or_insert_with(Arc::default));
    if rules.len() >= 128 {
        return Err(error(
            node,
            "use at most 128 proxy_redirect rules per scope",
        ));
    }
    rules.push(rule);
    Ok(())
}
