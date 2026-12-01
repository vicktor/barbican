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

/// Effective number and size of in-memory origin read-ahead buffers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProxyBuffers {
    /// Maximum number of queued buffers.
    pub count: usize,
    /// Maximum body bytes in each queued buffer.
    pub size: usize,
}

impl Default for ProxyBuffers {
    fn default() -> Self {
        Self {
            count: 8,
            size: rustix::param::page_size(),
        }
    }
}

impl ProxyBuffers {
    pub(crate) fn parse(node: &Directive) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "specify a positive buffer count and size, such as 8 16k",
            )
        };
        let [count, size] = node.arguments.as_slice() else {
            return Err(invalid());
        };
        let count = crate::upstream::count(&count.value)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(invalid)?;
        let size = parse_size(&size.value)
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        if node.children.is_some() || count < 2 {
            return Err(invalid());
        }
        let total = count
            .checked_mul(size)
            .filter(|n| isize::try_from(*n).is_ok())
            .ok_or_else(invalid)?;
        if 2 * size.max(rustix::param::page_size()) > total - size {
            return Err(error(
                node,
                "provide enough buffers for twice the larger of the page and buffer sizes, plus one spare buffer",
            ));
        }
        // Each live queue entry also needs addressable storage for the buffer handle.
        if count > isize::MAX as usize / std::mem::size_of::<usize>() {
            return Err(invalid());
        }
        Ok(Self { count, size })
    }
}

pub(crate) fn parse_size(raw: &[u8]) -> Option<usize> {
    let (&last, rest) = raw.split_last()?;
    let (digits, scale) = match last.to_ascii_lowercase() {
        b'k' => (rest, 1024),
        b'm' => (rest, 1024 * 1024),
        _ => (raw, 1),
    };
    usize::try_from(crate::upstream::count(digits)?)
        .ok()?
        .checked_mul(scale)
}

/// Destination and optional prefix replacement for one proxy location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPass {
    /// Directory for response data displaced from memory by downstream backpressure.
    pub temp_path: Arc<crate::ProxyTempPath>,
    /// Maximum cumulative temporary file bytes per response.
    pub max_temp_file_size: usize,
    /// In-memory read-ahead policy for buffered responses.
    pub buffers: ProxyBuffers,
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
        prefix_path: &std::path::Path,
    ) -> Result<Self, ConfigError> {
        let (location, declaration) =
            location.ok_or_else(|| error(node, "put proxy_pass in a location"))?;
        let invalid = || {
            error(
                node,
                "use http:// followed by a named upstream, numeric IP or unix:/absolute/socket, with an optional literal URI path",
            )
        };
        let value = std::str::from_utf8(value)
            .ok()
            .and_then(|v| v.strip_prefix("http://"))
            .ok_or_else(invalid)?;
        if value.contains(['$', '@', '?', '#']) {
            return Err(invalid());
        }
        let (endpoint, host, replacement) = destination(value, groups, &invalid)?;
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
            temp_path: Arc::new(crate::ProxyTempPath::default_in(prefix_path)),
            max_temp_file_size: 1024 * 1024 * 1024,
            buffers: ProxyBuffers::default(),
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

fn destination<'a>(
    value: &'a str,
    groups: &crate::upstream::Groups,
    invalid: &impl Fn() -> ConfigError,
) -> Result<(crate::Endpoint, HeaderValue, &'a str), ConfigError> {
    if let Some(unix) = value.strip_prefix("unix:") {
        let (path, replacement) = unix.split_once(':').unwrap_or((unix, ""));
        if !path.starts_with('/')
            || path.bytes().any(|b| b.is_ascii_control())
            || !replacement.is_empty() && !replacement.starts_with('/')
            || std::os::unix::net::SocketAddr::from_pathname(path).is_err()
        {
            return Err(invalid());
        }
        return Ok((
            crate::Endpoint::Unix(std::path::Path::new(path).into()),
            HeaderValue::from_static("localhost"),
            replacement,
        ));
    }
    let split = value.find('/').unwrap_or(value.len());
    let (authority, replacement) = value.split_at(split);
    let parsed: Authority = authority.parse().map_err(|_| invalid())?;
    let (endpoint, host) = if groups.local.contains_key(&authority.to_ascii_lowercase())
        && !groups.tcp.contains_key(&authority.to_ascii_lowercase())
    {
        return Err(invalid());
    } else if let Some(group) = groups.tcp.get(&authority.to_ascii_lowercase()) {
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
    Ok((endpoint, host, replacement))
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
