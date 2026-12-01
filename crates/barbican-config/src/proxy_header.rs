//! Compile upstream request header overrides at their declaration site.
use crate::{ConfigError, Directive, PathExpression, static_config::error};
use http::{HeaderName, HeaderValue};
use std::sync::Arc;

/// One configured field in an upstream request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyHeader {
    /// Case-insensitive HTTP field name.
    pub name: HeaderName,
    /// Value source. An empty expansion suppresses the header.
    pub value: ProxyHeaderValue,
}

/// Endpoint component from a listener's PROXY preamble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocolField {
    /// Advertised client address.
    Source,
    /// Advertised client port.
    SourcePort,
    /// Advertised server address.
    Destination,
    /// Advertised server port.
    DestinationPort,
}

/// Compiled value of a `proxy_set_header` declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyHeaderValue {
    /// Literal bytes and existing request variables such as `$host` and `$scheme`.
    Expression(PathExpression),
    /// Request-local rewrite assignment.
    Assigned(usize),
    /// Index of a variable declared by an HTTP map.
    Map(usize),
    /// Original client header selected with `$http_name`.
    Client(HeaderName),
    /// PHP path suffix captured before `try_files`.
    FastcgiPathInfo,
    /// Configured upstream authority in `$proxy_host`.
    Origin,
    /// Peer IP address in `$remote_addr`.
    Remote,
    /// Advertised endpoint read from this connection.
    Protocol(ProxyProtocolField),
    /// Original transport peer before applying trusted real IP headers.
    OriginalRemote,
    /// Raw IP address octets.
    BinaryRemote,
    /// First case-insensitive query argument of the given name.
    Argument(Vec<u8>),
    /// Original X-Forwarded-For values followed by the peer IP.
    Forwarded,
}

pub(crate) fn add(
    list: &mut Option<Arc<Vec<ProxyHeader>>>,
    node: &Directive,
    maps: &crate::HttpMaps,
) -> Result<(), ConfigError> {
    let [key, word] = node.arguments.as_slice() else {
        return Err(error(node, "specify proxy_set_header NAME VALUE"));
    };
    if node.children.is_some() {
        return Err(error(node, "terminate proxy_set_header with a semicolon"));
    }
    let name = HeaderName::from_bytes(&key.value)
        .map_err(|_| error(node, "use a literal HTTP request field name"))?;
    let bytes = word.value.as_slice();
    let value = maps.proxy_value(node, bytes);
    if matches!(
        name.as_str(),
        "content-length"
            | "transfer-encoding"
            | "expect"
            | "trailer"
            | "te"
            | "keep-alive"
            | "proxy-connection"
    ) || (name.as_str() == "connection"
        && !(bytes.is_empty()
            || bytes.eq_ignore_ascii_case(b"close")
            || bytes.eq_ignore_ascii_case(b"upgrade")
            || matches!(value, Ok(ProxyHeaderValue::Map(_)))))
        || (name.as_str() == "upgrade"
            && !(bytes.is_empty()
                || bytes.eq_ignore_ascii_case(b"websocket")
                || matches!(bytes, b"$http_upgrade" | b"${http_upgrade}")))
    {
        return Err(error(
            node,
            "leave framing to the transport; use close, upgrade or an empty Connection and websocket or $http_upgrade for Upgrade",
        ));
    }
    HeaderValue::from_bytes(bytes)
        .map_err(|_| error(node, "use a valid single-line header value"))?;
    let value = value?;
    let fields = Arc::make_mut(list.get_or_insert_with(Arc::default));
    if fields.len() >= 64 {
        return Err(error(
            node,
            "use at most 64 request header declarations per scope",
        ));
    }
    fields.push(ProxyHeader { name, value });
    Ok(())
}

impl ProxyHeaderValue {
    pub(crate) fn compile(node: &Directive, bytes: &[u8]) -> Result<Self, ConfigError> {
        let variable = bytes
            .strip_prefix(b"${")
            .and_then(|v| v.strip_suffix(b"}"))
            .or_else(|| bytes.strip_prefix(b"$"));
        Ok(match variable {
            Some(b"binary_remote_addr") => ProxyHeaderValue::BinaryRemote,
            Some(v)
                if v.starts_with(b"arg_")
                    && v.len() > 4
                    && v[4..]
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || *b == b'_') =>
            {
                ProxyHeaderValue::Argument(v[4..].to_vec())
            }
            Some(b"proxy_protocol_addr") => Self::Protocol(ProxyProtocolField::Source),
            Some(b"proxy_protocol_port") => Self::Protocol(ProxyProtocolField::SourcePort),
            Some(b"proxy_protocol_server_addr") => Self::Protocol(ProxyProtocolField::Destination),
            Some(b"proxy_protocol_server_port") => {
                Self::Protocol(ProxyProtocolField::DestinationPort)
            }
            Some(b"realip_remote_addr") => ProxyHeaderValue::OriginalRemote,
            Some(b"fastcgi_path_info") => ProxyHeaderValue::FastcgiPathInfo,
            Some(b"remote_addr") => ProxyHeaderValue::Remote,
            Some(b"proxy_add_x_forwarded_for") => ProxyHeaderValue::Forwarded,
            Some(b"proxy_host") => ProxyHeaderValue::Origin,
            Some(v) if v.starts_with(b"http_") => {
                let raw = &v[5..];
                if raw.is_empty() || !raw.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
                    return Err(error(
                        node,
                        "use one $http_field_name variable for a client header",
                    ));
                }
                let key = raw
                    .iter()
                    .map(|b| if *b == b'_' { b'-' } else { *b })
                    .collect::<Vec<_>>();
                ProxyHeaderValue::Client(
                    HeaderName::from_bytes(&key)
                        .map_err(|_| error(node, "use a valid client field name"))?,
                )
            }
            _ => ProxyHeaderValue::Expression(PathExpression::parse(node, bytes)?),
        })
    }
}
