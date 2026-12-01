//! Compile local PHP-FPM responders and bounded CGI parameter templates.
use crate::{ConfigError, Directive, HttpMaps, RequestExpression, static_config::error};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Maximum idle PHP-FPM sockets across a serving generation.
pub const MAX_FASTCGI_IDLE: usize = 32;

/// Local PHP-FPM pool address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastcgiEndpoint {
    /// Unix-domain socket with an absolute path.
    Unix(PathBuf),
    /// Numeric loopback TCP endpoint.
    Tcp(SocketAddr),
}

impl FastcgiEndpoint {
    pub(crate) fn parse(node: &Directive, bytes: &[u8]) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "specify unix:/absolute/socket or a numeric loopback address:port",
            )
        };
        let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        if let Some(path) = text.strip_prefix("unix:") {
            if Path::new(path).is_absolute()
                && !path.bytes().any(|b| b.is_ascii_control() || b == b'$')
            {
                return Ok(Self::Unix(path.into()));
            }
        } else if let Ok(addr) = text.parse::<SocketAddr>()
            && addr.ip().is_loopback()
            && addr.port() != 0
        {
            return Ok(Self::Tcp(addr));
        }
        Err(invalid())
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Target {
    pub(crate) endpoint: FastcgiEndpoint,
    pub(crate) cache: Option<(String, crate::Keepalive)>,
}

// Numeric groups with balancing or peer flags remain available to the HTTP proxy.
pub(crate) fn local_group(
    node: &Directive,
    name: &str,
    children: &[Directive],
    unix: bool,
) -> Result<Option<Target>, ConfigError> {
    let invalid = || {
        error(
            node,
            "use one unweighted local PHP-FPM server and optional upstream keepalive settings",
        )
    };
    let mut keepalive = crate::upstream_keepalive::Settings::default();
    let mut endpoint = None;
    for child in children {
        if keepalive.apply(child)? {
            continue;
        }
        if child.name.value == b"server"
            && child.children.is_none()
            && endpoint.is_none()
            && let [word] = child.arguments.as_slice()
            && let Ok(local) = FastcgiEndpoint::parse(child, &word.value)
        {
            endpoint = Some(local);
        } else if unix {
            return Err(invalid());
        } else {
            return Ok(None);
        }
    }
    Ok(endpoint.map(|endpoint| Target {
        endpoint,
        cache: keepalive
            .finish()
            .map(|settings| (name.to_owned(), settings)),
    }))
}

impl Target {
    pub(crate) fn parse(
        node: &Directive,
        word: &[u8],
        groups: &crate::upstream::Groups,
    ) -> Result<Self, ConfigError> {
        let name = String::from_utf8_lossy(word).to_ascii_lowercase();
        if let Some(target) = groups.local.get(&name) {
            return Ok(target.clone());
        }
        if groups.tcp.contains_key(&name) {
            return Err(error(
                node,
                "use a named group with one unweighted local PHP-FPM server",
            ));
        }
        Ok(Self {
            endpoint: FastcgiEndpoint::parse(node, word)?,
            cache: None,
        })
    }
}

/// A configured CGI parameter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastcgiParam {
    /// Literal parameter name.
    pub name: Vec<u8>,
    /// Compiled value.
    pub value: FastcgiValue,
    /// Omit this parameter when expansion is empty.
    pub if_not_empty: bool,
}

/// nginx CGI-specific values and ordinary request expressions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastcgiValue {
    /// Validated script path inside the document root.
    Filename,
    /// Script path with a canonical document root.
    RealFilename,
    /// Normalized URI of the PHP script.
    Script,
    /// Current document URI.
    Uri,
    /// Configured document root.
    Root,
    /// Local listener address.
    ServerAddress,
    /// Local listener port.
    ServerPort,
    /// Name of the selected virtual server.
    ServerName,
    /// Transport peer port.
    RemotePort,
    /// Request media type.
    ContentType,
    /// Request body length.
    ContentLength,
    /// Frontend HTTP protocol.
    Protocol,
    /// HTTPS request indicator.
    Https,
    /// Serving software identification.
    Software,
    /// Rewrite variables, HTTP fields or literal bytes.
    Expression(RequestExpression),
}

/// Candidate in a PHP location's file-existence guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScriptCheck {
    /// Probe the normalized request URI.
    Uri,
    /// Probe the script component after path-info splitting.
    Script,
}

/// Effective `FastCGI` handler for one location.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastcgiPass {
    /// PHP-FPM pool.
    pub endpoint: FastcgiEndpoint,
    /// Request persistent `FastCGI` transport.
    pub keep_conn: bool,
    /// Named upstream and its idle limits.
    pub cache: Option<(String, crate::Keepalive)>,
    /// Inherited parameter list.
    pub params: Arc<Vec<FastcgiParam>>,
    /// Application response fields removed before delivery.
    pub hide_headers: Arc<Vec<http::HeaderName>>,
    /// Optional index appended for directory requests.
    pub index: Option<String>,
    /// Apply the Debian PHP path-info split.
    pub split: bool,
    /// Apply the script-existence `try_files` selection to the effective URI.
    pub check_script: Option<ScriptCheck>,
}

pub(crate) fn param(
    node: &Directive,
    maps: &HttpMaps,
    list: &mut Vec<FastcgiParam>,
) -> Result<(), ConfigError> {
    let [name, value, rest @ ..] = node.arguments.as_slice() else {
        return Err(error(
            node,
            "specify fastcgi_param NAME VALUE [if_not_empty]",
        ));
    };
    if node.children.is_some()
        || !matches!(rest, [] | [_])
        || rest.first().is_some_and(|s| s.value != b"if_not_empty")
        || name.value.is_empty()
        || name.value.len() > 128
        || !name
            .value
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        || matches!(
            name.value.as_slice(),
            b"PHP_VALUE" | b"PHP_ADMIN_VALUE" | b"HTTP_PROXY"
        )
        || value.value.contains(&0)
        || list.len() >= 128
        || list.iter().any(|p| p.name == name.value)
    {
        return Err(error(
            node,
            "use a unique uppercase CGI field and VALUE [if_not_empty]; configure PHP settings in the FPM pool",
        ));
    }
    let word = value.value.as_slice();
    let value = match word {
        b"$document_root$fastcgi_script_name" | b"$request_filename" => FastcgiValue::Filename,
        b"$realpath_root$fastcgi_script_name" => FastcgiValue::RealFilename,
        _ if name.value == b"SCRIPT_FILENAME" => {
            return Err(error(
                node,
                "use SCRIPT_FILENAME $document_root$fastcgi_script_name",
            ));
        }
        b"$fastcgi_script_name" => FastcgiValue::Script,
        b"$document_uri" | b"$uri" => FastcgiValue::Uri,
        b"$document_root" => FastcgiValue::Root,
        b"$server_addr" => FastcgiValue::ServerAddress,
        b"$server_port" => FastcgiValue::ServerPort,
        b"$server_name" => FastcgiValue::ServerName,
        b"$remote_port" => FastcgiValue::RemotePort,
        b"$content_type" => FastcgiValue::ContentType,
        b"$content_length" => FastcgiValue::ContentLength,
        b"$server_protocol" => FastcgiValue::Protocol,
        b"$https" => FastcgiValue::Https,
        b"nginx/$nginx_version" => FastcgiValue::Software,
        _ => FastcgiValue::Expression(RequestExpression::compile(node, word, maps)?),
    };
    list.push(FastcgiParam {
        name: name.value.clone(),
        value,
        if_not_empty: !rest.is_empty(),
    });
    Ok(())
}
