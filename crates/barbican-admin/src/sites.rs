//! Render standalone nginx site files from validated operator input.
use crate::Error;
pub use crate::sites_inventory::{Site, configuration, inventory};
use std::{net::SocketAddr, path::Path};

/// Canonical site name suitable for DNS, an nginx token and a filename.
///
/// # Errors
/// Returns an error for a wildcard, an invalid DNS label or a non-ASCII name.
pub fn name(input: &str) -> Result<String, Error> {
    if input.len() > 253
        || !input.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::Invalid("expected a literal DNS hostname"));
    }
    Ok(input.to_ascii_lowercase())
}

/// Validate a path for use inside a double-quoted nginx argument.
///
/// # Errors
/// Returns an error for relative paths or bytes that can change the nginx argument.
pub fn literal_path(path: &Path) -> Result<&str, Error> {
    path.to_str()
        .filter(|s| {
            path.is_absolute()
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'$' | b'\\'))
        })
        .ok_or(Error::Invalid("expected a literal absolute UTF-8 path"))
}

/// Application type selected by site creation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Serve static assets with precompressed siblings and cache expiry.
    Static,
    /// Serve verified PHP scripts and split path info.
    Php,
    /// `WordPress` with a rate-limited login and restricted application paths.
    Wordpress,
    /// Route Laravel through its public index.
    Laravel,
    /// Forward HTTP requests to a fixed TCP endpoint.
    Proxy,
    /// Serve an HTTP application with WebSocket upgrades.
    Python,
    /// Redirect to a fixed HTTP or HTTPS origin.
    Redirect,
}

fn redirect_origin(value: &str) -> Result<String, Error> {
    let bad =
        Error::Invalid("specify an HTTP or HTTPS origin with a DNS name and optional numeric port");
    let (scheme, authority) = value.trim_end_matches('/').split_once("://").ok_or(bad)?;
    if !matches!(scheme, "http" | "https") {
        return Err(Error::Invalid("expected http or https redirect scheme"));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (
            host,
            Some(
                port.parse::<u16>()
                    .ok()
                    .filter(|n| *n != 0)
                    .ok_or(Error::Invalid("invalid redirect port"))?,
            ),
        ),
        None => (authority, None),
    };
    let host = name(host)?;
    Ok(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Generate a self-contained virtual host.
///
/// # Errors
/// Returns an error for invalid names, paths, listeners or application destinations.
pub fn render(
    app: Kind,
    names: &[String],
    root: &Path,
    listen: SocketAddr,
    destination: &str,
) -> Result<String, Error> {
    if names.is_empty() || names.len() > 100 || !listen.ip().is_loopback() || listen.port() == 0 {
        return Err(Error::Invalid(
            "specify site names and a numeric loopback listener with a nonzero port",
        ));
    }
    let names = names
        .iter()
        .map(|n| name(n))
        .collect::<Result<Vec<_>, _>>()?;
    if names
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        != names.len()
    {
        return Err(Error::Invalid("duplicate site name"));
    }
    let names = names.join(" ");
    if app == Kind::Redirect {
        let origin = redirect_origin(destination)?;
        return Ok(format!(
            include_str!("templates/redirect.conf.in"),
            listen = listen,
            names = names,
            origin = origin
        ));
    }
    let root = literal_path(root)?;
    if app == Kind::Static {
        return Ok(format!(
            include_str!("templates/static.conf.in"),
            listen = listen,
            names = names,
            root = root
        ));
    }
    if matches!(app, Kind::Proxy | Kind::Python) {
        let local = destination.strip_prefix("unix:").unwrap_or(destination);
        let addr = if local.starts_with('/') {
            let path = literal_path(Path::new(local))?;
            if path.contains([':', '?', '#', '@'])
                || std::os::unix::net::SocketAddr::from_pathname(path).is_err()
            {
                return Err(Error::Invalid("invalid HTTP upstream socket path"));
            }
            format!(r#""http://unix:{path}""#)
        } else {
            let tcp = destination
                .parse::<SocketAddr>()
                .ok()
                .filter(|a| a.port() != 0)
                .ok_or(Error::Invalid(
                    "specify an HTTP origin address and port or absolute Unix socket",
                ))?;
            format!("http://{tcp}")
        };
        return Ok(if app == Kind::Python {
            format!(
                include_str!("templates/python.conf.in"),
                listen = listen,
                names = names,
                root = root,
                addr = addr
            )
        } else {
            format!(
                include_str!("templates/proxy.conf.in"),
                listen = listen,
                names = names,
                root = root,
                addr = addr
            )
        });
    }
    php(app, &names, root, listen, destination)
}

fn php(
    app: Kind,
    names: &str,
    root: &str,
    listen: SocketAddr,
    pool: &str,
) -> Result<String, Error> {
    let endpoint = if let Some(path) = pool
        .strip_prefix("unix:")
        .or_else(|| pool.starts_with('/').then_some(pool))
    {
        format!("unix:{}", literal_path(Path::new(path))?)
    } else {
        pool.parse::<SocketAddr>()
            .ok()
            .filter(|s| s.ip().is_loopback() && s.port() != 0)
            .ok_or(Error::Invalid(
                "specify unix:/absolute/socket or numeric loopback IP:port for PHP-FPM",
            ))?
            .to_string()
    };
    let params = include_str!("templates/php-params.conf.in").trim_end();
    if app == Kind::Wordpress {
        let primary = names
            .split_ascii_whitespace()
            .next()
            .ok_or(Error::Invalid("missing site name"))?;
        return Ok(format!(
            include_str!("templates/wordpress.conf.in"),
            listen = listen,
            names = names,
            root = root,
            endpoint = endpoint,
            params = params,
            primary = primary
        ));
    }
    let (handler, guard) = match app {
        Kind::Php => (
            r"~ (?-i:\.php)(/|$)",
            r"        fastcgi_split_path_info ^(.+?\.php)(/.*)$;
        set $path_info $fastcgi_path_info;
        try_files $fastcgi_script_name =404;
        fastcgi_param PATH_INFO $path_info;",
        ),
        Kind::Laravel => (r"~ ^(?-i:/index\.php)$", "        try_files $uri =404;"),
        _ => return Err(Error::Invalid("expected a PHP application")),
    };
    Ok(format!(
        include_str!("templates/php.conf.in"),
        listen = listen,
        names = names,
        params = params,
        handler = handler,
        guard = guard,
        root = root,
        endpoint = endpoint
    ))
}

const BEGIN: &[u8] = b"# barbican:begin site v1\n";
const END: &[u8] = b"# barbican:end site\n";

/// Return the byte range owned by a versioned site block.
///
/// # Errors
/// Rejects incomplete, repeated or reversed marker lines.
pub fn managed_section(bytes: &[u8]) -> Result<Option<std::ops::Range<usize>>, Error> {
    let mut start = None;
    let mut end = None;
    let mut offset = 0;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        if line == BEGIN && start.replace(offset + line.len()).is_some()
            || line == END && end.replace(offset).is_some()
        {
            return Err(Error::Invalid("duplicate managed site markers"));
        }
        offset += line.len();
    }
    match (start, end) {
        (None, None) => Ok(None),
        (Some(a), Some(b)) if a <= b => Ok(Some(a..b)),
        _ => Err(Error::Invalid("expected one complete managed site block")),
    }
}
