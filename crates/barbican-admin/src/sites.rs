//! Render standalone nginx site files from validated operator input.
use crate::Error;
pub use crate::sites_inventory::{Site, inventory};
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

fn literal_path(path: &Path) -> Result<&str, Error> {
    path.to_str()
        .filter(|s| {
            path.is_absolute()
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_control() || matches!(b, b'"' | b'$' | b'\\'))
        })
        .ok_or(Error::Invalid("expected a literal absolute UTF-8 path"))
}

/// PHP entry points supported by the generated site.
#[derive(Clone, Copy)]
pub enum PhpApp {
    /// Serve verified PHP scripts and split `PATH_INFO`.
    Php,
    /// Route application requests through Laravel's public/index.php.
    Laravel,
}

/// Generate a self-contained PHP-FPM virtual host.
///
/// # Errors
/// Rejects invalid names, paths, listeners and non-local pool addresses.
pub fn php(
    app: PhpApp,
    names: &[String],
    root: &Path,
    listen: SocketAddr,
    pool: &str,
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
    let root = literal_path(root)?;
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
    let names = names.join(" ");
    let (handler, guard) = match app {
        PhpApp::Php => (
            r"~ (?-i:\.php)(/|$)",
            r"        fastcgi_split_path_info ^(.+?\.php)(/.*)$;
        set $path_info $fastcgi_path_info;
        try_files $fastcgi_script_name =404;
        fastcgi_param PATH_INFO $path_info;",
        ),
        PhpApp::Laravel => (r"~ ^(?-i:/index\.php)$", "        try_files $uri =404;"),
    };
    Ok(format!(
        include_str!("templates/php.conf.in"),
        listen = listen,
        names = names,
        handler = handler,
        guard = guard,
        root = root,
        endpoint = endpoint
    ))
}
