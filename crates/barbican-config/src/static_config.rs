use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{ConfigError, Directive, ast::initial_span, compatibility};

/// Effective settings for one HTTP server serving files on a loopback socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticConfig {
    /// Explicit bind address including its unprivileged port.
    pub listen: SocketAddr,
    /// Document root resolved against the configuration prefix.
    pub root: PathBuf,
    /// Filename to look up for directory requests.
    pub index: String,
    /// Response media type when the default nginx extension table has no match.
    pub default_type: String,
}

/// Compile the expanded configuration for startup. Every directive must be
/// implemented in its supplied form or explicitly recognized as ignored.
///
/// # Errors
/// Returns a located configuration error for unsupported or incomplete settings.
pub fn compile_static(nodes: &[Directive], prefix: &Path) -> Result<StaticConfig, ConfigError> {
    let (_, diagnostics) = compatibility::classify(nodes, true)?;
    if let Some(error) = diagnostics
        .into_iter()
        .find(|d| d.severity == compatibility::Severity::Error)
    {
        return Err(ConfigError::new(error.message, error.span));
    }
    compile_optional(nodes, prefix)?.ok_or_else(|| {
        let span = nodes.first().map_or_else(
            || initial_span(Arc::new(PathBuf::from("<configuration>"))),
            |node| node.name.span.clone(),
        );
        ConfigError::new(
            "no HTTP server configured; add an http block containing one static server",
            span,
        )
    })
}

pub(crate) fn compile_optional(
    nodes: &[Directive],
    prefix: &Path,
) -> Result<Option<StaticConfig>, ConfigError> {
    let mut http = None;
    let mut events = None;
    for node in nodes {
        match node.name.value.as_slice() {
            b"barbican_compat" | b"worker_processes" => {}
            b"http" => set_once(&mut http, node, node)?,
            b"events" => {
                set_once(&mut events, node, node)?;
                for setting in block(node)? {
                    if setting.name.value != b"worker_connections" {
                        return Err(wrong_context(setting));
                    }
                }
            }
            _ => return Err(wrong_context(node)),
        }
    }
    let Some(http) = http else { return Ok(None) };
    if events.is_none() {
        return Err(error(http, "add a top-level events {} block to serve HTTP"));
    }
    let mut inherited = FileSettings::default();
    let mut server = None;
    for node in block(http)? {
        if node.name.value == b"server" {
            set_once(&mut server, node, node)?;
        } else {
            inherited.apply(node, prefix)?;
        }
    }
    let server = server.ok_or_else(|| error(http, "add one server block inside http"))?;
    let mut local = FileSettings::default();
    let mut listen = None;
    for node in block(server)? {
        if node.name.value == b"listen" {
            let addr = std::str::from_utf8(argument(node)?)
                .ok()
                .filter(|address| !address.contains('%'))
                .and_then(|address| address.parse::<SocketAddr>().ok())
                .filter(|address| address.ip().is_loopback() && address.port() >= 1024)
                .ok_or_else(|| {
                    error(
                        node,
                        "use a numeric loopback IP and an explicit port from 1024 to 65535",
                    )
                })?;
            set_once(&mut listen, addr, node)?;
        } else {
            local.apply(node, prefix)?;
        }
    }
    Ok(Some(StaticConfig {
        listen: listen.ok_or_else(|| {
            error(
                server,
                "add listen with a loopback IP and explicit unprivileged port",
            )
        })?,
        root: local
            .root
            .or(inherited.root)
            .ok_or_else(|| error(server, "set an explicit document root in http or server"))?,
        index: local
            .index
            .or(inherited.index)
            .unwrap_or_else(|| "index.html".to_owned()),
        default_type: local
            .default_type
            .or(inherited.default_type)
            .unwrap_or_else(|| "text/plain".to_owned()),
    }))
}

#[derive(Default)]
struct FileSettings {
    root: Option<PathBuf>,
    index: Option<String>,
    default_type: Option<String>,
}

impl FileSettings {
    fn apply(&mut self, node: &Directive, prefix: &Path) -> Result<(), ConfigError> {
        match node.name.value.as_slice() {
            b"root" => {
                let bytes = argument(node)?;
                if bytes.is_empty() || bytes.iter().any(|b| matches!(b, 0 | b'$')) {
                    return Err(error(node, "use a nonempty literal directory path"));
                }
                #[cfg(unix)]
                let path = {
                    use std::os::unix::ffi::OsStrExt;
                    Path::new(std::ffi::OsStr::from_bytes(bytes))
                };
                #[cfg(not(unix))]
                let path = Path::new(
                    std::str::from_utf8(bytes)
                        .map_err(|_| error(node, "use a UTF-8 document root on this platform"))?,
                );
                set_once(&mut self.root, prefix.join(path), node)
            }
            b"index" => {
                let name = argument(node)?;
                if name.is_empty()
                    || matches!(name, b"." | b"..")
                    || !name
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                {
                    return Err(error(
                        node,
                        "use one literal filename containing ASCII letters, digits, dots, dashes or underscores",
                    ));
                }
                set_once(
                    &mut self.index,
                    String::from_utf8_lossy(name).into_owned(),
                    node,
                )
            }
            b"default_type" => {
                let value = std::str::from_utf8(argument(node)?)
                    .ok()
                    .filter(|mime| {
                        mime.split_once('/')
                            .is_some_and(|(major, minor)| mime_token(major) && mime_token(minor))
                    })
                    .ok_or_else(|| {
                        error(node, "use one literal type/subtype without parameters")
                    })?;
                set_once(&mut self.default_type, value.to_owned(), node)
            }
            _ => Err(wrong_context(node)),
        }
    }
}

fn mime_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
}

fn error(node: &Directive, alternative: &str) -> ConfigError {
    ConfigError::new(
        format!(
            "\"{}\": {alternative}; retain nginx for other configurations",
            node.name.value.escape_ascii()
        ),
        node.name.span.clone(),
    )
}

fn wrong_context(node: &Directive) -> ConfigError {
    error(node, "use only directives supported in this context")
}

fn block(node: &Directive) -> Result<&[Directive], ConfigError> {
    if !node.arguments.is_empty() {
        return Err(error(node, "use a block with no arguments"));
    }
    node.children
        .as_deref()
        .ok_or_else(|| error(node, "use an opening and closing brace for this block"))
}

fn argument(node: &Directive) -> Result<&[u8], ConfigError> {
    if let [value] = node.arguments.as_slice()
        && node.children.is_none()
    {
        Ok(&value.value)
    } else {
        Err(error(
            node,
            "use exactly one argument followed by a semicolon",
        ))
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, node: &Directive) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(error(node, "use one declaration in this context"));
    }
    *slot = Some(value);
    Ok(())
}
