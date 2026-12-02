//! Conservative directive validation and the source of the compatibility matrix.

use crate::{ConfigError, Directive, Span, StaticConfig, static_config::compile_optional};
use std::{fmt::Write, path::Path};

/// The three semantic compatibility states from the product specification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Implemented semantics with differential evidence in the stated scope.
    Supported,
    /// Accepted with a notice and deliberately no runtime effect.
    Ignored,
    /// Rejected by default; explicit lenient mode emits a warning.
    Unsupported,
}

/// A directive family in the generated compatibility matrix.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Exact directive name, or an explicitly indicated family ending in `*`.
    pub name: &'static str,
    /// Current semantic status, independent of syntax acceptance.
    pub status: Status,
    /// Implementation boundary or operator alternative.
    pub note: &'static str,
}

/// Severity of a configuration-validation diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    /// An ignored setting has no effect.
    Notice,
    /// Explicit lenient mode bypassed unsupported semantics.
    Warning,
    /// Configuration must not be accepted.
    Error,
}

/// A diagnostic with its source location and actionable explanation.
#[derive(Clone, Debug)]
pub struct Diagnostic {
    /// Log severity.
    pub severity: Severity,
    /// Diagnostic without argument values (which may contain credentials).
    pub message: String,
    /// Responsible directive location.
    pub span: Span,
}

/// Return the semantic registry behind the generated compatibility matrix.
#[must_use]
pub fn registry() -> Vec<Entry> {
    let mut entries: Vec<_> = UNSUPPORTED.split_whitespace().map(|name| Entry {
        name, status: Status::Unsupported,
        note: "Use nginx for configurations that need this directive. Explicit lenient mode checks syntax/loading only.",
    }).collect();
    entries.push(Entry {
        name: "server_names_hash_bucket_size",
        status: Status::Ignored,
        note: "One decimal byte count at http scope. Emits a notice. Barbican's virtual host lookup does not use nginx hash buckets.",
    });
    entries.push(Entry {
        name: "ssl_dhparam",
        status: Status::Ignored,
        note: "One parameter file in http or server. Emits a notice. Barbican uses ECDHE and does not open the finite-field DH file.",
    });
    entries.push(Entry {
        name: "worker_processes",
        status: Status::Ignored,
        note: "Main context, once. Accepts auto or one nonnegative integer. Emits a notice.",
    });
    entries.push(Entry {
        name: "worker_connections",
        status: Status::Ignored,
        note: "Events context, once. Accepts one positive integer. Emits a notice.",
    });
    entries.push(Entry {
        name: "include",
        status: Status::Supported,
        note: "One path ending in a semicolon. Literal and byte-pattern includes expand in source order in files and -g. See the tested patterns and resource limits in [configuration.md](configuration.md).",
    });
    entries.push(Entry {
        name: "barbican_compat",
        status: Status::Supported,
        note: "Barbican extension. Main context, once. Accepts one of strict or lenient.",
    });
    entries.push(Entry {name:"stream", status:Status::Supported, note:"Dedicated numeric loopback TCP and UDP listeners with configured upstreams, access rules and timeouts. See the transport differential."});
    entries.push(Entry {
        name: "proxy_timeout",
        status: Status::Supported,
        note: "Stream and stream server contexts: inactivity in both directions ends a TCP relay or UDP session.",
    });
    entries.push(Entry {name:"ssl_preread",status:Status::Supported,note:"Stream and stream server contexts: extract SNI for an exact map with a configured fallback. TLS passes through to the origin."});
    entries.push(Entry {name:"proxy_protocol",status:Status::Supported,note:"TCP stream: accept v1/v2 with the listen parameter; proxy_protocol on sends a v1 preamble to the origin."});
    entries.extend(STATIC_RULES.iter().map(|&(name, note)| Entry {
        name,
        status: Status::Supported,
        note,
    }));
    entries.sort_by_key(|entry| entry.name);
    entries
}

/// Validate the expanded directives returned by [`crate::load`] or [`crate::load_with_globals`].
///
/// # Errors
/// Invalid or repeated compatibility settings fail even in lenient mode.
pub fn validate(nodes: &[Directive]) -> Result<Vec<Diagnostic>, ConfigError> {
    validate_for_test(nodes, Path::new("")).map(|validation| validation.diagnostics)
}

/// Validation diagnostics and, when strictly checked, the compiled static server.
#[derive(Debug)]
pub struct Validation {
    /// Notices, warnings or errors to emit on stderr.
    pub diagnostics: Vec<Diagnostic>,
    /// Complete static configuration for a successful strict serving check.
    pub static_config: Option<StaticConfig>,
}

/// Check configuration for the nginx-style test modes, without opening sockets.
///
/// Standalone trees resolve relative password files under `prefix`. For loaded
/// files use [`crate::LoadedConfig::validate_for_test`] to keep their include base.
///
/// # Errors
/// Invalid worker settings, malformed policy and unexpanded includes fail in all modes.
pub fn validate_for_test(nodes: &[Directive], prefix: &Path) -> Result<Validation, ConfigError> {
    validate_with_directory(nodes, prefix, prefix)
}

pub(crate) fn validate_with_directory(
    nodes: &[Directive],
    prefix: &Path,
    config_dir: &Path,
) -> Result<Validation, ConfigError> {
    let (lenient, mut diagnostics) = classify(nodes, false)?;
    let mut static_config = None;
    if diagnostics.iter().all(|d| d.severity == Severity::Notice) {
        match compile_optional(nodes, prefix, config_dir) {
            Ok(compiled) => {
                if let Some(config) = &compiled {
                    diagnostics.extend_from_slice(config.warnings());
                }
                if !lenient {
                    static_config = compiled;
                }
            }
            Err(error) => diagnostics.push(Diagnostic {
                severity: if lenient {
                    Severity::Warning
                } else {
                    Severity::Error
                },
                message: error.message,
                span: error.span,
            }),
        }
    }
    Ok(Validation {
        diagnostics,
        static_config,
    })
}

pub(crate) fn classify(
    nodes: &[Directive],
    force_strict: bool,
) -> Result<(bool, Vec<Diagnostic>), ConfigError> {
    let mut mode = None;
    for node in nodes {
        if node.name.value == b"barbican_compat" {
            if mode.is_some() || node.children.is_some() || node.arguments.len() != 1 {
                return Err(ConfigError::new(
                    "barbican_compat requires one strict|lenient value, once at top level",
                    node.span.clone(),
                ));
            }
            mode = Some(match node.arguments[0].value.as_slice() {
                b"strict" => false,
                b"lenient" => true,
                _ => {
                    return Err(ConfigError::new(
                        "barbican_compat expects strict or lenient",
                        node.span.clone(),
                    ));
                }
            });
        }
    }
    let mut diagnostics = Vec::new();
    let lenient = mode.unwrap_or(false) && !force_strict;
    visit(nodes, None, lenient, &mut diagnostics)?;
    Ok((lenient, diagnostics))
}

fn visit(
    nodes: &[Directive],
    parent: Option<&[u8]>,
    lenient: bool,
    output: &mut Vec<Diagnostic>,
) -> Result<(), ConfigError> {
    let mut ignored_settings = std::collections::BTreeSet::new();
    for node in nodes {
        let name = node.name.value.as_slice();
        if name == b"stream" && parent.is_none() {
            continue; // Its context-specific grammar is checked by the stream compiler.
        }
        if name == b"include" {
            return Err(ConfigError::new(
                "unexpanded include: load the configuration before validating it",
                node.name.span.clone(),
            ));
        }
        if name == b"barbican_compat" {
            if parent.is_some() {
                return Err(ConfigError::new(
                    "barbican_compat is only allowed at top level",
                    node.span.clone(),
                ));
            }
            continue;
        }
        let ignored = matches!(
            name,
            b"worker_processes"
                | b"worker_connections"
                | b"ssl_dhparam"
                | b"server_names_hash_bucket_size"
        );
        if matches!(name, b"map" | b"geo") {
            if parent != Some(b"http") {
                output.push(Diagnostic {
                    severity: if lenient {
                        Severity::Warning
                    } else {
                        Severity::Error
                    },
                    message: format!("use {} only inside http", String::from_utf8_lossy(name)),
                    span: node.name.span.clone(),
                });
            }
            continue;
        }
        if name == b"types" {
            if !matches!(parent, Some(b"http" | b"server" | b"location")) {
                output.push(Diagnostic {
                    severity: if lenient {
                        Severity::Warning
                    } else {
                        Severity::Error
                    },
                    message: "use types only in http, server or location".into(),
                    span: node.name.span.clone(),
                });
            }
            continue;
        }
        if STATIC_RULES.iter().any(|&(key, _)| key.as_bytes() == name) {
            if let Some(children) = &node.children {
                visit(children, Some(name), lenient, output)?;
            }
            continue;
        }
        let message = if ignored {
            validate_ignored_setting(node, parent, !ignored_settings.insert(name))?;
            ignored_notice(name).to_owned()
        } else if name == b"load_module"
            || name == b"mail"
            || name.starts_with(b"lua_")
            || name.starts_with(b"perl_")
            || name.starts_with(b"js_")
        {
            "unsupported native/extension module; retain nginx or use a future WASM plugin"
                .to_owned()
        } else {
            "unsupported directive semantics; retain nginx for serving (lenient mode checks syntax/loading only)".to_owned()
        };
        let escaped: String = name
            .iter()
            .flat_map(|byte| byte.escape_ascii())
            .map(char::from)
            .collect();
        output.push(Diagnostic {
            severity: if ignored {
                Severity::Notice
            } else if lenient {
                Severity::Warning
            } else {
                Severity::Error
            },
            message: format!("\"{escaped}\": {message}"),
            span: node.name.span.clone(),
        });
        if let Some(children) = &node.children {
            visit(children, Some(name), lenient, output)?;
        }
    }
    Ok(())
}

fn ignored_notice(name: &[u8]) -> &'static str {
    if name == b"server_names_hash_bucket_size" {
        "accepted but ignored because virtual host lookup does not use nginx hash buckets"
    } else if name == b"ssl_dhparam" {
        "accepted but ignored; ECDHE does not use a finite-field DH parameter file"
    } else {
        "accepted but ignored; does not configure workers or enforce a connection limit"
    }
}

fn validate_ignored_setting(
    node: &Directive,
    parent: Option<&[u8]>,
    seen: bool,
) -> Result<(), ConfigError> {
    let is_processes = node.name.value == b"worker_processes";
    let (name, allowed) = if is_processes {
        ("worker_processes", parent.is_none())
    } else if node.name.value == b"server_names_hash_bucket_size" {
        ("server_names_hash_bucket_size", parent == Some(b"http"))
    } else if node.name.value == b"ssl_dhparam" {
        ("ssl_dhparam", matches!(parent, Some(b"http" | b"server")))
    } else {
        ("worker_connections", parent == Some(b"events"))
    };
    let error = |message| ConfigError::new(message, node.header_terminator.clone());
    if !allowed {
        return Err(error(format!("\"{name}\" directive is not allowed here")));
    }
    if node.children.is_some() {
        return Err(error(format!(
            "directive \"{name}\" is not terminated by \";\""
        )));
    }
    let [argument] = node.arguments.as_slice() else {
        return Err(error(format!(
            "invalid number of arguments in \"{name}\" directive"
        )));
    };
    if seen {
        return Err(error(format!("\"{name}\" directive is duplicate")));
    }
    if name == "ssl_dhparam" || (is_processes && argument.value == b"auto") {
        return Ok(());
    }
    let number = std::str::from_utf8(&argument.value)
        .ok()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<isize>().ok());
    match number {
        Some(0) if name == "worker_connections" => {
            Err(error("worker_connections must be at least 1".to_owned()))
        }
        Some(_) => Ok(()),
        None => Err(error(format!("\"{name}\" directive invalid value"))),
    }
}

/// Render deterministic Markdown; CI checks this against the committed file.
#[must_use]
pub fn markdown() -> String {
    let mut out = String::from(
        "# Compatibility matrix\n\nGenerated by `cargo run -p barbican-config --example compat_matrix`. Do not edit by hand.\n\nStatic serving entries apply to static virtual servers on numeric loopback listeners.\nStrict `-t` rejects unsupported semantics; explicit `barbican_compat lenient` warns.\nStartup always validates the complete serving configuration.\n\n| Directive | Semantic status | Scope / alternative |\n| --- | --- | --- |\n",
    );
    for entry in registry() {
        let status = match entry.status {
            Status::Supported
                if matches!(
                    entry.name,
                    "barbican_compat"
                        | "barbican_acme"
                        | "barbican_acme_email"
                        | "barbican_sandbox"
                ) =>
            {
                "Supported (Barbican extension)"
            }
            Status::Supported => "Supported within the stated scope",
            Status::Ignored => "Accepted and ignored",
            Status::Unsupported => "Unsupported",
        };
        let _ = writeln!(out, "| `{}` | {} | {} |", entry.name, status, entry.note);
    }
    out.push_str("\nUnknown directives are rejected by default and produce warnings in explicit lenient mode. An asterisk denotes a directive family. See the [nginx configuration differential results](validation/nginx-differential.json) and [static HTTP comparison](../tests/compat/static_http.py).\n");
    out
}

const STATIC_RULES: &[(&str, &str)] = &[
    (
        "barbican_connect_allow",
        "Barbican extension on a dedicated TLS server with auth_basic. Each declaration allows exactly one numeric loopback TCP endpoint for HTTP/1.1 CONNECT.",
    ),
    (
        "barbican_sandbox",
        "Main-context on/off. Linux daemon confinement for static sites, HTTP reverse proxies and local PHP-FPM with Landlock and seccomp. Supports the packaged systemd control socket. Unix upstreams and notified services with TCP upstreams require ABI 9. Default off.",
    ),
    (
        "barbican_acme",
        "Barbican extension. Main context on/off. Selects in-process certificate renewal after generation activation.",
    ),
    (
        "barbican_acme_email",
        "Barbican extension. Main context optional default contact mailbox for managed certificate operations.",
    ),
    (
        "rewrite",
        "Ordered URI regex rewrites in server and location; numeric captures, current query propagation, last, break, redirect and permanent.",
    ),
    (
        "set",
        "Assign request-local variables in server and location rewrite order. Values can feed conditions, returns, map, geo, proxy_set_header and hash keys.",
    ),
    (
        "if",
        "Ordered server and location conditions containing one return. Supports truth, equality, inequality and capture-free bounded regex comparisons on request and assigned variables. URI internal redirects repeat the server phase.",
    ),
    (
        "geo",
        "HTTP CIDR tables using the effective client IP or a source variable. Longest IPv4/IPv6 prefix, literal results, default, include and delete. Results can supply HTTP maps, proxy headers and hash keys.",
    ),
    (
        "set_real_ip_from",
        "Trust numeric IPv4 and IPv6 transport peers or CIDRs in http, server and location. A local list replaces inherited networks.",
    ),
    (
        "real_ip_header",
        "Select the HTTP header containing the client address, or proxy_protocol for the advertised source on a trusted connection. Defaults to X-Real-IP. X-Forwarded-For supports repeated fields; custom fields use their first value.",
    ),
    (
        "real_ip_recursive",
        "Walk the address chain from the trusted end when enabled, or take the last address when disabled.",
    ),
    (
        "map",
        "HTTP maps read by proxy_set_header and upstream hash: composite source, exact keys, hostname masks, ordered PCRE2 expressions with row-local captures, default, chained variables and volatile evaluation.",
    ),
    (
        "hash",
        "Weighted key hashing or consistent hashing in a named HTTP upstream. Keys combine literals, HTTP maps and supported request variables. Empty keys use weighted round robin.",
    ),
    (
        "ip_hash",
        "Client-IP affinity in named HTTP upstreams. Uses the first three IPv4 bytes or all 16 IPv6 bytes, configured weights and bounded reselection for unavailable peers.",
    ),
    (
        "keepalive",
        "Upstream context: cache idle sockets across peer addresses using least-recently-used eviction.",
    ),
    (
        "keepalive_requests",
        "Upstream context: retire a persistent origin socket after this number of exchanges. The frontend directive is unsupported.",
    ),
    (
        "keepalive_time",
        "Upstream context: retire the connection after an exchange when its age exceeds this limit.",
    ),
    (
        "keepalive_timeout",
        "Upstream context: close an idle origin socket after this interval. The frontend directive is unsupported.",
    ),
    (
        "least_conn",
        "Select an eligible upstream peer by active connections divided by weight. Weighted round robin breaks ties. Per-peer max_conns applies to primary and backup peers.",
    ),
    (
        "upstream",
        "Local single-peer FastCGI groups with optional keepalive. Named HTTP groups with numeric TCP peers, weighted round robin, down and backup. Refused connections can fail over before any request bytes are sent.",
    ),
    (
        "proxy_buffering",
        "Batch origin data or forward available frames immediately. Inherited across http, server and location. Supports X-Accel-Buffering yes/no.",
    ),
    (
        "proxy_buffers",
        "In-memory origin read-ahead count and size, inherited across http, server and location. The default is eight page-sized buffers.",
    ),
    (
        "proxy_max_temp_file_size",
        "Maximum cumulative bytes per buffered origin response written to a temporary file. Defaults to 1 GiB. Zero disables spill.",
    ),
    (
        "proxy_connect_timeout",
        "Deadline for opening a TCP connection to a selected origin. Defaults to 60 seconds. Inherited across http, server and location.",
    ),
    (
        "proxy_read_timeout",
        "Timeout for complete upstream headers, then between body reads. Inherited across http, server and location.",
    ),
    (
        "proxy_redirect",
        "Rewrite origin Location and Refresh with default mapping, off, or ordered literal prefix/replacement pairs in http, server and location.",
    ),
    (
        "proxy_next_upstream",
        "Retry on configured connect, header or status conditions within the attempt budget. Replaying a sent POST, LOCK or PATCH requires non_idempotent. Cache updating is unsupported.",
    ),
    (
        "proxy_next_upstream_timeout",
        "Elapsed time limit for starting another origin attempt. Zero disables the retry time limit. Inherited across http, server and location.",
    ),
    (
        "proxy_next_upstream_tries",
        "Maximum origin attempts for a request, including the first. Zero allows all eligible peers. Inherited across http, server and location.",
    ),
    (
        "proxy_intercept_errors",
        "Apply configured error_page mappings to upstream error statuses when on. Defaults to off. Locally generated gateway failures enter normal error handling.",
    ),
    (
        "proxy_temp_path",
        "Temporary directory relative to prefix or absolute, optionally with one to three numeric directory levels.",
    ),
    (
        "proxy_send_timeout",
        "Interval between writes while sending an origin request. Defaults to 60 seconds. Inherited across http, server and location.",
    ),
    (
        "proxy_set_header",
        "Replace, repeat or suppress literal request fields. Inherits the nearest declared list. Supports whole HTTP map variables, static request variables and whole $http_field, $remote_addr, $proxy_host and $proxy_add_x_forwarded_for values. Explicit Upgrade websocket or $http_upgrade and Connection upgrade enable negotiated WebSocket tunnels over HTTP/1.1. Framing remains reserved.",
    ),
    (
        "proxy_hide_header",
        "Hide literal end-to-end origin response fields in http, server or location. Local hide lists replace inherited hide lists.",
    ),
    (
        "proxy_pass_header",
        "Pass literal end-to-end origin fields, including Server and Date. Local pass lists replace inherited pass lists and take priority over hiding.",
    ),
    (
        "proxy_http_version",
        "Upstream HTTP/1.0 (default) or HTTP/1.1, inherited from http, server and location. The default upstream Connection header remains close.",
    ),
    (
        "proxy_pass",
        "Literal HTTP origins with numeric IP addresses, absolute Unix sockets or named TCP upstream groups in locations. Optional literal replacement paths in prefix and exact locations. Bounded buffered exchanges, fixed-length request bodies.",
    ),
    (
        "user",
        "Main-context account and optional group. Linux root startup drops credentials before serving; unprivileged startup warns and ignores the directive.",
    ),
    (
        "alias",
        "Replaces a matched prefix or the full URI in a regex location. Numbered and named location captures can follow a fixed directory prefix.",
    ),
    (
        "pid",
        "One main-context literal path. Relative paths resolve under -p. Defaults to logs/nginx.pid.",
    ),
    (
        "error_log",
        "Static request and daemon diagnostics. File or stderr in main, http, server and location, inherited thresholds from emerg through info. Supports repeated destinations and reopen.",
    ),
    (
        "access_log",
        "Static regular file paths, combined format (also the default), multiple destinations and off in http, server and location. The final location selects the destinations.",
    ),
    (
        "error_page",
        "Special-response mappings in http, server and location. Local URI, named and HTTP(S) targets, multiple codes, = and =status overrides.",
    ),
    (
        "recursive_error_pages",
        "Enable bounded error-page chaining in http, server or location. Defaults to off.",
    ),
    (
        "return",
        "Unconditional server/location responses, redirect URLs and connection close (444). Supports request URI, host, scheme, query, method, headers and request-local variables on bodyless requests.",
    ),
    (
        "try_files",
        "Ordered file/directory probes at server or location scope, URI or named fallback, or =status. Supports $uri and query arguments.",
    ),
    (
        "types",
        "Literal type/subtype and extension mappings in http, server and location. A local table replaces its inherited table. Empty and repeated blocks and included MIME tables are supported.",
    ),
    (
        "events",
        "One top-level events block. The worker_connections setting is accepted with a notice.",
    ),
    (
        "http",
        "One top-level HTTP block containing static virtual servers.",
    ),
    (
        "server",
        "Name-based virtual servers grouped by listen address and port. Inside an upstream, numeric TCP peers support weight, max_conns, max_fails, fail_timeout, backup and down.",
    ),
    (
        "uwsgi_pass",
        "Local standard WSGI requests with zero modifiers to an absolute Unix or loopback TCP socket in a location with a document root.",
    ),
    (
        "scgi_pass",
        "Local SCGI requests to an absolute Unix or loopback TCP socket in a location with a document root.",
    ),
    (
        "uwsgi_param",
        "Inherited application parameters, the standard uwsgi_params include and if_not_empty. Management variables are excluded.",
    ),
    (
        "scgi_param",
        "Inherited application parameters, the standard scgi_params include and if_not_empty. CONTENT_LENGTH is generated from the request body.",
    ),
    (
        "expires",
        "Literal access-time intervals, off, epoch and max. Applied to eligible response statuses in http, server and location.",
    ),
    (
        "gzip_static",
        "Serve regular precompressed .gz siblings in static locations with off, on or always.",
    ),
    (
        "gzip_vary",
        "Emit Vary: Accept-Encoding for an available gzip_static on representation.",
    ),
    (
        "auth_basic",
        "Literal HTTP Basic realm or off in http, server and location. Independent realm and password-file inheritance.",
    ),
    (
        "auth_basic_user_file",
        "Literal htpasswd path with bcrypt entries, absolute or relative to the main configuration directory. Checked at request time within bounded file and verification limits.",
    ),
    (
        "allow",
        "Ordered IPv4, IPv6, CIDR and all address rules in http, server and location; evaluated after real-IP selection.",
    ),
    (
        "deny",
        "Return 403 for a matching client address. Scope-local allow or deny rules replace the inherited list.",
    ),
    (
        "add_header",
        "Literal security response fields, optional always, repeated fields and standard http/server/location inheritance.",
    ),
    (
        "autoindex",
        "Explicit off in http, server or location. Static directories require an index and never produce a listing.",
    ),
    (
        "server_tokens",
        "Explicit off in http, server or location. Built-in Server fields and generated error-page signatures use only the product name.",
    ),
    (
        "limit_conn_zone",
        "HTTP-context named zones keyed by the binary remote address. Compatible reloads share active counts across listeners.",
    ),
    (
        "limit_conn",
        "One or more distinct per-address zones per scope, with 1 to 65535 active requests per client in each. Child rules replace the inherited list. Default rejection is 503.",
    ),
    (
        "limit_req_zone",
        "HTTP context, binary remote address key, bounded named zones, literal rates in requests per second or minute.",
    ),
    (
        "client_body_timeout",
        "Positive idle interval up to 10s between application gateway body reads at http, server or location scope. The independent frontend deadline still bounds the whole upload.",
    ),
    (
        "client_header_timeout",
        "Positive header deadline up to 10s in http or server, identical across virtual hosts sharing one listener. Covers initial HTTP/1 headers and the initial HTTP/2 request after TLS.",
    ),
    (
        "client_max_body_size",
        "Positive request body ceilings up to 1 MiB at http, server and location scope. Oversized uploads receive 413. Use nginx for larger or unlimited request bodies.",
    ),
    (
        "limit_req",
        "One inherited per-address limit per scope with default 503 rejection. Optional positive burst with nodelay.",
    ),
    (
        "fastcgi_pass",
        "Local PHP-FPM over an absolute Unix socket or numeric loopback TCP endpoint, directly or through a single-peer named group, in a location, with an explicit document root and validated SCRIPT_FILENAME.",
    ),
    (
        "fastcgi_hide_header",
        "Remove all occurrences of selected literal application X- fields or Set-Cookie from PHP-FPM replies. HTTP, server and location scopes inherit the nearest list. X-Accel controls are unsupported.",
    ),
    (
        "fastcgi_keep_conn",
        "Inherited on/off flag. A named single-peer local upstream with keepalive caches reusable connections within one serving generation.",
    ),
    (
        "fastcgi_param",
        "Inherited CGI parameters, standard fastcgi.conf/fastcgi_params, request expressions and if_not_empty. PHP settings belong in the FPM pool.",
    ),
    (
        "fastcgi_index",
        "One literal .php index appended to a directory URI in a FastCGI location.",
    ),
    (
        "fastcgi_split_path_info",
        "The Debian PHP split expression, including the saved PATH_INFO pattern in snippets/fastcgi-php.conf.",
    ),
    (
        "ssl_ciphers",
        "Explicit colon-separated TLS 1.2 ECDHE RSA/ECDSA AES-GCM and ChaCha20-Poly1305 suite names, inherited from http or overridden per server.",
    ),
    (
        "ssl_session_cache",
        "off, none or one shared:NAME:SIZE zone (32 KiB to 256 MiB). Stateful sessions share a bounded budget and are isolated by TLS identity and generation.",
    ),
    (
        "ssl_stapling",
        "Enable per-server OCSP stapling from an issuer-authorized response, using the leaf HTTP responder or a configured DER file.",
    ),
    (
        "ssl_stapling_file",
        "Load a DER response for the configured leaf on start or reload. Expired responses are never served.",
    ),
    (
        "ssl_stapling_verify",
        "Require a valid server certificate path to the configured trusted CA bundle before enabling stapling.",
    ),
    (
        "ssl_client_certificate",
        "Absolute PEM path to client trust anchors advertised during the TLS handshake.",
    ),
    (
        "ssl_trusted_certificate",
        "Absolute PEM path to additional trust anchors for client verification, excluded from the advertised CA list.",
    ),
    (
        "ssl_verify_client",
        "off, optional or on. Required sites reject missing client certificates with HTTP 400. Untrusted chains fail during the TLS handshake.",
    ),
    (
        "http2",
        "on or off at http or server scope. TLS listeners negotiate HTTP/2 through ALPN. Cleartext h2c is outside this scope.",
    ),
    (
        "ssl_session_tickets",
        "Enable or disable stateless TLS 1.2 and TLS 1.3 resumption on a virtual server. Default on. Keys are isolated per virtual server and generation.",
    ),
    (
        "ssl_session_timeout",
        "Maximum resumption lifetime, 1 second to 7 days, default 5 minutes. Rotating keys can expire tickets earlier.",
    ),
    (
        "ssl_prefer_server_ciphers",
        "Select server or client cipher order on the TLS virtual server.",
    ),
    (
        "ssl_protocols",
        "TLSv1.2 and TLSv1.3 at http or server scope. The socket default server controls version negotiation.",
    ),
    (
        "ssl_certificate",
        "One absolute PEM chain per server on a TLS loopback listener; SNI selects the certificate.",
    ),
    (
        "ssl_certificate_key",
        "One matching absolute PEM key path in the same server.",
    ),
    (
        "listen",
        "One or more explicit IPv4 or IPv6 loopback sockets, each with a port from 1 to 65535. Supports ssl listeners with SNI, default_server, positive backlog, sndbuf and mandatory PROXY protocol v1/v2 preambles on plaintext sockets. Specify socket options on one listen declaration per address.",
    ),
    (
        "server_name",
        "Exact names, empty names, leading/trailing wildcards, .domain and ordered PCRE2 patterns.",
    ),
    (
        "location",
        "Exact, longest prefix, ^~ and ordered ~ or ~* regex matches, including nested locations. Named locations are internal targets for try_files and error_page.",
    ),
    (
        "root",
        "One explicit literal document root in http, server or location. Relative paths use the -p prefix.",
    ),
    (
        "index",
        "Up to 128 ordered literal ASCII filenames per scope. Repeated directives append; a child list overrides its parent. Defaults to index.html.",
    ),
    (
        "default_type",
        "One type/subtype in http, server or location, inherited unless replaced. Defaults to text/plain for unmapped extensions.",
    ),
];

const UNSUPPORTED: &str = "daemon master_process env send_timeout large_client_header_buffers etag sendfile tcp_nopush tcp_nodelay gzip* brotli_static open_file_cache log_format stub_status proxy_cache* proxy_ssl_* fastcgi_read_timeout fastcgi_buffers fastcgi_intercept_errors sub_filter split_clients mirror secure_link auth_request http3 quic perl_* js_* lua_* mail load_module barbican_security_headers";
