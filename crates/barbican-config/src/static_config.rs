mod basic_auth;
mod tls;
use crate::StaticAlias;
pub use basic_auth::BasicAuth;
use http::HeaderValue;
use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
pub use tls::{
    ClientAuth, ClientVerification, SessionZone, TlsCipher, TlsIdentity, TlsPolicy, TlsVersions,
};

use crate::compatibility::{Diagnostic, Severity};
use crate::routing::{Matcher, Names, StaticServer};
use crate::{ConfigError, Directive, ast::initial_span, compatibility};

/// Process-wide ACME renewal policy, applied only after a generation is published.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AcmePolicy {
    /// Let the running daemon own scheduled checks.
    pub enabled: bool,
    /// Optional default ACME contact mailbox.
    pub email: Option<String>,
}

fn acme_policy(nodes: &[Directive]) -> Result<AcmePolicy, ConfigError> {
    let mut enabled = None;
    let mut email = None;
    for node in nodes {
        match node.name.value.as_slice() {
            b"barbican_acme" => {
                let value = match argument(node)? {
                    b"on" => true,
                    b"off" => false,
                    _ => return Err(error(node, "use barbican_acme on or off")),
                };
                set_once(&mut enabled, value, node)?;
            }
            b"barbican_acme_email" => {
                let s = std::str::from_utf8(argument(node)?)
                    .map_err(|_| error(node, "use one contact mailbox"))?;
                let valid = s.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                });
                if !valid
                    || s.len() > 254
                    || !s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+')
                    })
                {
                    return Err(error(node, "use one contact mailbox"));
                }
                set_once(&mut email, s.to_owned(), node)?;
            }
            _ => {}
        }
    }
    Ok(AcmePolicy {
        enabled: enabled.unwrap_or(false),
        email,
    })
}

/// Compiled HTTP listeners, virtual servers and their shared file policies.
#[derive(Debug, Clone)]
pub struct StaticConfig {
    /// Dedicated transport-layer listeners.
    pub streams: Vec<crate::StreamServer>,
    /// Main configuration directory to confine for an explicitly sandboxed daemon.
    pub sandbox_dir: Option<PathBuf>,
    /// Per-address rate zones in declaration order.
    pub rate_zones: Vec<crate::RateZone>,
    /// Per-client concurrent request zones.
    pub connection_zones: Vec<crate::ConnectionZone>,
    /// Effective daemon renewal policy.
    pub acme: AcmePolicy,
    /// Compiled HTTP map variables.
    pub maps: crate::HttpMaps,
    /// Main-context destinations for daemon lifecycle diagnostics.
    pub daemon_logs: Arc<Vec<crate::ErrorLog>>,
    /// Requested Unix user and group. The default group has the same name as the user.
    pub user: Option<(String, String)>,
    /// PID file resolved against the configuration prefix.
    pub pid_path: PathBuf,
    listeners: Vec<StaticListener>,
    files: Vec<StaticFiles>,
    server_sources: Vec<(std::ops::Range<usize>, Arc<PathBuf>)>,
    pub(crate) warnings: Vec<Diagnostic>,
    log_paths: BTreeSet<PathBuf>,
}

/// One listening address and its virtual server selection table.
#[derive(Debug, Clone)]
pub struct StaticListener {
    /// Explicit numeric CONNECT targets on a dedicated, authenticated TLS listener.
    pub connect_allow: Vec<SocketAddr>,
    /// Local address including port.
    pub listen: SocketAddr,
    /// Absolute certificate chain and key paths in virtual server order on a TLS socket.
    pub tls: Vec<TlsIdentity>,
    /// Require a PROXY protocol preamble on every connection.
    pub proxy_protocol: bool,
    /// Enabled TLS versions from the default virtual server on this socket.
    pub tls_versions: TlsVersions,
    /// Explicit socket send buffer in bytes.
    pub send_buffer: Option<usize>,
    /// Explicit maximum queue of pending TCP connections.
    pub listen_backlog: Option<i32>,
    names: Names,
    servers: Vec<Arc<StaticServer>>,
    default: Option<usize>,
}

impl StaticConfig {
    /// Endpoints in first-declaration order. Stream-only configurations have none.
    #[must_use]
    pub fn listeners(&self) -> &[StaticListener] {
        &self.listeners
    }

    /// Visit effective content roots and alias bases with the source file of their virtual server.
    pub fn visit_content_roots(&self, mut visit: impl FnMut(&Path, &Path)) {
        self.visit_file_policies(|source, policy| {
            if let Some(root) = policy.root.as_deref() {
                visit(source, root);
            }
        });
    }

    /// Visit the effective serving policies and the source of each virtual server.
    pub fn visit_file_policies(&self, mut visit: impl FnMut(&Path, &StaticFiles)) {
        for (scopes, source) in &self.server_sources {
            for policy in &self.files[scopes.clone()] {
                visit(source, policy);
            }
        }
    }

    /// Effective policies of each virtual server on every address where it serves traffic.
    /// The optional hostname uses normal explicit name matching, without default-server fallback.
    pub fn visit_servers(
        &self,
        hostname: Option<&str>,
        mut visit: impl FnMut(
            &StaticListener,
            &StaticServer,
            Option<&TlsIdentity>,
            &Path,
            &[StaticFiles],
        ),
    ) {
        for listener in self.listeners() {
            let selected = hostname.and_then(|name| listener.named_server(name));
            for (index, server) in listener.servers.iter().enumerate() {
                if hostname.is_some() && selected.is_none_or(|target| target.files != server.files)
                {
                    continue;
                }
                let index_of_source = self
                    .server_sources
                    .partition_point(|(range, _)| range.end <= server.files);
                let (range, source) = &self.server_sources[index_of_source];
                visit(
                    listener,
                    server,
                    listener.tls.get(index),
                    source,
                    &self.files[range.clone()],
                );
            }
        }
    }

    /// Visit each configured chain and key with its server's configuration source.
    pub fn visit_tls_identities(&self, mut visit: impl FnMut(&Path, &TlsIdentity)) {
        for listener in self.listeners() {
            for (server, id) in listener.servers.iter().zip(&listener.tls) {
                let index = self
                    .server_sources
                    .partition_point(|(range, _)| range.end <= server.files);
                if let Some((_, source)) = self.server_sources.get(index) {
                    visit(source, id);
                }
            }
        }
    }

    /// Located warnings for accepted declarations.
    #[must_use]
    pub fn warnings(&self) -> &[Diagnostic] {
        &self.warnings
    }

    /// Unique log files to open at startup, including shadowed declarations.
    pub fn log_paths(&self) -> impl Iterator<Item = &Path> {
        self.log_paths.iter().map(PathBuf::as_path)
    }

    /// File policies referenced by the compiled routing tables.
    #[must_use]
    pub fn files(&self) -> &[StaticFiles] {
        &self.files
    }
}

impl StaticListener {
    fn configure_connect(
        &mut self,
        node: &Directive,
        files: &StaticFiles,
        sandboxed: bool,
    ) -> Result<(), ConfigError> {
        for setting in block(node)?
            .iter()
            .filter(|d| d.name.value == b"barbican_connect_allow")
        {
            if sandboxed
                || self.tls.is_empty()
                || files.basic_auth.is_none()
                || files.limit_req.is_some()
                || files.limit_conn.is_some()
                || !files.rewrite_steps.is_empty()
                || files.return_rule.is_some()
            {
                return Err(error(
                    setting,
                    "use a dedicated TLS server with auth_basic and its password file; keep request rewrite, admission zones and daemon sandbox on separate listeners or instances",
                ));
            }
            let target = crate::stream::address(setting)?;
            if self.connect_allow.contains(&target) {
                return Err(error(setting, "list each CONNECT destination once"));
            }
            self.connect_allow.push(target);
        }
        if !self.connect_allow.is_empty() && self.servers.len() != 1 {
            return Err(error(
                node,
                "use a dedicated TLS listen address for authenticated CONNECT",
            ));
        }
        Ok(())
    }

    fn add_server(
        &mut self,
        server: &Arc<StaticServer>,
        files: &[StaticFiles],
        node: &Directive,
    ) -> Result<(), ConfigError> {
        if let Some(first) = self.servers.first()
            && files[first.files].client_header_timeout != files[server.files].client_header_timeout
        {
            let setting = node
                .children
                .iter()
                .flatten()
                .find(|d| d.name.value == b"client_header_timeout")
                .unwrap_or(node);
            return Err(error(
                setting,
                "use the same client_header_timeout on hosts sharing a listener, or set it once in http",
            ));
        }
        self.servers.push(Arc::clone(server));
        Ok(())
    }

    /// File policy of the default virtual server before request routing.
    #[must_use]
    pub fn default_files(&self) -> usize {
        self.servers[self.default.unwrap_or(0)].files
    }

    /// Whether pending reads must distinguish hosts.
    #[must_use]
    pub fn multiple_servers(&self) -> bool {
        self.servers.len() > 1
    }

    /// Select a virtual server using a lowercase hostname without a port or trailing dot.
    ///
    /// # Errors
    /// Returns a PCRE2 error when a match exceeds its execution budget.
    pub fn server(&self, host: &str) -> Result<&StaticServer, pcre2::Error> {
        Ok(&self.servers[self.server_index(Some(host))?])
    }

    /// Match an explicit server name, excluding implicit default-host fallback.
    #[must_use]
    pub fn named_server(&self, host: &str) -> Option<&StaticServer> {
        self.servers
            .get(self.names.select(host, usize::MAX).ok()?)
            .map(AsRef::as_ref)
    }

    /// Select a virtual server index, using the configured default for an absent name.
    ///
    /// # Errors
    /// Returns a PCRE2 error when the name match exceeds its execution budget.
    pub fn server_index(&self, host: Option<&str>) -> Result<usize, pcre2::Error> {
        let default = self.default.unwrap_or(0);
        match host {
            Some(host) if self.multiple_servers() => self.names.select(host, default),
            _ => Ok(default),
        }
    }
}

type ErrorPages = Arc<HashMap<http::StatusCode, Arc<crate::ErrorPage>>>;

/// Effective static settings at a server or location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticFiles {
    /// Effective address-based admission policy, in configuration order.
    pub address_access: Option<Arc<crate::AddressAccess>>,
    /// Effective literal HTTP Basic challenge and password file.
    pub basic_auth: Option<Arc<BasicAuth>>,
    /// Explicit header deadline shared by the virtual hosts on this listener.
    pub client_header_timeout: Option<std::time::Duration>,
    /// Maximum idle interval between request body reads at an application gateway.
    pub client_body_timeout: Option<std::time::Duration>,
    /// Optional per-location ceiling for accepted request body bytes.
    pub client_max_body_size: Option<usize>,
    /// Effective immediate rate limit.
    pub limit_req: Option<crate::LimitReq>,
    /// Inherited per-client concurrent request limit.
    pub limit_conn: Option<Arc<Vec<crate::LimitConn>>>,
    /// Ordered security response headers in this scope.
    pub response_headers: Option<Arc<Vec<crate::ResponseHeader>>>,
    /// Precompressed file selection.
    pub gzip_static: crate::GzipStatic,
    /// Advertise available gzip representations to shared caches.
    pub gzip_vary: bool,
    /// Cache policy applied to eligible final responses.
    pub expires: crate::Expires,
    /// Effective trusted client address policy.
    pub real_ip: crate::RealIp,
    /// Effective destinations for diagnostics raised while processing this location.
    pub error_logs: Arc<Vec<crate::ErrorLog>>,
    /// Effective special-response mapping. Local declarations replace the inherited table.
    pub error_pages: ErrorPages,
    /// Permit another mapped error during internal error handling.
    pub recursive_error_pages: bool,
    /// Document root resolved against the configuration prefix.
    pub root: Option<PathBuf>,
    /// Local PHP-FPM content handler.
    pub fastcgi: Option<Arc<crate::FastcgiPass>>,
    /// A local WSGI or SCGI application.
    pub gateway: Option<Arc<crate::GatewayPass>>,
    /// Upstream HTTP content handler.
    pub proxy_pass: Option<Arc<crate::ProxyPass>>,
    /// Ordered assignments and conditional actions before the terminal return.
    pub rewrite_steps: Vec<crate::RewriteStep>,
    /// Terminal rewrite action declared in this scope.
    pub return_rule: Option<crate::ReturnRule>,
    /// Probes local to this scope. Child locations have their own policy.
    pub try_files: Option<crate::TryFiles>,
    /// Path mapping applied beneath the root for an alias location.
    pub alias: Option<StaticAlias>,
    /// First filename to look up for directory requests.
    pub index: String,
    index_names: Option<Arc<Vec<String>>>,
    /// Response media type when the default nginx extension table has no match.
    pub default_type: HeaderValue,
    /// Effective combined access log destinations. An empty list disables logging.
    pub access_logs: Arc<Vec<PathBuf>>,
    types: Option<Arc<HashMap<String, HeaderValue>>>,
}

impl StaticFiles {
    /// Ordered literal filenames to try when resolving a directory.
    #[must_use]
    pub fn index_names(&self) -> &[String] {
        self.index_names.as_ref().map_or_else(
            || std::slice::from_ref(&self.index),
            |names| names.as_slice(),
        )
    }

    /// Resolve a lowercase file extension using this location's effective table and fallback.
    #[must_use]
    pub fn content_type(&self, extension: Option<&str>) -> HeaderValue {
        match (&self.types, extension) {
            (Some(table), Some(key)) => table.get(key).unwrap_or(&self.default_type).clone(),
            (None, Some("html")) => HeaderValue::from_static("text/html"),
            (None, Some("gif")) => HeaderValue::from_static("image/gif"),
            (None, Some("jpg")) => HeaderValue::from_static("image/jpeg"),
            _ => self.default_type.clone(),
        }
    }
}

/// Compile the expanded configuration for startup. Every directive must be
/// implemented in its supplied form or explicitly recognized as ignored.
///
/// For a standalone tree, `prefix` also serves as its configuration directory.
/// Use [`crate::LoadedConfig::compile`] to retain the main file directory across includes.
///
/// # Errors
/// Returns a located configuration error for unsupported or incomplete settings.
pub fn compile_static(nodes: &[Directive], prefix: &Path) -> Result<StaticConfig, ConfigError> {
    compile_with_directory(nodes, prefix, prefix)
}

pub(crate) fn compile_with_directory(
    nodes: &[Directive],
    prefix: &Path,
    config_dir: &Path,
) -> Result<StaticConfig, ConfigError> {
    let (_, diagnostics) = compatibility::classify(nodes, true)?;
    if let Some(error) = diagnostics
        .iter()
        .find(|d| d.severity == compatibility::Severity::Error)
    {
        return Err(ConfigError::new(error.message.clone(), error.span.clone()));
    }
    let mut config = compile_optional(nodes, prefix, config_dir)?.ok_or_else(|| {
        let span = nodes.first().map_or_else(
            || initial_span(Arc::new(PathBuf::from("<configuration>"))),
            |node| node.name.span.clone(),
        );
        ConfigError::new(
            "no HTTP server configured; add an http block containing one static server",
            span,
        )
    })?;
    config.warnings.extend(diagnostics);
    Ok(config)
}

#[derive(Default)]
struct CompileState {
    config_dir: PathBuf,
    rate_zones: Vec<crate::RateZone>,
    connection_zones: Vec<crate::ConnectionZone>,
    maps: crate::HttpMaps,
    temp_paths: HashMap<PathBuf, Vec<usize>>,
    groups: crate::upstream::Groups,
    warnings: Vec<Diagnostic>,
    log_paths: BTreeSet<PathBuf>,
}

impl CompileState {
    fn finish_logs(
        &mut self,
        http: &Directive,
        prefix: &Path,
        pid_path: &Path,
        files: &[StaticFiles],
    ) -> Result<(), ConfigError> {
        let implicit_log = prefix.join("logs/access.log");
        if files
            .iter()
            .any(|f| f.access_logs.first() == Some(&implicit_log))
        {
            self.log_paths.insert(implicit_log);
        }
        if self.log_paths.contains(pid_path)
            || self
                .log_paths
                .contains(&pid_path.with_added_extension("oldbin"))
        {
            return Err(error(
                http,
                "choose different files for pid and log destinations",
            ));
        }
        Ok(())
    }

    fn daemon_logs(
        &mut self,
        nodes: &[Directive],
        prefix: &Path,
    ) -> Result<Arc<Vec<crate::ErrorLog>>, ConfigError> {
        let mut logs = Vec::new();
        for node in nodes.iter().filter(|n| n.name.value == b"error_log") {
            logs.push(self.error_log(node, prefix)?);
        }
        if logs.is_empty() {
            let path = prefix.join("logs/error.log");
            self.log_paths.insert(path.clone());
            logs.push(crate::ErrorLog {
                path: Some(path),
                level: crate::LogLevel::Error,
            });
        }
        Ok(Arc::new(logs))
    }

    fn error_log(
        &mut self,
        node: &Directive,
        prefix: &Path,
    ) -> Result<crate::ErrorLog, ConfigError> {
        let log = crate::ErrorLog::compile(node, prefix)?;
        if let Some(path) = &log.path {
            self.log_paths.insert(path.clone());
        }
        Ok(log)
    }
}

const TLS_POLICY_DIRECTIVES: &[&[u8]] = &[
    b"http2",
    b"ssl_protocols",
    b"ssl_ciphers",
    b"ssl_prefer_server_ciphers",
    b"ssl_session_tickets",
    b"ssl_session_cache",
    b"ssl_client_certificate",
    b"ssl_trusted_certificate",
    b"ssl_stapling",
    b"ssl_stapling_verify",
    b"ssl_stapling_file",
    b"ssl_verify_client",
    b"ssl_session_timeout",
    b"ssl_dhparam",
];

fn sandbox_directory(
    nodes: &[Directive],
    config_dir: &Path,
) -> Result<Option<PathBuf>, ConfigError> {
    let mut sandbox = None;
    for node in nodes.iter().filter(|n| n.name.value == b"barbican_sandbox") {
        set_flag(&mut sandbox, node)?;
        if sandbox == Some(true) && !nodes.iter().any(|n| n.name.value == b"http") {
            return Err(error(
                node,
                "add an http server to derive sandbox permissions",
            ));
        }
        if sandbox == Some(true) && !cfg!(target_os = "linux") {
            return Err(error(
                node,
                "barbican_sandbox on requires Linux; use off on this host",
            ));
        }
    }
    Ok(sandbox.unwrap_or(false).then(|| config_dir.to_owned()))
}

fn stream_servers(
    nodes: &[Directive],
    sandboxed: bool,
) -> Result<(Option<&Directive>, Vec<crate::StreamServer>), ConfigError> {
    let mut stream = None;
    for node in nodes.iter().filter(|n| n.name.value == b"stream") {
        set_once(&mut stream, node, node)?;
    }
    let streams = stream
        .map(crate::stream::compile)
        .transpose()?
        .unwrap_or_default();
    if let Some(node) = stream {
        if sandboxed {
            return Err(error(
                node,
                "stream requires an unconfined instance until stream grants are supported",
            ));
        }
        if !nodes.iter().any(|n| n.name.value == b"events") {
            return Err(error(node, "add a top-level events {} block for stream"));
        }
    }
    Ok((stream, streams))
}

pub(crate) fn compile_optional(
    nodes: &[Directive],
    prefix: &Path,
    config_dir: &Path,
) -> Result<Option<StaticConfig>, ConfigError> {
    let sandbox_dir = sandbox_directory(nodes, config_dir)?;
    let pid_path = pid_path(nodes, prefix)?;
    let mut state = CompileState {
        config_dir: config_dir.to_owned(),
        ..CompileState::default()
    };
    let daemon_logs = state.daemon_logs(nodes, prefix)?;
    let http_node = http_block(nodes)?;
    let (stream, streams) = stream_servers(nodes, sandbox_dir.is_some())?;
    let Some(http) = http_node.or(stream) else {
        return Ok(None);
    };
    let children = http_node.map(block).transpose()?.unwrap_or_default();
    state.rate_zones = crate::rate_limit::zones(children)?;
    state.connection_zones = crate::rate_limit::connection_zones(children, &state.rate_zones)?;
    state.maps = crate::HttpMaps::compile(children)?;
    state.groups = crate::upstream::groups(children, &state.maps)?;
    let http_tls = TlsPolicy::compile(children, &TlsPolicy::default(), &mut state.warnings)?;
    let http_files = http_settings(children, prefix, &mut state, &daemon_logs)?;
    let mut listeners = Vec::new();
    let mut positions = HashMap::new();
    let mut name_budget = crate::Limits::default().total_bytes;
    let mut files = Vec::new();
    let mut server_sources = Vec::new();
    for node in children.iter().filter(|n| n.name.value == b"server") {
        let children = block(node)?;
        let policy = TlsPolicy::compile(children, &http_tls, &mut state.warnings)?;
        let addresses = server_listeners(node, children, &policy, &mut listeners, &mut positions)?;
        let primary_name =
            register_listener_names(node, children, &addresses, &mut listeners, &mut name_budget)?;
        let local = settings(
            children,
            prefix,
            &[
                b"listen",
                b"server_name",
                b"location",
                b"ssl_certificate",
                b"ssl_certificate_key",
                b"barbican_connect_allow",
            ],
            None,
            &mut state,
        )?;
        let effective = local.inherit(&http_files);
        let mut routes = compile_locations(
            node,
            &effective,
            None,
            prefix,
            &mut files,
            &mut state,
            effective.terminal_return(),
        )?;
        server_sources.push((routes.files..files.len(), Arc::clone(&node.span.file)));
        routes.primary_name = primary_name.unwrap_or_default();
        let routes = Arc::new(routes);
        for idx in addresses {
            listeners[idx].add_server(&routes, &files, node)?;
            listeners[idx].configure_connect(node, &files[routes.files], sandbox_dir.is_some())?;
        }
    }
    check_fastcgi_budget(http, &files)?;
    state.finish_logs(http, prefix, &pid_path, &files)?;
    if http_node.is_some() && listeners.is_empty() {
        return Err(error(http, "add a server block inside http"));
    }
    if streams.iter().any(|s| {
        s.transport == crate::StreamTransport::Tcp && listeners.iter().any(|l| l.listen == s.listen)
    }) {
        return Err(error(
            http,
            "use separate TCP addresses for stream and HTTP",
        ));
    }
    Ok(Some(StaticConfig {
        streams,
        sandbox_dir,
        rate_zones: state.rate_zones,
        connection_zones: state.connection_zones,
        acme: acme_policy(nodes)?,
        maps: state.maps,
        daemon_logs,
        user: daemon_user(nodes)?,
        pid_path,
        listeners,
        files,
        server_sources,
        warnings: state.warnings,
        log_paths: state.log_paths,
    }))
}

fn http_settings(
    children: &[Directive],
    prefix: &Path,
    state: &mut CompileState,
    daemon_logs: &Arc<Vec<crate::ErrorLog>>,
) -> Result<FileSettings, ConfigError> {
    let mut http_files = settings(
        children,
        prefix,
        &[
            b"server",
            b"upstream",
            b"map",
            b"geo",
            b"server_names_hash_bucket_size",
            b"limit_req_zone",
            b"limit_conn_zone",
        ],
        None,
        state,
    )?;
    http_files
        .error_logs
        .get_or_insert_with(|| Arc::clone(daemon_logs));
    http_files
        .access_logs
        .get_or_insert_with(|| Arc::new(vec![prefix.join("logs/access.log")]));
    Ok(http_files)
}

fn check_fastcgi_budget(http: &Directive, files: &[StaticFiles]) -> Result<(), ConfigError> {
    let mut cached_groups = std::collections::HashSet::new();
    let mut idle_budget = crate::MAX_FASTCGI_IDLE;
    for (name, policy) in files
        .iter()
        .filter_map(|f| f.fastcgi.as_ref()?.cache.as_ref())
    {
        if cached_groups.insert(name) {
            idle_budget = idle_budget.checked_sub(policy.capacity).ok_or_else(|| {
                error(
                    http,
                    "configure at most 32 idle FastCGI sockets across active keepalive groups",
                )
            })?;
        }
    }
    Ok(())
}

fn register_listener_names(
    node: &Directive,
    children: &[Directive],
    addresses: &[usize],
    listeners: &mut [StaticListener],
    budget: &mut usize,
) -> Result<Option<Vec<u8>>, ConfigError> {
    let names: Vec<_> = children
        .iter()
        .filter(|n| n.name.value == b"server_name")
        .collect();
    // Bound the cross product of listen addresses and server names before populating tables.
    // Charge for both the name and a table entry in every additional copy.
    let bytes = names
        .iter()
        .flat_map(|directive| &directive.arguments)
        .map(|name| name.value.len() + 64)
        .sum::<usize>();
    *budget = budget
        .checked_sub(bytes.saturating_mul(addresses.len().saturating_sub(1)))
        .ok_or_else(|| {
            error(
                node,
                "reduce the expanded listen and server_name combinations",
            )
        })?;
    let mut primary = None;
    for &idx in addresses {
        let endpoint = &mut listeners[idx];
        let slot = endpoint.servers.len();
        if names.is_empty() {
            endpoint.names.implicit_empty(slot);
        }
        for child in &names {
            register_names(child, &mut endpoint.names, slot, &mut primary)?;
        }
    }
    Ok(primary)
}

fn server_listeners(
    node: &Directive,
    children: &[Directive],
    policy: &TlsPolicy,
    listeners: &mut Vec<StaticListener>,
    positions: &mut HashMap<SocketAddr, usize>,
) -> Result<Vec<usize>, ConfigError> {
    let pair = tls::certificate_files(children)?;
    let mut encrypted = false;
    let mut addresses = BTreeSet::new();
    for child in children
        .iter()
        .filter(|child| child.name.value == b"listen")
    {
        let (listen, explicit, options) = listen_address(child)?;
        if policy.http2 && !options.ssl {
            return Err(error(child, "use a dedicated ssl listener with http2 on"));
        }
        let idx = *positions.entry(listen).or_insert_with(|| {
            let idx = listeners.len();
            listeners.push(StaticListener {
                connect_allow: Vec::new(),
                listen,
                default: None,
                tls: Vec::new(),
                tls_versions: policy.versions,
                send_buffer: None,
                listen_backlog: None,
                proxy_protocol: false,
                names: Names::default(),
                servers: Vec::new(),
            });
            idx
        });
        if !addresses.insert(idx) {
            return Err(error(child, "declare each listen address once per server"));
        }
        let endpoint = &mut listeners[idx];
        if options.ssl {
            if options.proxy_protocol || (endpoint.tls.is_empty() && !endpoint.servers.is_empty()) {
                return Err(error(
                    child,
                    "use ssl on each declaration of this socket without proxy_protocol",
                ));
            }
            let (certificate, key) = pair.clone().ok_or_else(|| {
                error(
                    child,
                    "configure ssl_certificate and ssl_certificate_key in the server",
                )
            })?;
            endpoint.tls.push(TlsIdentity {
                certificate,
                key,
                policy: policy.clone(),
            });
            encrypted = true;
        } else if !endpoint.tls.is_empty() {
            return Err(error(
                child,
                "use ssl on each declaration of this TLS socket",
            ));
        }
        endpoint.proxy_protocol |= options.proxy_protocol;
        if explicit {
            endpoint.tls_versions = policy.versions;
            set_once(&mut endpoint.default, endpoint.servers.len(), child)?;
        }
        if options.send_buffer.is_some() || options.backlog.is_some() {
            if endpoint.send_buffer.is_some() || endpoint.listen_backlog.is_some() {
                return Err(error(
                    child,
                    "specify socket options on one listen declaration per address",
                ));
            }
            endpoint.send_buffer = options.send_buffer;
            endpoint.listen_backlog = options.backlog;
        }
    }
    if pair.is_some() && !encrypted {
        return Err(error(node, "use listen with ssl for this certificate pair"));
    }
    if addresses.is_empty() {
        return Err(error(
            node,
            "add listen with an explicit loopback address and nonzero port",
        ));
    }
    Ok(addresses.into_iter().collect())
}

fn register_names(
    child: &Directive,
    names: &mut Names,
    index: usize,
    primary_name: &mut Option<Vec<u8>>,
) -> Result<(), ConfigError> {
    if child.children.is_some() || child.arguments.is_empty() {
        return Err(error(
            child,
            "provide at least one hostname followed by a semicolon",
        ));
    }
    primary_name.get_or_insert_with(|| {
        let name = &child.arguments[0].value;
        if name.starts_with(b"~") {
            name.clone()
        } else {
            name.strip_prefix(b".").unwrap_or(name).to_ascii_lowercase()
        }
    });
    for name in &child.arguments {
        names.add(child, &name.value, index)?;
    }
    Ok(())
}

fn daemon_user(nodes: &[Directive]) -> Result<Option<(String, String)>, ConfigError> {
    let mut result = None;
    for node in nodes.iter().filter(|n| n.name.value == b"user") {
        let [user, rest @ ..] = node.arguments.as_slice() else {
            return Err(error(node, "specify user NAME with an optional group"));
        };
        if rest.len() > 1 || node.children.is_some() {
            return Err(error(node, "specify user NAME with an optional group"));
        }
        let name = |arg: &crate::Argument| {
            std::str::from_utf8(&arg.value)
                .ok()
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .map(str::to_owned)
                .ok_or_else(|| error(node, "use literal UTF-8 service account names"))
        };
        set_once(
            &mut result,
            (name(user)?, name(rest.first().unwrap_or(user))?),
            node,
        )?;
    }
    Ok(result)
}

fn pid_path(nodes: &[Directive], prefix: &Path) -> Result<PathBuf, ConfigError> {
    let mut path = None;
    for node in nodes.iter().filter(|n| n.name.value == b"pid") {
        let bytes = argument(node)?;
        if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'$') {
            return Err(error(node, "use one literal PID file path"));
        }
        #[cfg(unix)]
        let name = {
            use std::os::unix::ffi::OsStrExt;
            Path::new(std::ffi::OsStr::from_bytes(bytes))
        };
        #[cfg(not(unix))]
        let name = Path::new(
            std::str::from_utf8(bytes)
                .map_err(|_| error(node, "use a UTF-8 PID file path on this platform"))?,
        );
        set_once(&mut path, prefix.join(name), node)?;
    }
    Ok(path.unwrap_or_else(|| prefix.join("logs/nginx.pid")))
}

fn http_block(nodes: &[Directive]) -> Result<Option<&Directive>, ConfigError> {
    let mut http = None;
    let mut events = None;
    for node in nodes {
        match node.name.value.as_slice() {
            b"stream"
            | b"barbican_compat"
            | b"barbican_acme"
            | b"barbican_acme_email"
            | b"barbican_sandbox"
            | b"worker_processes"
            | b"pid"
            | b"user"
            | b"error_log" => {}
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
    Ok(Some(http))
}

#[derive(Default)]
struct SocketOptions {
    ssl: bool,
    proxy_protocol: bool,
    send_buffer: Option<usize>,
    backlog: Option<i32>,
}

fn listen_address(node: &Directive) -> Result<(SocketAddr, bool, SocketOptions), ConfigError> {
    let (listen, flags) = node
        .arguments
        .split_first()
        .filter(|_| node.children.is_none())
        .ok_or_else(|| {
            error(
                node,
                "specify a loopback address and optional listen parameters",
            )
        })?;
    let mut default = false;
    let mut options = SocketOptions::default();
    for flag in flags {
        if flag.value == b"default_server" && !default {
            default = true;
        } else if flag.value == b"ssl" && !options.ssl {
            options.ssl = true;
        } else if flag.value == b"proxy_protocol" && !options.proxy_protocol {
            options.proxy_protocol = true;
        } else if let Some(value) = flag.value.strip_prefix(b"backlog=") {
            options.backlog = Some(
                std::str::from_utf8(value)
                    .ok()
                    .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|s| s.parse::<i32>().ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        error(node, "use a positive decimal backlog up to 2147483647")
                    })?,
            );
        } else if let Some(size) = flag.value.strip_prefix(b"sndbuf=") {
            let (digits, scale) = match size.last() {
                Some(b'k' | b'K') => (&size[..size.len() - 1], 1024),
                Some(b'm' | b'M') => (&size[..size.len() - 1], 1024 * 1024),
                _ => (size, 1),
            };
            let bytes = std::str::from_utf8(digits)
                .ok()
                .filter(|s| s.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .and_then(|n| n.checked_mul(scale))
                .filter(|n| (1..=i32::MAX as usize).contains(n))
                .ok_or_else(|| error(node, "use a positive sndbuf size in bytes, k or m"))?;
            set_once(&mut options.send_buffer, bytes, node)?;
        } else {
            return Err(error(
                node,
                "use one loopback address with optional default_server, proxy_protocol, backlog=number and sndbuf=size",
            ));
        }
    }
    let addr = std::str::from_utf8(&listen.value)
        .ok()
        .filter(|s| !s.contains('%'))
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|addr| addr.ip().is_loopback() && addr.port() != 0)
        .ok_or_else(|| {
            error(
                node,
                "use a numeric loopback IP and an explicit port from 1 to 65535",
            )
        })?;
    Ok((addr, default, options))
}

fn compile_locations(
    node: &Directive,
    effective: &FileSettings,
    parent: Option<&Matcher>,
    prefix: &Path,
    files: &mut Vec<StaticFiles>,
    state: &mut CompileState,
    server_returns: bool,
) -> Result<StaticServer, ConfigError> {
    if files.len() >= 1024 {
        return Err(error(
            node,
            "use at most 1024 servers and locations per listener",
        ));
    }
    effective.check_proxy_buffers(node)?;
    let mut routes = StaticServer::new(files.len());
    let terminal = server_returns || effective.terminal_return() || effective.proxy_pass.is_some();
    if !terminal && effective.root.is_none() {
        return Err(error(
            node,
            "set an explicit document root in http or server",
        ));
    }
    files.push(StaticFiles {
        response_headers: effective.response_headers.clone(),
        address_access: effective.address_access.clone(),
        basic_auth: effective.basic_auth.compile(node)?,
        client_header_timeout: effective.client_header_timeout,
        client_body_timeout: effective.client_body_timeout,
        client_max_body_size: effective.client_max_body_size,
        limit_req: effective.limit_req,
        limit_conn: effective.limit_conn.clone(),
        expires: effective.expires.unwrap_or_default(),
        gzip_static: effective.gzip_static.unwrap_or_default(),
        gzip_vary: effective.gzip_vary.unwrap_or(false),
        real_ip: effective.real_ip.clone(),
        error_logs: effective.error_logs.clone().unwrap_or_default(),
        error_pages: effective.error_pages.clone().unwrap_or_default(),
        recursive_error_pages: effective.recursive_error_pages.unwrap_or(false),
        fastcgi: effective.compiled_fastcgi(node)?,
        gateway: effective.gateway.compile(
            node,
            effective.fcgi_endpoint.is_some()
                || effective.proxy_pass.is_some()
                || effective.try_files.is_some(),
        )?,
        proxy_pass: effective.compiled_proxy(),
        rewrite_steps: effective.rewrite_steps.clone(),
        return_rule: effective.return_rule.clone(),
        try_files: effective.try_files.clone(),
        alias: effective.alias.clone(),
        root: if terminal {
            None
        } else {
            effective.root.clone()
        },
        index_names: effective.index.clone(),
        index: effective
            .index
            .as_ref()
            .and_then(|names| names.first())
            .cloned()
            .unwrap_or_else(|| "index.html".into()),
        default_type: effective
            .default_type
            .clone()
            .unwrap_or_else(|| HeaderValue::from_static("text/plain")),
        types: effective.types.clone(),
        access_logs: effective.access_logs.clone().unwrap_or_default(),
    });
    for child in node
        .children
        .iter()
        .flatten()
        .filter(|c| c.name.value == b"location")
    {
        let matcher = Matcher::parse(child)?;
        if let Some(parent) = parent {
            parent.validate_child(&matcher, child)?;
        }
        let children = child
            .children
            .as_deref()
            .ok_or_else(|| error(child, "enclose location settings in braces"))?;
        let local = settings(
            children,
            prefix,
            &[b"location"],
            Some((&matcher, child)),
            state,
        )?
        .inherit(effective);
        let scope = compile_locations(
            child,
            &local,
            Some(&matcher),
            prefix,
            files,
            state,
            server_returns
                && !(matches!(matcher, Matcher::Named(_)) && effective.error_pages.is_some()),
        )?;
        routes.add(matcher, scope, child)?;
    }
    routes.finish();
    Ok(routes)
}

const STATIC_POLICY_DIRECTIVES: &[&[u8]] = &[
    b"expires",
    b"gzip_static",
    b"gzip_vary",
    b"add_header",
    b"server_tokens",
    b"autoindex",
];

fn settings(
    nodes: &[Directive],
    prefix: &Path,
    skip: &[&[u8]],
    location: Option<(&Matcher, &Directive)>,
    state: &mut CompileState,
) -> Result<FileSettings, ConfigError> {
    let mut files = FileSettings::default();
    let mut logging_off = false;
    let mut server_tokens = None;
    let mut autoindex = None;
    for node in nodes {
        if location.is_none() && TLS_POLICY_DIRECTIVES.contains(&node.name.value.as_slice()) {
            continue;
        }
        if !skip.contains(&node.name.value.as_slice()) {
            if matches!(
                node.name.value.as_slice(),
                b"fastcgi_pass"
                    | b"fastcgi_hide_header"
                    | b"fastcgi_index"
                    | b"fastcgi_split_path_info"
                    | b"fastcgi_keep_conn"
            ) {
                files.fastcgi_setting(node, location.is_some(), &state.groups)?;
            } else if matches!(
                node.name.value.as_slice(),
                b"uwsgi_pass" | b"uwsgi_param" | b"scgi_pass" | b"scgi_param"
            ) {
                files.gateway.set(node, location.is_some(), &state.maps)?;
            } else if STATIC_POLICY_DIRECTIVES.contains(&node.name.value.as_slice()) {
                files.static_policy(node, &mut server_tokens, &mut autoindex)?;
            } else if let Some(result) = files.access_setting(node, state, location.is_some()) {
                result?;
            } else if node.name.value == b"fastcgi_param" {
                crate::fastcgi::param(
                    node,
                    &state.maps,
                    Arc::make_mut(files.fcgi_params.get_or_insert_with(Arc::default)),
                )?;
            } else if node.name.value == b"return" {
                if skip.contains(&b"server".as_slice()) {
                    return Err(wrong_context(node));
                }
                files
                    .return_rule
                    .get_or_insert(crate::ReturnRule::compile(node, &state.maps)?);
            } else if matches!(node.name.value.as_slice(), b"if" | b"set" | b"rewrite") {
                if skip.contains(&b"server".as_slice()) {
                    return Err(wrong_context(node));
                }
                let rule = crate::RewriteStep::compile(node, &state.maps)?;
                if files.rewrite_steps.len() >= 128 {
                    return Err(error(node, "use at most 128 rewrite steps per scope"));
                }
                if files.return_rule.is_none() {
                    files.rewrite_steps.push(rule);
                }
            } else if node.name.value == b"try_files" {
                if skip.contains(&b"server".as_slice()) {
                    return Err(wrong_context(node));
                }
                let script_check = matches!(node.arguments.as_slice(), [name, code] if code.value == b"=404" && (name.value == b"$fastcgi_script_name" || (name.value == b"$uri" && nodes.iter().any(|n| n.name.value == b"fastcgi_pass"))));
                if files.fcgi_check.is_some() || files.try_files.is_some() {
                    return Err(error(node, "specify try_files once per location"));
                }
                if script_check && node.children.is_none() {
                    files.fcgi_check = Some(if node.arguments[0].value == b"$uri" {
                        crate::ScriptCheck::Uri
                    } else {
                        crate::ScriptCheck::Script
                    });
                } else {
                    set_once(&mut files.try_files, crate::TryFiles::compile(node)?, node)?;
                }
            } else if node.name.value == b"error_log" {
                let targets = files.error_logs.get_or_insert_with(Arc::default);
                Arc::make_mut(targets).push(state.error_log(node, prefix)?);
            } else if node.name.value == b"proxy_temp_path" {
                let path = crate::ProxyTempPath::parse(node, prefix, &mut state.temp_paths)?;
                set_once(&mut files.proxy_temp_path, Arc::new(path), node)?;
            } else if node.name.value == b"access_log" {
                let paths = files.access_logs.get_or_insert_with(Arc::default);
                if let Some(path) = log_path(node, prefix)? {
                    state.log_paths.insert(path.clone());
                    Arc::make_mut(paths).push(path);
                } else {
                    logging_off = true;
                }
            } else if node.name.value == b"proxy_set_header" {
                crate::proxy_header::add(&mut files.proxy_set, node, &state.maps)?;
            } else if node.name.value == b"types" {
                let table = files.types.get_or_insert_with(Arc::default);
                add_types(node, Arc::make_mut(table), &mut state.warnings)?;
            } else {
                files.apply(node, prefix, location, &state.groups)?;
            }
        }
    }
    if logging_off {
        files.access_logs = Some(Arc::default());
    }
    Ok(files)
}

fn log_path(node: &Directive, prefix: &Path) -> Result<Option<PathBuf>, ConfigError> {
    let invalid = || {
        error(
            node,
            "use access_log off, or a literal file path optionally followed by combined",
        )
    };
    if node.children.is_some() {
        return Err(invalid());
    }
    let path = match node.arguments.as_slice() {
        [one] if one.value == b"off" => return Ok(None),
        [path] => &path.value,
        [path, format]
            if path.value != b"off" && format.value.eq_ignore_ascii_case(b"combined") =>
        {
            &path.value
        }
        _ => return Err(invalid()),
    };
    if path.is_empty() || path.contains(&0) || path.contains(&b'$') || path.starts_with(b"syslog:")
    {
        return Err(invalid());
    }
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let path = Path::new(std::str::from_utf8(path).map_err(|_| invalid())?);
    Ok(Some(prefix.join(path)))
}

#[derive(Default)]
struct FileSettings {
    basic_auth: basic_auth::Settings,
    response_headers: Option<Arc<Vec<crate::ResponseHeader>>>,
    address_access: Option<Arc<crate::AddressAccess>>,
    client_header_timeout: Option<std::time::Duration>,
    client_body_timeout: Option<std::time::Duration>,
    client_max_body_size: Option<usize>,
    limit_req: Option<crate::LimitReq>,
    limit_conn: Option<Arc<Vec<crate::LimitConn>>>,
    expires: Option<crate::Expires>,
    gzip_static: Option<crate::GzipStatic>,
    gzip_vary: Option<bool>,
    rewrite_steps: Vec<crate::RewriteStep>,
    real_ip: crate::RealIp,
    error_logs: Option<Arc<Vec<crate::ErrorLog>>>,
    error_pages: Option<ErrorPages>,
    recursive_error_pages: Option<bool>,
    gateway: crate::gateway::Settings,
    fcgi_endpoint: Option<crate::fastcgi::Target>,
    fcgi_keep_conn: Option<bool>,
    fcgi_hide: Option<Arc<Vec<http::HeaderName>>>,
    fcgi_params: Option<Arc<Vec<crate::FastcgiParam>>>,
    fcgi_index: Option<String>,
    fcgi_split: Option<bool>,
    fcgi_check: Option<crate::ScriptCheck>,
    proxy_pass: Option<crate::ProxyPass>,
    proxy_set: Option<Arc<Vec<crate::ProxyHeader>>>,
    proxy_redirects: Option<Arc<Vec<crate::ProxyRedirect>>>,
    proxy_buffers: Option<crate::ProxyBuffers>,
    proxy_temp_path: Option<Arc<crate::ProxyTempPath>>,
    proxy_temp_limit: Option<(usize, crate::Span)>,
    proxy_buffering: Option<bool>,
    proxy_intercept: Option<bool>,
    proxy_tries: Option<u64>,
    proxy_send_timeout: Option<std::time::Duration>,
    proxy_connect_timeout: Option<std::time::Duration>,
    proxy_read_timeout: Option<std::time::Duration>,
    proxy_retry_timeout: Option<std::time::Duration>,
    proxy_retry: Option<crate::RetryPolicy>,
    proxy_http11: Option<bool>,
    proxy_hide: Option<Arc<Vec<http::HeaderName>>>,
    proxy_allow: Option<Arc<Vec<http::HeaderName>>>,
    return_rule: Option<crate::ReturnRule>,
    try_files: Option<crate::TryFiles>,
    alias: Option<StaticAlias>,
    root: Option<PathBuf>,
    access_logs: Option<Arc<Vec<PathBuf>>>,
    index: Option<Arc<Vec<String>>>,
    default_type: Option<HeaderValue>,
    types: Option<Arc<HashMap<String, HeaderValue>>>,
}

impl FileSettings {
    fn check_proxy_buffers(&self, node: &Directive) -> Result<(), ConfigError> {
        if self.proxy_pass.is_some() && self.try_files.is_some() {
            return Err(error(
                node,
                "put try_files in a separate location with a fallback to the proxy location",
            ));
        }
        if let Some((limit, source)) = &self.proxy_temp_limit
            && *limit != 0
            && *limit
                < self
                    .proxy_buffers
                    .unwrap_or_default()
                    .size
                    .max(rustix::param::page_size())
        {
            return Err(ConfigError::new(
                "proxy_max_temp_file_size must be zero or at least the larger of the page and proxy buffer sizes",
                source.clone(),
            ));
        }
        Ok(())
    }

    fn terminal_return(&self) -> bool {
        self.return_rule.is_some() && !self.rewrite_steps.iter().any(|step| matches!(step, crate::RewriteStep::Rewrite(rule) if matches!(rule.flag, crate::RewriteFlag::Break | crate::RewriteFlag::Last)))
    }

    fn compiled_proxy(&self) -> Option<Arc<crate::ProxyPass>> {
        let mut pass = self.proxy_pass.clone()?;
        pass.request_headers = self.proxy_set.clone().unwrap_or_default();
        if let Some(rules) = &self.proxy_redirects {
            pass.redirects = Arc::clone(rules);
        }
        pass.buffers = self.proxy_buffers.unwrap_or_default();
        if let Some(path) = &self.proxy_temp_path {
            pass.temp_path = Arc::clone(path);
        }
        if let Some((limit, _)) = &self.proxy_temp_limit {
            pass.max_temp_file_size = *limit;
        }
        pass.buffering = self.proxy_buffering.unwrap_or(true);
        pass.intercept_errors = self.proxy_intercept.unwrap_or(false);
        if let Some(interval) = self.proxy_send_timeout {
            pass.send_timeout = interval;
        }
        if let Some(interval) = self.proxy_connect_timeout {
            pass.connect_timeout = interval;
        }
        if let Some(interval) = self.proxy_read_timeout {
            pass.read_timeout = interval;
        }
        pass.retry = self.proxy_retry.clone().unwrap_or_default();
        pass.next_upstream_timeout = self.proxy_retry_timeout.unwrap_or_default();
        pass.next_upstream_tries = self.proxy_tries.unwrap_or(0);
        pass.http11 = self.proxy_http11.unwrap_or(false);
        pass.hide_headers = self
            .proxy_hide
            .as_deref()
            .map_or_else(Arc::default, |v| Arc::from(v.as_slice()));
        pass.pass_headers = self
            .proxy_allow
            .as_deref()
            .map_or_else(Arc::default, |v| Arc::from(v.as_slice()));
        Some(Arc::new(pass))
    }

    fn inherit(self, parent: &Self) -> Self {
        Self {
            response_headers: self
                .response_headers
                .or_else(|| parent.response_headers.clone()),
            basic_auth: self.basic_auth.inherit(&parent.basic_auth),
            address_access: self
                .address_access
                .or_else(|| parent.address_access.clone()),
            client_header_timeout: self.client_header_timeout.or(parent.client_header_timeout),
            client_body_timeout: self.client_body_timeout.or(parent.client_body_timeout),
            client_max_body_size: self.client_max_body_size.or(parent.client_max_body_size),
            limit_req: self.limit_req.or(parent.limit_req),
            limit_conn: self.limit_conn.or_else(|| parent.limit_conn.clone()),
            expires: self.expires.or(parent.expires),
            gzip_static: self.gzip_static.or(parent.gzip_static),
            gzip_vary: self.gzip_vary.or(parent.gzip_vary),
            real_ip: self.real_ip.inherit(&parent.real_ip),
            access_logs: self.access_logs.or_else(|| parent.access_logs.clone()),
            try_files: self.try_files,
            proxy_redirects: self
                .proxy_redirects
                .or_else(|| parent.proxy_redirects.clone())
                .or_else(|| self.proxy_pass.as_ref().map(|p| Arc::clone(&p.redirects))),
            gateway: self.gateway.inherit(&parent.gateway),
            fcgi_endpoint: self.fcgi_endpoint.or_else(|| parent.fcgi_endpoint.clone()),
            fcgi_hide: self.fcgi_hide.or_else(|| parent.fcgi_hide.clone()),
            fcgi_params: self.fcgi_params.or_else(|| parent.fcgi_params.clone()),
            fcgi_index: self.fcgi_index.or_else(|| parent.fcgi_index.clone()),
            fcgi_split: self.fcgi_split.or(parent.fcgi_split),
            fcgi_keep_conn: self.fcgi_keep_conn.or(parent.fcgi_keep_conn),
            fcgi_check: self.fcgi_check,
            proxy_pass: self.proxy_pass,
            proxy_set: self.proxy_set.or_else(|| parent.proxy_set.clone()),
            proxy_buffers: self.proxy_buffers.or(parent.proxy_buffers),
            proxy_temp_path: self
                .proxy_temp_path
                .or_else(|| parent.proxy_temp_path.clone()),
            proxy_temp_limit: self
                .proxy_temp_limit
                .or_else(|| parent.proxy_temp_limit.clone()),
            proxy_buffering: self.proxy_buffering.or(parent.proxy_buffering),
            proxy_intercept: self.proxy_intercept.or(parent.proxy_intercept),
            proxy_retry: self.proxy_retry.or_else(|| parent.proxy_retry.clone()),
            proxy_send_timeout: self.proxy_send_timeout.or(parent.proxy_send_timeout),
            proxy_connect_timeout: self.proxy_connect_timeout.or(parent.proxy_connect_timeout),
            proxy_read_timeout: self.proxy_read_timeout.or(parent.proxy_read_timeout),
            proxy_retry_timeout: self.proxy_retry_timeout.or(parent.proxy_retry_timeout),
            proxy_tries: self.proxy_tries.or(parent.proxy_tries),
            proxy_http11: self.proxy_http11.or(parent.proxy_http11),
            proxy_hide: self.proxy_hide.or_else(|| parent.proxy_hide.clone()),
            proxy_allow: self.proxy_allow.or_else(|| parent.proxy_allow.clone()),
            rewrite_steps: self.rewrite_steps,
            return_rule: self.return_rule,
            error_logs: self.error_logs.or_else(|| parent.error_logs.clone()),
            error_pages: self.error_pages.or_else(|| parent.error_pages.clone()),
            recursive_error_pages: self.recursive_error_pages.or(parent.recursive_error_pages),
            alias: if self.root.is_some() {
                self.alias
            } else {
                parent.alias.clone()
            },
            root: self.root.or_else(|| parent.root.clone()),
            index: self.index.or_else(|| parent.index.clone()),
            default_type: self.default_type.or_else(|| parent.default_type.clone()),
            types: self.types.or_else(|| parent.types.clone()),
        }
    }

    fn fastcgi_setting(
        &mut self,
        node: &Directive,
        in_location: bool,
        groups: &crate::upstream::Groups,
    ) -> Result<(), ConfigError> {
        match node.name.value.as_slice() {
            b"fastcgi_hide_header" => {
                let name = argument(node)?;
                let starts_with = |prefix: &[u8]| {
                    name.get(..prefix.len())
                        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
                };
                if !(name.eq_ignore_ascii_case(b"set-cookie") || starts_with(b"x-"))
                    || starts_with(b"x-accel-")
                    || name.contains(&b'$')
                {
                    return Err(error(
                        node,
                        "specify a literal application X- field such as X-Powered-By, or Set-Cookie; leave FastCGI control fields to the gateway",
                    ));
                }
                crate::proxy_pass::add_response_header(&mut self.fcgi_hide, node, name)
            }
            b"fastcgi_keep_conn" => set_flag(&mut self.fcgi_keep_conn, node),
            b"fastcgi_pass" if in_location => {
                let endpoint = crate::fastcgi::Target::parse(node, argument(node)?, groups)?;
                set_once(&mut self.fcgi_endpoint, endpoint, node)
            }
            b"fastcgi_index" => {
                let name = argument(node)?;
                if !name.ends_with(b".php")
                    || !name
                        .iter()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err(error(node, "use one literal PHP index filename"));
                }
                set_once(
                    &mut self.fcgi_index,
                    String::from_utf8_lossy(name).into_owned(),
                    node,
                )
            }
            b"fastcgi_split_path_info" => {
                if argument(node)? != br"^(.+?\.php)(/.*)$" {
                    return Err(error(
                        node,
                        "use the Debian PHP path-info expression with a PHP filename and trailing path capture",
                    ));
                }
                set_once(&mut self.fcgi_split, true, node)
            }
            _ => Err(wrong_context(node)),
        }
    }

    fn compiled_fastcgi(
        &self,
        node: &Directive,
    ) -> Result<Option<Arc<crate::FastcgiPass>>, ConfigError> {
        let Some(endpoint) = &self.fcgi_endpoint else {
            if self.fcgi_check.is_some() {
                return Err(error(
                    node,
                    "use the script-name existence check in a fastcgi_pass location",
                ));
            }
            return Ok(None);
        };
        let params = self.fcgi_params.clone().unwrap_or_default();
        if self.proxy_pass.is_some()
            || self.alias.is_some()
            || self.try_files.is_some()
            || !params.iter().any(|p| p.name == b"SCRIPT_FILENAME")
        {
            return Err(error(
                node,
                "use an explicit root and SCRIPT_FILENAME $document_root$fastcgi_script_name with fastcgi_pass; use try_files $fastcgi_script_name =404 for a script check",
            ));
        }
        Ok(Some(Arc::new(crate::FastcgiPass {
            endpoint: endpoint.endpoint.clone(),
            keep_conn: self.fcgi_keep_conn.unwrap_or(false),
            cache: endpoint.cache.clone(),
            hide_headers: self.fcgi_hide.clone().unwrap_or_default(),
            params,
            index: self.fcgi_index.clone(),
            split: self.fcgi_split.unwrap_or(false),
            check_script: self.fcgi_check,
        })))
    }

    fn add_indexes(&mut self, node: &Directive) -> Result<(), ConfigError> {
        let names = Arc::make_mut(self.index.get_or_insert_with(Arc::default));
        if node.children.is_some()
            || node.arguments.is_empty()
            || names.len() + node.arguments.len() > 128
        {
            return Err(error(
                node,
                "specify between one and 128 literal index filenames per scope",
            ));
        }
        for word in &node.arguments {
            let name = word.value.as_slice();
            if name.is_empty()
                || matches!(name, b"." | b"..")
                || !name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(error(
                    node,
                    "use literal index filenames containing ASCII letters, digits, dots, dashes or underscores",
                ));
            }
            names.push(String::from_utf8_lossy(name).into_owned());
        }
        Ok(())
    }

    fn static_policy(
        &mut self,
        node: &Directive,
        server_tokens: &mut Option<()>,
        autoindex: &mut Option<()>,
    ) -> Result<(), ConfigError> {
        match node.name.value.as_slice() {
            b"autoindex" => {
                if argument(node)? != b"off" {
                    return Err(error(
                        node,
                        "use autoindex off and provide an index file; directory listings are disabled",
                    ));
                }
                set_once(autoindex, (), node)
            }
            b"server_tokens" => {
                // Both the built-in Server field and generated page footer use only the product name.
                if argument(node)? != b"off" {
                    return Err(error(
                        node,
                        "use server_tokens off to omit the server version",
                    ));
                }
                set_once(server_tokens, (), node)
            }
            b"add_header" => crate::ResponseHeader::add(&mut self.response_headers, node),
            b"expires" => set_once(
                &mut self.expires,
                crate::Expires::parse(node, argument(node)?)?,
                node,
            ),
            b"gzip_vary" => set_flag(&mut self.gzip_vary, node),
            b"gzip_static" => {
                let mode = match argument(node)? {
                    b"off" => crate::GzipStatic::Off,
                    b"on" => crate::GzipStatic::On,
                    b"always" => crate::GzipStatic::Always,
                    _ => return Err(error(node, "use gzip_static off, on or always")),
                };
                set_once(&mut self.gzip_static, mode, node)
            }
            _ => Err(wrong_context(node)),
        }
    }

    fn set_limit(&mut self, node: &Directive, state: &CompileState) -> Result<(), ConfigError> {
        if node.name.value == b"limit_conn" {
            let rule = crate::LimitConn::parse(node, &state.connection_zones)?;
            let limits = Arc::make_mut(self.limit_conn.get_or_insert_with(Arc::default));
            if limits.iter().any(|other| other.zone == rule.zone) {
                return Err(error(node, "specify each limit_conn zone once per scope"));
            }
            limits.push(rule);
            return Ok(());
        }
        set_once(
            &mut self.limit_req,
            crate::LimitReq::parse(node, &state.rate_zones)?,
            node,
        )
    }

    fn access_setting(
        &mut self,
        node: &Directive,
        state: &CompileState,
        in_location: bool,
    ) -> Option<Result<(), ConfigError>> {
        Some(match node.name.value.as_slice() {
            b"allow" | b"deny" => crate::AddressAccess::add(&mut self.address_access, node),
            b"auth_basic" | b"auth_basic_user_file" => self.basic_auth.set(node, &state.config_dir),
            b"client_header_timeout" if !in_location => {
                set_read_timeout(&mut self.client_header_timeout, node)
            }
            b"client_body_timeout" => set_read_timeout(&mut self.client_body_timeout, node),
            b"client_max_body_size" => argument(node).and_then(|v|{
                let size=crate::proxy_pass::parse_size(v).filter(|v|(1..=1024*1024).contains(v))
                    .ok_or_else(||error(node,"use a positive client_max_body_size up to 1m; retain nginx for larger or unlimited request bodies"))?;
                set_once(&mut self.client_max_body_size,size,node)
            }),
            b"limit_conn" | b"limit_req" => self.set_limit(node, state),
            _ => return None,
        })
    }

    fn apply(
        &mut self,
        node: &Directive,
        prefix: &Path,
        location: Option<(&Matcher, &Directive)>,
        groups: &crate::upstream::Groups,
    ) -> Result<(), ConfigError> {
        match node.name.value.as_slice() {
            b"set_real_ip_from" => self.real_ip.add(node, argument(node)?),
            b"real_ip_header" => set_once(
                &mut self.real_ip.source,
                crate::real_ip::Source::parse(node, argument(node)?)?,
                node,
            ),
            b"real_ip_recursive" => set_flag(&mut self.real_ip.recursive, node),
            b"proxy_hide_header" => {
                crate::proxy_pass::add_response_header(&mut self.proxy_hide, node, argument(node)?)
            }
            b"proxy_pass_header" => {
                crate::proxy_pass::add_response_header(&mut self.proxy_allow, node, argument(node)?)
            }
            b"proxy_redirect" => crate::proxy_pass::add_redirect(
                &mut self.proxy_redirects,
                self.proxy_pass.as_ref(),
                node,
            ),
            b"proxy_buffers" => set_once(
                &mut self.proxy_buffers,
                crate::ProxyBuffers::parse(node)?,
                node,
            ),
            b"proxy_max_temp_file_size" => set_once(
                &mut self.proxy_temp_limit,
                crate::proxy_temp::file_limit(node, argument(node)?)?,
                node,
            ),
            b"proxy_buffering" => set_flag(&mut self.proxy_buffering, node),
            b"proxy_intercept_errors" => set_flag(&mut self.proxy_intercept, node),
            b"proxy_next_upstream" => crate::RetryPolicy::add(&mut self.proxy_retry, node),
            b"proxy_send_timeout" => set_duration(&mut self.proxy_send_timeout, node),
            b"proxy_connect_timeout" => set_duration(&mut self.proxy_connect_timeout, node),
            b"proxy_read_timeout" => set_duration(&mut self.proxy_read_timeout, node),
            b"proxy_next_upstream_timeout" => set_duration(&mut self.proxy_retry_timeout, node),
            b"proxy_next_upstream_tries" => {
                let tries = crate::upstream::count(argument(node)?).ok_or_else(|| {
                    error(node, "specify a nonnegative number of upstream attempts")
                })?;
                set_once(&mut self.proxy_tries, tries, node)
            }
            b"proxy_http_version" => {
                let http11 = match argument(node)? {
                    b"1.0" => false,
                    b"1.1" => true,
                    _ => return Err(error(node, "specify proxy_http_version 1.0 or 1.1")),
                };
                set_once(&mut self.proxy_http11, http11, node)
            }
            b"proxy_pass" => {
                let origin =
                    crate::ProxyPass::compile(node, argument(node)?, location, groups, prefix)?;
                set_once(&mut self.proxy_pass, origin, node)
            }
            b"error_page" => crate::ErrorPage::add(
                node,
                Arc::make_mut(self.error_pages.get_or_insert_with(Arc::default)),
            ),
            b"recursive_error_pages" => {
                let enabled = match argument(node)? {
                    b"on" => true,
                    b"off" => false,
                    _ => return Err(error(node, "specify recursive_error_pages on or off")),
                };
                set_once(&mut self.recursive_error_pages, enabled, node)
            }
            b"alias" => {
                let (root, alias) =
                    StaticAlias::compile(node, argument(node)?, location.map(|p| p.0), prefix)?;
                set_once(&mut self.root, root, node)?;
                self.alias = Some(alias);
                Ok(())
            }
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
            b"index" => self.add_indexes(node),
            b"default_type" => {
                let value = media_type(argument(node)?).ok_or_else(|| {
                    error(node, "use one literal type/subtype without parameters")
                })?;
                set_once(&mut self.default_type, value, node)
            }
            _ => Err(wrong_context(node)),
        }
    }
}

fn add_types(
    node: &Directive,
    table: &mut HashMap<String, HeaderValue>,
    warnings: &mut Vec<Diagnostic>,
) -> Result<(), ConfigError> {
    for row in block(node)? {
        let invalid = || {
            ConfigError::new(
                "invalid types row; use a literal type/subtype followed by extension tokens and a semicolon",
                row.name.span.clone(),
            )
        };
        if row.children.is_some() {
            return Err(invalid());
        }
        let mime = media_type(&row.name.value).ok_or_else(invalid)?;
        for ext in &row.arguments {
            let key = std::str::from_utf8(&ext.value)
                .ok()
                .filter(|value| mime_token(value))
                .ok_or_else(invalid)?;
            if table
                .insert(key.to_ascii_lowercase(), mime.clone())
                .is_some()
            {
                warnings.push(Diagnostic {
                    severity: Severity::Warning,
                    span: ext.span.clone(),
                    message: "duplicate extension in types; the later mapping takes precedence"
                        .into(),
                });
            }
        }
    }
    Ok(())
}

fn media_type(bytes: &[u8]) -> Option<HeaderValue> {
    let (major, minor) = std::str::from_utf8(bytes).ok()?.split_once('/')?;
    if mime_token(major) && mime_token(minor) {
        HeaderValue::from_bytes(bytes).ok()
    } else {
        None
    }
}

fn mime_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
}

pub(crate) fn error(node: &Directive, alternative: &str) -> ConfigError {
    ConfigError::new(
        format!(
            "\"{}\": {alternative}; retain nginx for other configurations",
            node.name.value.escape_ascii()
        ),
        node.name.span.clone(),
    )
}

fn set_flag(slot: &mut Option<bool>, node: &Directive) -> Result<(), ConfigError> {
    let enabled = match argument(node)? {
        value if value.eq_ignore_ascii_case(b"on") => true,
        value if value.eq_ignore_ascii_case(b"off") => false,
        _ => return Err(error(node, "specify on or off")),
    };
    set_once(slot, enabled, node)
}

fn set_read_timeout(
    slot: &mut Option<std::time::Duration>,
    node: &Directive,
) -> Result<(), ConfigError> {
    let interval = crate::duration::milliseconds(argument(node)?)
        .filter(|value| !value.is_zero() && *value <= std::time::Duration::from_secs(10))
        .ok_or_else(|| {
            error(
                node,
                "specify a positive read interval up to 10s within the frontend deadline",
            )
        })?;
    set_once(slot, interval, node)
}

fn set_duration(
    slot: &mut Option<std::time::Duration>,
    node: &Directive,
) -> Result<(), ConfigError> {
    let interval = crate::duration::milliseconds(argument(node)?)
        .ok_or_else(|| error(node, "specify a nonnegative duration such as 250ms or 2s"))?;
    set_once(slot, interval, node)
}

fn wrong_context(node: &Directive) -> ConfigError {
    error(node, "use only directives supported in this context")
}

pub(crate) fn block(node: &Directive) -> Result<&[Directive], ConfigError> {
    if !node.arguments.is_empty() {
        return Err(error(node, "use a block with no arguments"));
    }
    node.children
        .as_deref()
        .ok_or_else(|| error(node, "use an opening and closing brace for this block"))
}

pub(crate) fn argument(node: &Directive) -> Result<&[u8], ConfigError> {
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

pub(crate) fn set_once<T>(
    slot: &mut Option<T>,
    value: T,
    node: &Directive,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(error(node, "use one declaration in this context"));
    }
    *slot = Some(value);
    Ok(())
}
