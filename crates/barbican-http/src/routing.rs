//! Pin static roots once and resolve each request within its virtual server.

use barbican_config::{AliasError, StaticAlias, StaticConfig, StaticServer};
use barbican_static::{DocumentRoot, OpenedFile, RequestPath, StaticError};
use hyper::{StatusCode, header::HeaderValue};
use std::{collections::HashMap, path::PathBuf, sync::Arc};

use super::ServeError;

#[derive(Clone, Copy)]
pub(super) struct ClientPolicy {
    pub(super) real_ip: bool,
    pub(super) admission: bool,
    pub(super) connections: bool,
}

impl ClientPolicy {
    fn for_config(config: &StaticConfig) -> Self {
        let files = config.files();
        let connections = files.iter().any(|f| f.limit_conn.is_some());
        Self {
            connections,
            admission: connections
                || files.iter().any(|f| {
                    f.basic_auth.is_some() || f.address_access.is_some() || f.limit_req.is_some()
                }),
            real_ip: files.iter().any(|f| f.real_ip.enabled()),
        }
    }
}

#[derive(Clone)]
pub(super) struct Routes {
    endpoint: usize,
    pub(super) config: Arc<StaticConfig>,
    files: Arc<[Option<Files>]>,
    pub(super) rewrites: RewriteMode,
    pub(super) client: ClientPolicy,
    pub(super) has_gateway: bool,
    pub(super) body_limits: bool,
    pub(super) connection_zones: Arc<[Arc<barbican_limits::ConnectionZone>]>,
    pub(super) rate_zones: Arc<[Arc<barbican_limits::Zone>]>,
    pub(super) negotiates_gzip: bool,
    pub(super) root_count: usize,
    fastcgi_caches: Arc<HashMap<String, Arc<super::fastcgi_cache::Cache>>>,
    pub(super) temp_dirs: Arc<HashMap<PathBuf, Arc<std::fs::File>>>,
    pub(super) pools: Arc<HashMap<String, Arc<super::pool::Pool>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RewriteMode {
    None,
    ByRoute,
    ByRequest,
}

impl RewriteMode {
    fn for_config(config: &StaticConfig) -> Self {
        if config.files().iter().any(|f| {
            f.rewrite_steps
                .iter()
                .any(barbican_config::RewriteStep::request_specific)
                || f.return_rule
                    .as_ref()
                    .is_some_and(|r| r.value.request_specific())
        }) {
            Self::ByRequest
        } else if config.files().iter().any(|f| {
            !f.rewrite_steps.is_empty() || f.return_rule.is_some() || !f.error_pages.is_empty()
        }) {
            Self::ByRoute
        } else {
            Self::None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RewriteUri {
    Original,
    Changed,
    InPlace,
}

pub(super) struct RouteState<'a> {
    pub(super) server: &'a StaticServer,
    pub(super) host: &'a [u8],
    pub(super) path: RequestPath,
    pub(super) query: std::borrow::Cow<'a, str>,
    pub(super) scope: usize,
    pub(super) server_rewrite: bool,
    pub(super) rewrite_uri: RewriteUri,
    pub(super) remaining: u8,
}

impl RouteState<'_> {
    fn select_uri(&mut self) -> Result<(), StatusCode> {
        self.server_rewrite = true;
        self.rewrite_uri = RewriteUri::Changed;
        self.select_location()
    }

    fn select_location(&mut self) -> Result<(), StatusCode> {
        self.scope = self
            .server
            .select(&self.path.normalized())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(())
    }
}

pub(super) enum Target {
    File(OpenedFile, HeaderValue, bool),
    Directory(Vec<u8>, String),
    Return(super::StaticResponse),
    Gateway(Dispatch),
}

pub(super) enum Dispatch {
    Upload,
    Authenticate(Arc<barbican_config::BasicAuth>),
    Local(Box<super::gateway::Local>),
    Proxy(
        Arc<barbican_config::ProxyPass>,
        hyper::http::uri::PathAndQuery,
    ),
}

impl Target {
    fn directory(path: &RequestPath, query: &str) -> Self {
        Self::Directory(path.normalized(), query.to_owned())
    }
    pub(super) fn file(
        file: OpenedFile,
        config: &barbican_config::StaticFiles,
        gzip: bool,
    ) -> Self {
        let mime = config.content_type(file.extension.as_deref());
        Self::File(file, mime, gzip)
    }
}

pub(super) struct Files {
    pub(super) root: Arc<DocumentRoot>,
    pub(super) index: String,
    pub(super) alias: Option<StaticAlias>,
}

impl Files {
    pub(super) fn open(
        &self,
        path: &RequestPath,
        server: &StaticServer,
    ) -> Result<OpenedFile, StaticError> {
        let Some(alias) = &self.alias else {
            return self.root.open_path(path, &self.index);
        };
        let local = Self::map_alias(alias, path, server)?;
        let mut file = self.root.open_path(&local, &self.index)?;
        file.extension = path.extension();
        Ok(file)
    }
    fn content_target(
        &self,
        path: &RequestPath,
        local: Option<&RequestPath>,
        server: &StaticServer,
        config: &barbican_config::StaticFiles,
        parts: &mut hyper::http::request::Parts,
    ) -> Result<Target, StaticError> {
        if let Some(local) = local {
            self.root
                .open_path(local, &self.index)
                .map(|file| Target::file(file, config, false))
        } else {
            self.static_target(path, None, server, config, parts)
        }
    }

    fn index_name<'a>(
        &self,
        path: &RequestPath,
        mapped: Option<&RequestPath>,
        server: &StaticServer,
        config: &'a barbican_config::StaticFiles,
        id: usize,
        issues: &mut super::diagnostics::Issues,
    ) -> Result<&'a str, StatusCode> {
        let alias_path;
        let directory = if let Some(local) = mapped {
            local
        } else if let Some(alias) = &self.alias {
            alias_path = Self::map_alias(alias, path, server).map_err(status)?;
            &alias_path
        } else {
            path
        };
        self.root
            .select_index(directory, config.index_names())
            .map_err(|error| issues.lookup(config, id, path, error))
    }

    pub(super) fn map_alias(
        alias: &StaticAlias,
        path: &RequestPath,
        server: &StaticServer,
    ) -> Result<RequestPath, StaticError> {
        let mapped = alias
            .map(&path.normalized(), server, barbican_static::MAX_PATH_BYTES)
            .map_err(|error| match error {
                AliasError::TooLong | AliasError::Prefix => StaticError::InvalidPath,
                AliasError::Regex(e) => StaticError::Io(std::io::Error::other(e)),
            })?;
        let mut local = RequestPath::from_mapped(&mapped)?;
        if !path.directory() {
            local.require_file();
        }
        Ok(local)
    }
}

// A single-zone rule needs no extra heap allocation for its permits.
pub(super) struct ConnectionPermits {
    _first: barbican_limits::ConnectionPermit,
    _others: Vec<barbican_limits::ConnectionPermit>,
}

impl ConnectionPermits {
    pub(super) fn acquire(
        rules: &[barbican_config::LimitConn],
        zones: &[Arc<barbican_limits::ConnectionZone>],
        ip: std::net::IpAddr,
    ) -> Option<Self> {
        let (first, rest) = rules.split_first()?;
        let first = zones[first.zone].acquire(ip, first.maximum)?;
        let mut others = Vec::with_capacity(rest.len());
        for rule in rest {
            others.push(zones[rule.zone].acquire(ip, rule.maximum)?);
        }
        Some(Self {
            _first: first,
            _others: others,
        })
    }
}

fn open_zones<'a, 'b, T: 'a>(
    previous: impl Iterator<Item = ((&'a str, usize), &'a Arc<T>)>,
    configured: impl Iterator<Item = (&'b str, usize)>,
    create: fn(usize) -> T,
) -> Arc<[Arc<T>]> {
    let previous: HashMap<_, _> = previous.collect();
    configured
        .map(|key| {
            previous
                .get(&key)
                .map_or_else(|| Arc::new(create(key.1)), |zone| Arc::clone(zone))
        })
        .collect()
}

impl Routes {
    pub(super) fn open(config: StaticConfig, previous: Option<&Self>) -> Result<Self, ServeError> {
        let connection_zones = open_zones(
            previous.into_iter().flat_map(|r| {
                r.config
                    .connection_zones
                    .iter()
                    .zip(r.connection_zones.iter())
                    .map(|(z, s)| ((z.name.as_str(), z.bytes), s))
            }),
            config
                .connection_zones
                .iter()
                .map(|z| (z.name.as_str(), z.bytes)),
            barbican_limits::ConnectionZone::new,
        );
        let rate_zones = open_zones(
            previous.into_iter().flat_map(|r| {
                r.config
                    .rate_zones
                    .iter()
                    .zip(r.rate_zones.iter())
                    .map(|(z, s)| ((z.name.as_str(), z.bytes), s))
            }),
            config.rate_zones.iter().map(|z| (z.name.as_str(), z.bytes)),
            barbican_limits::Zone::new,
        );
        let mut roots = HashMap::<PathBuf, Arc<DocumentRoot>>::new();
        let mut files = Vec::new();
        let mut pools = HashMap::new();
        let mut fastcgi_caches = HashMap::new();
        let mut temp_dirs = HashMap::new();
        for policy in config.files() {
            if let Some((name, limits)) =
                policy.fastcgi.as_ref().and_then(|pass| pass.cache.as_ref())
            {
                fastcgi_caches
                    .entry(name.clone())
                    .or_insert_with(|| super::fastcgi_cache::Cache::new(*limits));
            }
            if let Some(pass) = &policy.proxy_pass
                && pass.max_temp_file_size != 0
                && let std::collections::hash_map::Entry::Vacant(slot) =
                    temp_dirs.entry(pass.temp_path.directory.clone())
            {
                let dir = crate::proxy_body::spool::directory(slot.key())?;
                slot.insert(Arc::new(dir));
            }
            if let Some(pass) = &policy.proxy_pass
                && let barbican_config::Endpoint::Group(group) = &pass.endpoint
            {
                pools
                    .entry(group.name.clone())
                    .or_insert_with(|| Arc::new(super::pool::Pool::new(Arc::clone(group))));
            }
            let Some(path) = &policy.root else {
                files.push(None);
                continue;
            };
            let root = match roots.entry(path.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => Arc::clone(e.get()),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let root = Arc::new(DocumentRoot::open(e.key())?);
                    Arc::clone(e.insert(root))
                }
            };
            files.push(Some(Files {
                root,
                index: policy.index.clone(),
                alias: policy.alias.clone(),
            }));
        }
        Ok(Self {
            rate_zones,
            connection_zones,
            rewrites: RewriteMode::for_config(&config),
            negotiates_gzip: config
                .files()
                .iter()
                .any(|f| f.gzip_static == barbican_config::GzipStatic::On),
            client: ClientPolicy::for_config(&config),
            body_limits: config
                .files()
                .iter()
                .any(|f| f.client_max_body_size.is_some() || f.client_body_timeout.is_some()),
            has_gateway: config
                .files()
                .iter()
                .any(|f| f.proxy_pass.is_some() || f.fastcgi.is_some() || f.gateway.is_some()),
            endpoint: 0,
            config: Arc::new(config),
            files: files.into(),
            root_count: roots.len(),
            fastcgi_caches: Arc::new(fastcgi_caches),
            pools: Arc::new(pools),
            temp_dirs: Arc::new(temp_dirs),
        })
    }

    pub(super) fn retire_fastcgi_caches(&self) {
        for cache in self.fastcgi_caches.values() {
            cache.retire();
        }
    }

    pub(super) fn for_listeners(self) -> impl Iterator<Item = Self> {
        (0..self.config.listeners().len()).map(move |endpoint| Self {
            endpoint,
            ..self.clone()
        })
    }

    pub(super) fn listener(&self) -> &barbican_config::StaticListener {
        &self.config.listeners()[self.endpoint]
    }

    pub(super) fn needs_host(&self) -> bool {
        self.has_gateway || self.rewrites != RewriteMode::None || self.listener().multiple_servers()
    }

    pub(super) fn resolve(
        &self,
        host: &str,
        raw: &str,
        scope: &mut usize,
    ) -> Result<(&barbican_config::StaticServer, RequestPath), StatusCode> {
        let server = self
            .listener()
            .server(host)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        *scope = server.files;
        let (path, proxy_only) = match RequestPath::parse(raw) {
            Ok(path) => (path, false),
            Err(StaticError::Forbidden) if self.has_gateway => {
                (RequestPath::parse_proxy(raw).map_err(status)?, true)
            }
            Err(error) => return Err(status(error)),
        };
        let id =
            if server.has_locations() && self.config.files()[server.files].return_rule.is_none() {
                server
                    .select(&path.normalized())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            } else {
                server.files
            };
        *scope = id;
        if proxy_only && self.config.files()[id].proxy_pass.is_none() {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((server, path))
    }

    pub(super) fn rewrite_phase(
        config: &StaticConfig,
        route: &mut RouteState<'_>,
        parts: &mut hyper::http::request::Parts,
        forced: Option<StatusCode>,
    ) -> Result<super::returned::Phase, StatusCode> {
        use super::returned::{Phase, from_scope};
        let server_scope = route.server.files;
        if std::mem::take(&mut route.server_rewrite) {
            match from_scope(
                &config.maps,
                &config.files()[server_scope],
                route,
                parts,
                forced,
            )? {
                Phase::Response(response) => {
                    route.scope = server_scope;
                    return Ok(Phase::Response(response));
                }
                Phase::Reselect | Phase::Break => {
                    route.rewrite_uri = RewriteUri::Changed;
                    route.select_location()?;
                }
                Phase::Content => {}
            }
        }
        if let Some(limit) = config.files()[route.scope].client_max_body_size
            && (parts
                .headers
                .get(hyper::header::CONTENT_LENGTH)
                .and_then(|h| h.to_str().ok()?.parse::<u64>().ok())
                .is_some_and(|len| len > limit as u64)
                || parts
                    .extensions
                    .get::<super::proxy::Payload>()
                    .is_some_and(|p| p.0.len() > limit))
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if route.scope == server_scope {
            return Ok(Phase::Content);
        }
        parts.extensions.remove::<super::fastcgi::PathInfo>();
        if config.files()[route.scope]
            .fastcgi
            .as_ref()
            .is_some_and(|p| p.split)
        {
            let uri = route.path.normalized();
            parts.extensions.insert(super::fastcgi::PathInfo(
                super::fastcgi::split(&uri, true).1.to_vec(),
            ));
        }
        from_scope(
            &config.maps,
            &config.files()[route.scope],
            route,
            parts,
            forced,
        )
    }

    fn php_target(
        &self,
        pass: &Arc<barbican_config::FastcgiPass>,
        route: &mut RouteState<'_>,
        parts: &mut hyper::http::request::Parts,
    ) -> Result<Target, StatusCode> {
        let id = route.scope;
        let config = &self.config.files()[id];
        let files = self.files[id]
            .as_ref()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let root = config
            .root
            .as_deref()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut request = super::fastcgi::prepare(
            pass,
            files,
            root,
            self.listener().listen,
            &self.config.maps,
            route,
            parts,
        )?;
        request.cache = pass
            .cache
            .as_ref()
            .and_then(|(name, _)| self.fastcgi_caches.get(name))
            .cloned();
        Ok(Target::Gateway(Dispatch::Local(Box::new(
            super::gateway::Local::Php(request),
        ))))
    }

    fn access(
        &self,
        config: &barbican_config::StaticFiles,
        parts: &mut hyper::http::request::Parts,
    ) -> Result<(), StatusCode> {
        if self.client.real_ip {
            super::real_ip::Identity::apply(&config.real_ip, parts);
        }
        if let Some(rule) = config.limit_req {
            self.limit(rule, parts)?;
        }
        if let Some(rules) = &config.limit_conn {
            let slot = parts
                .extensions
                .get::<super::ConnectionSlot>()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            if slot.get().is_none() {
                let ip = parts
                    .extensions
                    .get::<std::net::IpAddr>()
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
                let permit = ConnectionPermits::acquire(rules, &self.connection_zones, *ip);
                let admitted = permit.is_some();
                slot.set(permit)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                if !admitted {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
        }
        if let Some(policy) = &config.address_access {
            let ip = parts
                .extensions
                .get::<std::net::IpAddr>()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            if !policy.permits(*ip) {
                return Err(StatusCode::FORBIDDEN);
            }
        }
        Ok(())
    }

    fn limit(
        &self,
        rule: barbican_config::LimitReq,
        parts: &mut hyper::http::request::Parts,
    ) -> Result<(), StatusCode> {
        #[derive(Clone, Copy)]
        struct Counted;
        if parts.extensions.insert(Counted).is_some() {
            return Ok(());
        }
        let ip = *parts
            .extensions
            .get::<std::net::IpAddr>()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let zone = &self.config.rate_zones[rule.zone];
        if self.rate_zones[rule.zone].admit(ip, zone.rate, rule.burst) {
            Ok(())
        } else {
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }

    pub(super) fn gateway_target(
        &self,
        route: &mut RouteState<'_>,
        parts: &mut hyper::http::request::Parts,
    ) -> Result<Option<Target>, StatusCode> {
        let config = &self.config.files()[route.scope];
        if (config.proxy_pass.is_some() || config.fastcgi.is_some() || config.gateway.is_some())
            && parts
                .extensions
                .remove::<super::error_page::AwaitUpload>()
                .is_some()
        {
            return Ok(Some(Target::Gateway(Dispatch::Upload)));
        }
        if let Some(pass) = &config.proxy_pass {
            let uri = super::proxy::target(pass, route, parts)?;
            return Ok(Some(Target::Gateway(Dispatch::Proxy(
                Arc::clone(pass),
                uri,
            ))));
        }
        if let Some(pass) = &config.fastcgi {
            return self.php_target(pass, route, parts).map(Some);
        }
        if let Some(pass) = &config.gateway {
            let root = config
                .root
                .as_deref()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            let request = super::gateway::Request::prepare(
                pass,
                root,
                self.listener().listen,
                &self.config.maps,
                route,
                parts,
            )?;
            return Ok(Some(Target::Gateway(Dispatch::Local(Box::new(
                super::gateway::Local::Application(request),
            )))));
        }
        Ok(None)
    }

    fn needs_policy_check(&self, parts: &hyper::http::request::Parts) -> bool {
        self.rewrites != RewriteMode::None
            || (self.body_limits
                && (parts.headers.contains_key(hyper::header::CONTENT_LENGTH)
                    || parts.extensions.get::<super::proxy::Payload>().is_some()))
    }

    pub(super) fn lookup(
        &self,
        route: &mut RouteState<'_>,
        parts: &mut hyper::http::request::Parts,
        forced: Option<StatusCode>,
        issues: &mut super::diagnostics::Issues,
    ) -> Result<Target, StatusCode> {
        use super::try_files::{Choice, choose};
        use std::borrow::Cow;
        let server = route.server;
        let mut authorized = parts
            .extensions
            .remove::<super::basic_auth::Authorized>()
            .is_some();
        while authorized || route.remaining > 0 {
            if !std::mem::take(&mut authorized) {
                route.remaining -= 1;
                if self.needs_policy_check(parts) {
                    match Self::rewrite_phase(&self.config, route, parts, forced)? {
                        super::returned::Phase::Response(response) => {
                            return Ok(Target::Return(response));
                        }
                        super::returned::Phase::Reselect => {
                            route.select_location()?;
                            continue;
                        }
                        super::returned::Phase::Content | super::returned::Phase::Break => {}
                    }
                }
                let id = route.scope;
                let config = &self.config.files()[id];
                self.access(config, parts)?;
                if let Some(auth) = &config.basic_auth {
                    return Ok(Target::Gateway(Dispatch::Authenticate(Arc::clone(auth))));
                }
            }
            let id = route.scope;
            let config = &self.config.files()[id];
            if self.has_gateway
                && let Some(target) = self.gateway_target(route, parts)?
            {
                return Ok(target);
            }
            let path = &mut route.path;
            // POST may reach a gateway through try_files or an index redirect.
            // Recheck the method and framing before serving any static file.
            let static_error = static_request_error(parts);
            if let Some(status) = static_error
                && !(self.has_gateway
                    && parts.method == hyper::Method::POST
                    && (config.try_files.is_some() || path.directory()))
            {
                return Err(status);
            }
            let policy = self.files[id]
                .as_ref()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            let local = if let Some(rule) = &config.try_files {
                match choose(rule, policy, path, &route.query, server, |p, e| {
                    issues.lookup(config, id, p, e)
                })? {
                    Choice::File(file, public, local) => {
                        *path = public;
                        if let Some(error) = static_error {
                            return Err(error);
                        }
                        return policy
                            .static_target(path, Some((file, &local)), server, config, parts)
                            .map_err(status);
                    }
                    Choice::Directory { public, local } => {
                        *path = public;
                        if !path.directory() {
                            return Ok(Target::directory(path, &route.query));
                        }
                        Some(local)
                    }
                    Choice::Named(next) => {
                        route.rewrite_uri = RewriteUri::Changed;
                        route.scope = next;
                        continue;
                    }
                    Choice::Redirect {
                        path: next,
                        query: args,
                    } => {
                        *path = next;
                        route.query = Cow::Owned(args);
                        route.select_uri()?;
                        continue;
                    }
                }
            } else {
                None
            };
            if path.directory() && reselect_index(config, server) {
                let name = policy.index_name(path, local.as_ref(), server, config, id, issues)?;
                path.append_index(name).map_err(status)?;
                route.select_uri()?;
                continue;
            }
            let target = policy.content_target(path, local.as_ref(), server, config, parts);
            if matches!(target, Err(StaticError::Directory)) {
                return Ok(Target::directory(path, &route.query));
            }
            let target = target.map_err(|e| issues.lookup(config, id, path, e))?;
            return static_error.map_or(Ok(target), Err);
        }
        Err(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

fn reselect_index(config: &barbican_config::StaticFiles, server: &StaticServer) -> bool {
    config.index_names().len() > 1
        || config.gzip_static != barbican_config::GzipStatic::Off
        || server.has_locations()
        || config.try_files.is_some()
        || !config.error_pages.is_empty()
}

fn static_request_error(parts: &hyper::http::request::Parts) -> Option<StatusCode> {
    if parts.extensions.get::<super::proxy::Payload>().is_some() {
        Some(StatusCode::BAD_REQUEST)
    } else if matches!(parts.method, hyper::Method::GET | hyper::Method::HEAD) {
        None
    } else {
        Some(StatusCode::METHOD_NOT_ALLOWED)
    }
}

// Result::map_err passes ownership of the failed lookup.
#[allow(clippy::needless_pass_by_value)]
pub(super) fn status(error: StaticError) -> StatusCode {
    status_code(&error)
}

pub(super) fn status_code(error: &StaticError) -> StatusCode {
    StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}
