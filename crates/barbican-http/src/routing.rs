//! Pin static roots once and resolve each request within its virtual server.

use barbican_config::{AliasError, StaticAlias, StaticConfig, StaticServer};
use barbican_static::{DocumentRoot, OpenedFile, RequestPath, StaticError};
use hyper::{StatusCode, header::HeaderValue};
use std::{collections::HashMap, path::PathBuf, sync::Arc};

use super::ServeError;

pub(super) struct Routes {
    pub(super) config: StaticConfig,
    files: Vec<Option<Files>>,
    pub(super) has_rewrite_or_errors: bool,
    pub(super) root_count: usize,
}

pub(super) struct RouteState<'a> {
    pub(super) server: &'a StaticServer,
    pub(super) host: &'a [u8],
    pub(super) path: RequestPath,
    pub(super) query: std::borrow::Cow<'a, str>,
    pub(super) scope: usize,
    pub(super) remaining: u8,
}

pub(super) enum Target {
    File(OpenedFile, HeaderValue),
    Directory(Vec<u8>, String),
    Return(super::StaticResponse),
}

impl Target {
    fn directory(path: &RequestPath, query: &str) -> Self {
        Self::Directory(path.normalized(), query.to_owned())
    }
    fn file(file: OpenedFile, config: &barbican_config::StaticFiles) -> Self {
        let mime = config.content_type(file.extension.as_deref());
        Self::File(file, mime)
    }
}

pub(super) struct Files {
    pub(super) root: Arc<DocumentRoot>,
    pub(super) index: String,
    pub(super) alias: Option<StaticAlias>,
}

impl Files {
    fn open(&self, path: &RequestPath, server: &StaticServer) -> Result<OpenedFile, StaticError> {
        let Some(alias) = &self.alias else {
            return self.root.open_path(path, &self.index);
        };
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
        let mut file = self.root.open_path(&local, &self.index)?;
        file.extension = path.extension();
        Ok(file)
    }
}

impl Routes {
    pub(super) fn open(config: StaticConfig) -> Result<Self, ServeError> {
        let mut roots = HashMap::<PathBuf, Arc<DocumentRoot>>::new();
        let mut files = Vec::new();
        for policy in config.files() {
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
            has_rewrite_or_errors: config
                .files()
                .iter()
                .any(|f| f.return_rule.is_some() || !f.error_pages.is_empty()),
            config,
            files,
            root_count: roots.len(),
        })
    }

    pub(super) fn listen(&self) -> std::net::SocketAddr {
        self.config.listen
    }

    pub(super) fn send_buffer(&self) -> Option<usize> {
        self.config.send_buffer
    }

    pub(super) fn needs_host(&self) -> bool {
        self.has_rewrite_or_errors || self.config.multiple_servers()
    }

    pub(super) fn resolve(
        &self,
        host: &str,
        raw: &str,
        scope: &mut usize,
    ) -> Result<(&barbican_config::StaticServer, RequestPath), StatusCode> {
        let server = self
            .config
            .server(host)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        *scope = server.files;
        let path = RequestPath::parse(raw).map_err(status)?;
        let id =
            if server.has_locations() && self.config.files()[server.files].return_rule.is_none() {
                server
                    .select(&path.normalized())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            } else {
                server.files
            };
        *scope = id;
        Ok((server, path))
    }

    pub(super) fn lookup(
        &self,
        route: &mut RouteState<'_>,
        parts: &hyper::http::request::Parts,
        forced: Option<StatusCode>,
        issues: &mut super::diagnostics::Issues,
    ) -> Result<Target, StatusCode> {
        use super::try_files::{Choice, choose};
        use std::borrow::Cow;
        let server = route.server;
        while route.remaining > 0 {
            route.remaining -= 1;
            let id = route.scope;
            let path = &mut route.path;
            let config = &self.config.files()[id];
            if let Some(rule) = &config.return_rule {
                let mime = config.content_type(path.extension().as_deref());
                return super::returned::evaluate(rule, route, parts, mime, forced)
                    .map(Target::Return);
            }
            if !matches!(parts.method, hyper::Method::GET | hyper::Method::HEAD) {
                return Err(StatusCode::METHOD_NOT_ALLOWED);
            }
            let policy = self.files[id]
                .as_ref()
                .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            let file = if let Some(rule) = &config.try_files {
                match choose(rule, policy, path, &route.query, server, |p, e| {
                    issues.lookup(config, id, p, e)
                })? {
                    Choice::File(file, public) => {
                        *path = public;
                        return Ok(Target::file(file, config));
                    }
                    Choice::Directory { public, local } => {
                        *path = public;
                        if !path.directory() {
                            return Ok(Target::directory(path, &route.query));
                        }
                        policy.root.open_path(&local, &policy.index)
                    }
                    Choice::Named(next) => {
                        route.scope = next;
                        continue;
                    }
                    Choice::Redirect {
                        path: next,
                        query: args,
                    } => {
                        *path = next;
                        route.query = Cow::Owned(args);
                        route.scope = server
                            .select(&path.normalized())
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                        continue;
                    }
                }
            } else {
                policy.open(path, server)
            };
            if matches!(file, Err(StaticError::Directory)) {
                return Ok(Target::directory(path, &route.query));
            }
            if path.directory()
                && (server.has_locations()
                    || config.try_files.is_some()
                    || !config.error_pages.is_empty())
            {
                let original = match file {
                    Ok(opened) => Some(opened),
                    Err(StaticError::TooLarge) => None,
                    Err(error) => return Err(issues.lookup(config, id, path, error)),
                };
                path.append_index(&policy.index).map_err(status)?;
                let target_id = server
                    .select(&path.normalized())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                route.scope = target_id;
                if self.config.files()[target_id].try_files.is_some()
                    || self.config.files()[target_id].return_rule.is_some()
                {
                    continue;
                }
                let target = self.files[target_id]
                    .as_ref()
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
                let file = if Arc::ptr_eq(&target.root, &policy.root)
                    && target.alias.is_none()
                    && policy.alias.is_none()
                {
                    original.ok_or(StatusCode::PAYLOAD_TOO_LARGE)?
                } else {
                    target.open(path, server).map_err(|e| {
                        issues.lookup(&self.config.files()[target_id], target_id, path, e)
                    })?
                };
                return Ok(Target::file(file, &self.config.files()[target_id]));
            }
            let file = file.map_err(|e| issues.lookup(config, id, path, e))?;
            return Ok(Target::file(file, config));
        }
        Err(StatusCode::INTERNAL_SERVER_ERROR)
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
