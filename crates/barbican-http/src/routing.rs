//! Pin static roots once and resolve each request within its virtual server.

use barbican_config::{AliasError, StaticAlias, StaticConfig, StaticServer};
use barbican_static::{DocumentRoot, OpenedFile, RequestPath, StaticError};
use hyper::{StatusCode, header::HeaderValue};
use std::{collections::HashMap, path::PathBuf, sync::Arc};

use super::ServeError;

pub(super) struct Routes {
    config: StaticConfig,
    files: Vec<Files>,
    pub(super) root_count: usize,
}

pub(super) enum Target {
    File(OpenedFile, HeaderValue),
    Directory(Vec<u8>, String),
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
            let root = match roots.entry(policy.root.clone()) {
                std::collections::hash_map::Entry::Occupied(e) => Arc::clone(e.get()),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let root = Arc::new(DocumentRoot::open(e.key())?);
                    Arc::clone(e.insert(root))
                }
            };
            files.push(Files {
                root,
                index: policy.index.clone(),
                alias: policy.alias.clone(),
            });
        }
        Ok(Self {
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

    pub(super) fn multiple_servers(&self) -> bool {
        self.config.multiple_servers()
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
        let id = if server.has_locations() {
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
        host: &str,
        raw: &str,
        args: Option<&str>,
        scope: &mut usize,
    ) -> Result<Target, StatusCode> {
        use super::try_files::{Choice, choose};
        use std::borrow::Cow;
        let (server, mut path) = self.resolve(host, raw, scope)?;
        let mut query = Cow::Borrowed(args.unwrap_or_default());
        for _ in 0..=10 {
            let id = *scope;
            let policy = &self.files[id];
            let config = &self.config.files()[id];
            let file = if let Some(rule) = &config.try_files {
                match choose(rule, policy, &path, &query, server)? {
                    Choice::File(file) => {
                        let mime = config.content_type(file.extension.as_deref());
                        return Ok(Target::File(file, mime));
                    }
                    Choice::Directory { public, local } => {
                        path = public;
                        if !path.directory() {
                            return Ok(Target::Directory(path.normalized(), query.into_owned()));
                        }
                        policy.root.open_path(&local, &policy.index)
                    }
                    Choice::Named(next) => {
                        *scope = next;
                        continue;
                    }
                    Choice::Redirect {
                        path: next,
                        query: args,
                    } => {
                        path = next;
                        query = Cow::Owned(args);
                        *scope = server
                            .select(&path.normalized())
                            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                        continue;
                    }
                }
            } else {
                policy.open(&path, server)
            };
            if matches!(file, Err(StaticError::Directory)) {
                return Ok(Target::Directory(path.normalized(), query.into_owned()));
            }
            if path.directory() && (server.has_locations() || config.try_files.is_some()) {
                let original = match file {
                    Ok(opened) => Some(opened),
                    Err(StaticError::TooLarge) => None,
                    Err(error) => return Err(status(error)),
                };
                path = path.with_index(&policy.index).map_err(status)?;
                let target_id = server
                    .select(&path.normalized())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                *scope = target_id;
                let target = &self.files[target_id];
                if self.config.files()[target_id].try_files.is_some() {
                    continue;
                }
                let file = if Arc::ptr_eq(&target.root, &policy.root)
                    && target.alias.is_none()
                    && policy.alias.is_none()
                {
                    original.ok_or(StatusCode::PAYLOAD_TOO_LARGE)?
                } else {
                    target.open(&path, server).map_err(status)?
                };
                let mime = self.config.files()[target_id].content_type(file.extension.as_deref());
                return Ok(Target::File(file, mime));
            }
            let file = file.map_err(status)?;
            let mime = config.content_type(file.extension.as_deref());
            return Ok(Target::File(file, mime));
        }
        Err(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

// Result::map_err passes ownership of the failed lookup.
#[allow(clippy::needless_pass_by_value)]
pub(super) fn status(error: StaticError) -> StatusCode {
    StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}
