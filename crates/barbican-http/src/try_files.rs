//! Run ordered `try_files` probes beneath the current location's pinned root.
use crate::routing::Files;
use barbican_config::{AliasError, Fallback, StaticServer, TryFiles};
use barbican_static::{MAX_PATH_BYTES, OpenedFile, RequestPath, StaticError};
use hyper::StatusCode;

pub(super) enum Choice {
    File(OpenedFile, RequestPath, RequestPath),
    Directory {
        public: RequestPath,
        local: RequestPath,
    },
    Redirect {
        path: RequestPath,
        query: String,
    },
    Named(usize),
}

pub(super) fn choose(
    rule: &TryFiles,
    files: &Files,
    path: &RequestPath,
    query: &str,
    server: &StaticServer,
    mut failure: impl FnMut(&RequestPath, StaticError) -> StatusCode,
) -> Result<Choice, StatusCode> {
    let uri = path.normalized();
    let mut base = Vec::new();
    let mut prefix = None;
    if let Some(alias) = &files.alias {
        base = alias
            .map(&uri, server, MAX_PATH_BYTES)
            .map_err(|e| match e {
                AliasError::TooLong => StatusCode::BAD_REQUEST,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            })?;
        if let Some(n) = alias.prefix_len() {
            let suffix = uri.get(n..).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
            base.truncate(
                base.len()
                    .checked_sub(suffix.len())
                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
            );
            prefix = uri.get(..n);
        }
    }
    for (expr, directory) in &rule.candidates {
        let name = expr
            .expand(&uri, query.as_bytes(), MAX_PATH_BYTES)
            .ok_or(StatusCode::BAD_REQUEST)?;
        let suffix = if let Some(matched) = prefix.filter(|_| expr.dynamic()) {
            name.strip_prefix(matched).unwrap_or(&name)
        } else {
            &name
        };
        let mut local = RequestPath::from_mapped(&[base.as_slice(), suffix].concat())
            .map_err(super::routing::status)?;
        let public_name = if let Some(matched) = prefix {
            [matched, suffix].concat()
        } else if *directory && files.alias.is_some() {
            uri.clone()
        } else {
            name
        };
        let public = RequestPath::from_mapped(&public_name).map_err(super::routing::status)?;
        if *directory {
            match files.root.check_directory(&local) {
                Ok(()) => {
                    local.require_directory();
                    return Ok(Choice::Directory { public, local });
                }
                Err(e @ StaticError::Io(_)) => return Err(failure(&public, e)),
                Err(_) => {}
            }
        } else {
            if local.directory() {
                continue;
            }
            match files.root.open_path(&local, &files.index) {
                Ok(mut file) => {
                    file.extension = public.extension();
                    return Ok(Choice::File(file, public, local));
                }
                Err(StaticError::Forbidden)
                    if files.root.is_regular_file(&local).unwrap_or(false) =>
                {
                    return Err(failure(&public, StaticError::Forbidden));
                }
                Err(e @ (StaticError::TooLarge | StaticError::Io(_))) => {
                    return Err(failure(&public, e));
                }
                Err(_) => {}
            }
        }
    }
    match &rule.fallback {
        Fallback::Status(code) => {
            Err(StatusCode::from_u16(*code).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?)
        }
        Fallback::Named(name) => server
            .named(name)
            .map(Choice::Named)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR),
        Fallback::Uri(expr) => {
            let value = expr
                .expand(&uri, query.as_bytes(), MAX_PATH_BYTES)
                .ok_or(StatusCode::BAD_REQUEST)?;
            let (path, args) =
                value.split_at(value.iter().position(|b| *b == b'?').unwrap_or(value.len()));
            if !path.starts_with(b"/") {
                return Err(StatusCode::BAD_REQUEST);
            }
            let path = RequestPath::from_mapped(path).map_err(super::routing::status)?;
            let query = std::str::from_utf8(args.strip_prefix(b"?").unwrap_or(args))
                .map_err(|_| StatusCode::BAD_REQUEST)?
                .to_owned();
            Ok(Choice::Redirect { path, query })
        }
    }
}
