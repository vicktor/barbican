//! Keep the originating location of each diagnostic through internal redirects.
use barbican_config::{LogLevel, StaticFiles};
use barbican_static::{RequestPath, StaticError};
use hyper::StatusCode;

#[derive(Clone, Debug)]
pub(super) struct Issue {
    pub(super) scope: usize,
    pub(super) level: LogLevel,
    pub(super) detail: String,
    pub(super) uri: Vec<u8>,
}

#[derive(Clone, Default)]
pub(super) struct Issues(pub(super) Vec<Issue>);

impl Issues {
    pub(super) fn lookup(
        &mut self,
        policy: &StaticFiles,
        scope: usize,
        path: &RequestPath,
        error: StaticError,
    ) -> StatusCode {
        let status = crate::routing::status_code(&error);
        let level = match error {
            StaticError::Directory | StaticError::InvalidPath => return status,
            StaticError::Io(_) | StaticError::InvalidIndex => LogLevel::Crit,
            _ => LogLevel::Error,
        };
        if policy.error_logs.iter().any(|target| target.level >= level) {
            self.0.push(Issue {
                scope,
                level,
                detail: match error {
                    StaticError::Io(cause) => format!("static file I/O failed: {cause}"),
                    e => e.to_string(),
                },
                uri: path.normalized(),
            });
        }
        status
    }
}
