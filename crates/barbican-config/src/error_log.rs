//! Compile nginx error log destinations and severity thresholds.
use crate::{ConfigError, Directive, static_config::error};
use std::path::{Path, PathBuf};

/// Ordered nginx severities, from most to least urgent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LogLevel {
    /// Service is unusable.
    Emerg,
    /// Immediate action required.
    Alert,
    /// Critical failure.
    Crit,
    /// Operation failed.
    Error,
    /// Recoverable warning.
    Warn,
    /// Lifecycle transition.
    Notice,
    /// Connection diagnostic.
    Info,
}

impl LogLevel {
    /// nginx spelling for the severity field.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Emerg => "emerg",
            Self::Alert => "alert",
            Self::Crit => "crit",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Notice => "notice",
            Self::Info => "info",
        }
    }
}

/// A regular file or standard error, with its own maximum verbosity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorLog {
    /// Resolved file path. None selects stderr.
    pub path: Option<PathBuf>,
    /// Least urgent severity to emit.
    pub level: LogLevel,
}

impl ErrorLog {
    pub(crate) fn compile(node: &Directive, prefix: &Path) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use error_log FILE or stderr, optionally followed by emerg, alert, crit, error, warn, notice or info",
            )
        };
        let (target, levels) = node.arguments.split_first().ok_or_else(invalid)?;
        if node.children.is_some() || levels.len() > 1 {
            return Err(invalid());
        }
        let level = match levels.first().map(|arg| arg.value.as_slice()) {
            None | Some(b"error") => LogLevel::Error,
            Some(b"emerg") => LogLevel::Emerg,
            Some(b"alert") => LogLevel::Alert,
            Some(b"crit") => LogLevel::Crit,
            Some(b"warn") => LogLevel::Warn,
            Some(b"notice") => LogLevel::Notice,
            Some(b"info") => LogLevel::Info,
            _ => return Err(invalid()),
        };
        let path = match target.value.as_slice() {
            b"stderr" => None,
            value
                if value.is_empty()
                    || value.contains(&0)
                    || value.contains(&b'$')
                    || value.starts_with(b"syslog:")
                    || value.starts_with(b"memory:") =>
            {
                return Err(invalid());
            }
            value => {
                #[cfg(unix)]
                let name = {
                    use std::os::unix::ffi::OsStrExt;
                    std::ffi::OsStr::from_bytes(value)
                };
                #[cfg(not(unix))]
                let name = std::str::from_utf8(value).map_err(|_| invalid())?;
                Some(prefix.join(name))
            }
        };
        Ok(Self { path, level })
    }
}
