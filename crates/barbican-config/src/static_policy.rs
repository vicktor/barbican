//! Compile representation and cache policy for HTTP content.
use crate::{ConfigError, Directive, static_config::error};

/// Selection policy for existing .gz files.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum GzipStatic {
    /// Serve the original representation.
    #[default]
    Off,
    /// Select gzip for eligible requests.
    On,
    /// Select gzip even when the client does not advertise it.
    Always,
}

/// Cache expiry relative to request time or one of nginx's fixed values.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Expires {
    /// Preserve existing cache headers.
    #[default]
    Off,
    /// Disable storage using the epoch value.
    Epoch,
    /// Set nginx's fixed long-lived expiry.
    Max,
    /// Signed offset in seconds from access time.
    Access(i32),
}
impl Expires {
    pub(super) fn parse(node: &Directive, word: &[u8]) -> Result<Self, ConfigError> {
        Ok(match word {
            b"off" => Self::Off,
            b"epoch" => Self::Epoch,
            b"max" => Self::Max,
            interval => {
                let digits = interval
                    .strip_prefix(b"+")
                    .or_else(|| interval.strip_prefix(b"-"))
                    .unwrap_or(interval);
                let seconds = crate::duration::seconds(digits)
                    .and_then(|d| i32::try_from(d.as_secs()).ok())
                    .ok_or_else(|| {
                        error(
                            node,
                            "use off, epoch, max or a literal signed access-time interval",
                        )
                    })?;
                Self::Access(if interval.starts_with(b"-") {
                    -seconds
                } else {
                    seconds
                })
            }
        })
    }
}
