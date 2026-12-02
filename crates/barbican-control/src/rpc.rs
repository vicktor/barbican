//! Versioned request/reply protocol over an authenticated local Unix stream.
mod endpoint;
pub use endpoint::{BoundEndpoint, Endpoint, control_directory};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    io,
    path::Path,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot},
};

/// Packaged administration endpoint.
pub const DEFAULT_PATH: &str = "/run/barbican/control.sock";
/// Opt in to a process-local control endpoint outside systemd.
pub const SOCKET_ENV: &str = "BARBICAN_CONTROL_SOCKET";
const MAX_FRAME: usize = 8192;

/// Management operation dispatched inside the lifecycle loop.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Read the active configuration generation.
    Status,
    /// Prepare and publish a fresh generation.
    Reload,
    /// Serve one HTTP-01 proof for the lifetime of the authenticated connection.
    PublishHttp {
        /// Requested DNS identifier.
        name: String,
        /// ACME token with base64url alphabet.
        token: String,
        /// Token and account thumbprint.
        value: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    id: u64,
    operation: Operation,
}

/// Outcome of an authenticated management command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Operation completed on the indicated generation.
    Success,
    /// Another transition is in progress.
    Busy,
    /// Preparing or publishing the proposed generation failed.
    ReloadFailed,
    /// Request did not match a configured name or a valid available challenge slot.
    Rejected,
}

/// One daemon response. A generation is scoped to its daemon instance.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    /// Wire format version.
    pub version: u8,
    /// Echoed caller-selected request identifier.
    pub id: u64,
    /// Daemon process ID.
    pub pid: u32,
    /// Random instance identifier generated for this process.
    pub instance: String,
    /// Monotonic generation number within this instance.
    pub generation: u64,
    /// Whether this serving generation owns automatic certificate renewal.
    #[serde(default)]
    pub auto_renew: bool,
    /// Result of this request.
    pub outcome: Outcome,
}

/// A verified command delivered to the main event loop.
pub struct Call {
    /// Operation requested by the client.
    pub operation: Operation,
    /// Liveness of the authenticated connection for an HTTP-01 publication.
    pub lifetime: Weak<()>,
    id: u64,
    reply: oneshot::Sender<Reply>,
}

impl Call {
    /// Reply after observing or changing the serving generation.
    pub fn finish(self, instance: &str, generation: u64, auto_renew: bool, outcome: Outcome) {
        let _ = self.reply.send(Reply {
            version: 1,
            id: self.id,
            pid: std::process::id(),
            instance: instance.to_owned(),
            generation,
            auto_renew,
            outcome,
        });
    }
}

async fn read<T: DeserializeOwned>(stream: &mut UnixStream) -> io::Result<T> {
    let length = stream.read_u32().await? as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(io::Error::other("invalid administration frame size"));
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid administration frame"))
}
async fn write<T: Serialize>(stream: &mut UnixStream, value: &T) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(io::Error::other)?;
    if data.len() > MAX_FRAME {
        return Err(io::Error::other("oversized administration frame"));
    }
    stream
        .write_u32(u32::try_from(data.len()).map_err(io::Error::other)?)
        .await?;
    stream.write_all(&data).await
}

pub(super) async fn handle(
    mut stream: UnixStream,
    commands: mpsc::Sender<Call>,
    admission: tokio::sync::OwnedSemaphorePermit,
) -> io::Result<()> {
    let request: Request =
        tokio::time::timeout(Duration::from_secs(2), read(&mut stream)).await??;
    if request.version != 1 {
        return Err(io::Error::other("unknown administration protocol version"));
    }
    let publication = matches!(request.operation, Operation::PublishHttp { .. });
    let lifetime = Arc::new(());
    let (reply, received) = oneshot::channel();
    commands
        .try_send(Call {
            lifetime: Arc::downgrade(&lifetime),
            operation: request.operation,
            id: request.id,
            reply,
        })
        .map_err(|_| io::Error::other("control queue unavailable"))?;
    let response = tokio::time::timeout(Duration::from_secs(30), received)
        .await?
        .map_err(|_| io::Error::other("daemon stopped"))?;
    tokio::time::timeout(Duration::from_secs(2), write(&mut stream, &response)).await??;
    if publication && response.outcome == Outcome::Success {
        drop(admission);
        let _ = tokio::time::timeout(Duration::from_secs(300), stream.read_u8()).await;
    }
    drop(lifetime);
    Ok(())
}

/// Execute one request against the expected local owner.
///
/// # Errors
/// Returns an error for an unsafe endpoint, identity mismatch, timeout or malformed reply.
pub async fn call(path: &Path, id: u64, operation: Operation) -> io::Result<Reply> {
    if matches!(operation, Operation::PublishHttp { .. }) {
        return Err(io::Error::other(
            "HTTP-01 requires a held publication stream",
        ));
    }
    exchange(path, id, operation)
        .await
        .map(|(reply, _, _)| reply)
}

/// Read daemon status and the effective UID supplied by the kernel on that same stream.
///
/// # Errors
/// Returns an error for an untrusted endpoint or an invalid status response.
pub async fn status_with_uid(path: &Path) -> io::Result<(Reply, u32)> {
    let (reply, _, uid) = exchange(path, 1, Operation::Status).await?;
    Ok((reply, uid))
}

/// Keep an authenticated HTTP-01 proof live until the returned stream is dropped.
/// The server also expires abandoned leases after five minutes.
///
/// # Errors
/// Returns an error if the daemon rejects the name, proof or peer.
pub async fn publish_http(
    path: &Path,
    id: u64,
    name: String,
    token: &str,
    value: &str,
) -> io::Result<UnixStream> {
    let (reply, stream, _) = exchange(
        path,
        id,
        Operation::PublishHttp {
            name,
            token: token.to_owned(),
            value: value.to_owned(),
        },
    )
    .await?;
    if reply.outcome != Outcome::Success {
        return Err(io::Error::other("daemon rejected HTTP-01 publication"));
    }
    Ok(stream)
}

async fn exchange(
    path: &Path,
    id: u64,
    operation: Operation,
) -> io::Result<(Reply, UnixStream, u32)> {
    tokio::time::timeout(Duration::from_secs(35), async {
        let (expected, cred_pid, uid, mut stream) = endpoint::connect(path).await?;
        write(
            &mut stream,
            &Request {
                version: 1,
                id,
                operation,
            },
        )
        .await?;
        let reply: Reply = read(&mut stream).await?;
        if reply.id != id
            || reply.version != 1
            || reply.instance != expected
            || reply.generation == 0
            || cred_pid.is_some_and(|p| p != reply.pid)
        {
            return Err(io::Error::other("mismatched daemon control response"));
        }
        Ok((reply, stream, uid))
    })
    .await?
}
