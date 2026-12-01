//! Versioned request/reply protocol over an authenticated local Unix stream.
mod endpoint;
pub use endpoint::Endpoint;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{io, path::Path, time::Duration};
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
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Read the active configuration generation.
    Status,
    /// Prepare and publish a fresh generation.
    Reload,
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
    /// Result of this request.
    pub outcome: Outcome,
}

/// A verified command delivered to the main event loop.
pub struct Call {
    /// Operation requested by the client.
    pub operation: Operation,
    id: u64,
    reply: oneshot::Sender<Reply>,
}

impl Call {
    /// Reply after observing or changing the serving generation.
    pub fn finish(self, instance: &str, generation: u64, outcome: Outcome) {
        let _ = self.reply.send(Reply {
            version: 1,
            id: self.id,
            pid: std::process::id(),
            instance: instance.to_owned(),
            generation,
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

pub(super) async fn handle(mut stream: UnixStream, commands: mpsc::Sender<Call>) -> io::Result<()> {
    let request: Request =
        tokio::time::timeout(Duration::from_secs(2), read(&mut stream)).await??;
    if request.version != 1 {
        return Err(io::Error::other("unknown administration protocol version"));
    }
    let (reply, received) = oneshot::channel();
    commands
        .try_send(Call {
            operation: request.operation,
            id: request.id,
            reply,
        })
        .map_err(|_| io::Error::other("control queue unavailable"))?;
    let response = tokio::time::timeout(Duration::from_secs(30), received)
        .await?
        .map_err(|_| io::Error::other("daemon stopped"))?;
    tokio::time::timeout(Duration::from_secs(2), write(&mut stream, &response)).await?
}

/// Execute one request against the expected local owner.
///
/// # Errors
/// Returns an error for an unsafe endpoint, identity mismatch, timeout or malformed reply.
pub async fn call(path: &Path, id: u64, operation: Operation) -> io::Result<Reply> {
    tokio::time::timeout(Duration::from_secs(35), async {
        let (expected, cred_pid, mut stream) = endpoint::connect(path).await?;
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
        Ok(reply)
    })
    .await?
}
