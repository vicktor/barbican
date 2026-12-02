//! Bounded TCP relays to configured origins.
#![forbid(unsafe_code)]
use barbican_config::StreamServer;
use std::io;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    time::{Instant, sleep_until, timeout},
};

/// Serve an admitted stream until EOF, an I/O failure, or inactivity.
///
/// # Errors
/// Returns connection and transport errors to the accepting daemon.
pub async fn relay(mut client: TcpStream, server: &StreamServer) -> io::Result<()> {
    let mut upstream =
        timeout(server.connect_timeout, TcpStream::connect(server.upstream)).await??;
    let (cr, cw) = client.split();
    let (ur, uw) = upstream.split();
    let (activity, mut latest) = watch::channel(Instant::now());
    let idle = async {
        loop {
            let deadline = *latest.borrow_and_update() + server.timeout;
            tokio::select! {
                biased;
                result = latest.changed() => {result.map_err(io::Error::other)?;}
                () = sleep_until(deadline) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    };
    tokio::select! {
        result = copy(cr, uw, &activity) => result,
        result = copy(ur, cw, &activity) => result,
        result = idle => result,
    }
}

async fn copy(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    activity: &watch::Sender<Instant>,
) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let count = read.read(&mut buf).await?;
        if count == 0 {
            return Ok(());
        }
        activity.send_replace(Instant::now());
        let mut remaining = &buf[..count];
        while !remaining.is_empty() {
            let written = write.write(remaining).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            remaining = &remaining[written..];
            activity.send_replace(Instant::now());
        }
    }
}
