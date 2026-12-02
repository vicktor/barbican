//! Bounded TCP relays to configured origins.
#![forbid(unsafe_code)]
mod preread;
use barbican_config::{StreamRoute, StreamServer};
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
pub async fn relay(
    mut client: TcpStream,
    server: &StreamServer,
    buffered: Vec<u8>,
) -> io::Result<()> {
    let (prefix, name) = if server.preread {
        let mut pending = buffered.as_slice();
        let (mut prefix, name) = timeout(
            std::time::Duration::from_secs(30),
            preread::hello(&mut (&mut pending).chain(&mut client)),
        )
        .await??;
        prefix.extend_from_slice(pending);
        (prefix, name)
    } else {
        (buffered, None)
    };
    let addr = match &server.upstream {
        StreamRoute::Fixed(addr) => *addr,
        StreamRoute::Sni(routes) => routes.select(name.as_deref()),
    };
    let mut upstream = timeout(server.connect_timeout, TcpStream::connect(addr)).await??;
    if server.send_proxy {
        let source = client.peer_addr()?;
        let dest = client.local_addr()?;
        let family = if source.is_ipv4() { "TCP4" } else { "TCP6" };
        let line = format!(
            "PROXY {family} {} {} {} {}\r\n",
            source.ip(),
            dest.ip(),
            source.port(),
            dest.port()
        );
        timeout(server.timeout, upstream.write_all(line.as_bytes())).await??;
    }
    if !prefix.is_empty() {
        timeout(server.timeout, upstream.write_all(&prefix)).await??;
    }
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

/// Forward one bounded client's UDP session through its own connected origin socket.
///
/// # Errors
/// Returns an error if a socket operation fails or the session times out.
pub async fn datagrams(
    front: std::sync::Arc<tokio::net::UdpSocket>,
    peer: std::net::SocketAddr,
    origin: std::net::SocketAddr,
    idle: std::time::Duration,
    first: Vec<u8>,
    mut input: tokio::sync::mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let local = if origin.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let backend = tokio::net::UdpSocket::bind(local).await?;
    backend.connect(origin).await?;
    timeout(idle, backend.send(&first)).await??;
    let mut buffer = vec![0; 65535];
    drop(first);
    let mut accepting = true;
    loop {
        timeout(idle, async {
            tokio::select! {
                packet = input.recv(), if accepting => {
                    if let Some(data) = packet {
                        backend.send(&data).await?;
                    } else {
                        accepting = false;
                    }
                }
                received = backend.recv(&mut buffer) => {
                    let size = received?;
                    front.send_to(&buffer[..size], peer).await?;
                }
            }
            Ok::<_, io::Error>(())
        })
        .await??;
    }
}
