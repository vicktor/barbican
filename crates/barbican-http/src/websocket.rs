//! Relay a negotiated WebSocket to the selected origin, preserving read-ahead on both sides.
use crate::{RESPONSE_TIMEOUT, pool::Lease};
use hyper::body::Bytes;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

pub(super) struct Tunnel {
    socket: barbican_proxy::OriginStream,
    prefix: Bytes,
    peer: Option<Lease>,
    read_timeout: Duration,
    send_timeout: Duration,
}

impl Tunnel {
    pub(super) fn connected(socket: tokio::net::TcpStream) -> Self {
        Self {
            socket: barbican_proxy::OriginStream::Tcp(socket),
            prefix: Bytes::new(),
            peer: None,
            read_timeout: Duration::from_secs(60),
            send_timeout: RESPONSE_TIMEOUT,
        }
    }

    pub(super) fn new(
        socket: barbican_proxy::OriginStream,
        prefix: Bytes,
        peer: Option<Lease>,
        pass: &barbican_config::ProxyPass,
    ) -> Self {
        Self {
            socket,
            prefix,
            peer,
            read_timeout: pass.read_timeout,
            send_timeout: pass.send_timeout,
        }
    }

    pub(super) async fn relay(
        mut self,
        client: &mut impl super::Transport,
        pending: &[u8],
        sent: &mut usize,
    ) -> io::Result<()> {
        let (client_read, client_write) = client.halves();
        let mut uploaded = 0;
        macro_rules! relay_pair {
            ($read:expr, $write:expr) => {
                tokio::select! {
                    result = pump($read, client_write, &self.prefix, Some(self.read_timeout), RESPONSE_TIMEOUT, sent) => result,
                    result = pump(client_read, $write, pending, None, self.send_timeout, &mut uploaded) => result,
                }
            };
        }
        let result = match &mut self.socket {
            barbican_proxy::OriginStream::Tcp(s) => {
                let (read, write) = s.split();
                relay_pair!(read, write)
            }
            barbican_proxy::OriginStream::Unix(s) => {
                let (read, write) = s.split();
                relay_pair!(read, write)
            }
        };
        if let Some(peer) = &mut self.peer {
            peer.completed(true);
        }
        result
    }
}

async fn pump(
    mut source: impl AsyncRead + Unpin,
    mut target: impl AsyncWrite + Unpin,
    prefix: &[u8],
    read_timeout: Option<Duration>,
    write_timeout: Duration,
    sent: &mut usize,
) -> io::Result<()> {
    let mut buffer = vec![0; 8192];
    let mut data = prefix;
    loop {
        while !data.is_empty() {
            let count = timeout(write_timeout, target.write(data)).await??;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            *sent = sent.saturating_add(count);
            data = &data[count..];
        }
        timeout(write_timeout, target.flush()).await??;
        let read = source.read(&mut buffer);
        let count = match read_timeout {
            Some(limit) => timeout(limit, read).await??,
            None => read.await?,
        };
        if count == 0 {
            return Ok(());
        }
        data = &buffer[..count];
    }
}
