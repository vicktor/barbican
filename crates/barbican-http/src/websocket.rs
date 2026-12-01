//! Relay a negotiated WebSocket to the selected origin, preserving read-ahead on both sides.
use crate::{RESPONSE_TIMEOUT, pool::Lease};
use hyper::body::Bytes;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub(super) struct Tunnel {
    socket: TcpStream,
    prefix: Bytes,
    peer: Option<Lease>,
    read_timeout: Duration,
    send_timeout: Duration,
}

impl Tunnel {
    pub(super) fn new(
        socket: TcpStream,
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
        let (origin_read, origin_write) = self.socket.split();
        let mut uploaded = 0;
        let result = tokio::select! {
            result = pump(origin_read, client_write, &self.prefix, Some(self.read_timeout), RESPONSE_TIMEOUT, sent) => result,
            result = pump(client_read, origin_write, pending, None, self.send_timeout, &mut uploaded) => result,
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
