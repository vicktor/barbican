//! Split plaintext sockets without extra synchronization; use the TLS session for encrypted I/O.
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub(super) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {
    fn halves(
        &mut self,
    ) -> (
        impl AsyncRead + Unpin + Send,
        impl AsyncWrite + Unpin + Send,
    );
}

impl Transport for TcpStream {
    fn halves(
        &mut self,
    ) -> (
        impl AsyncRead + Unpin + Send,
        impl AsyncWrite + Unpin + Send,
    ) {
        self.split()
    }
}

impl Transport for barbican_tls::TlsStream<TcpStream> {
    fn halves(
        &mut self,
    ) -> (
        impl AsyncRead + Unpin + Send,
        impl AsyncWrite + Unpin + Send,
    ) {
        tokio::io::split(self)
    }
}
