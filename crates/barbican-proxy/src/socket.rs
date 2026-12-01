//! Transport selected by a literal HTTP upstream endpoint.
use std::{io, net::SocketAddr, path::Path, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpStream, UnixStream},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Address {
    Tcp(SocketAddr),
    Unix(Arc<Path>),
}

impl Address {
    pub(super) async fn connect(&self) -> io::Result<OriginStream> {
        match self {
            Self::Tcp(addr) => TcpStream::connect(addr).await.map(OriginStream::Tcp),
            Self::Unix(path) => UnixStream::connect(path).await.map(OriginStream::Unix),
        }
    }
}

/// Connected origin returned after an HTTP protocol switch.
pub enum OriginStream {
    /// A connected numeric TCP peer.
    Tcp(TcpStream),
    /// A connected Unix-domain stream.
    Unix(UnixStream),
}

impl OriginStream {
    pub(super) fn reader(&mut self) -> Pin<&mut (dyn AsyncRead + Unpin)> {
        match self {
            Self::Tcp(s) => Pin::new(s),
            Self::Unix(s) => Pin::new(s),
        }
    }

    pub(super) fn writer(&mut self) -> Pin<&mut (dyn AsyncWrite + Unpin)> {
        match self {
            Self::Tcp(s) => Pin::new(s),
            Self::Unix(s) => Pin::new(s),
        }
    }

    pub(super) fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            Self::Unix(s) => s.is_write_vectored(),
        }
    }
}
