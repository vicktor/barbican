//! Keep origin I/O, its peer lease and the frontend deadline tied to downstream demand.
use crate::{StaticResponse, pool::Lease};
use barbican_proxy::{ProxyError, Transfer};
use http_body_util::Full;
use hyper::{Response, body::Bytes};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::sync::watch;
mod buffered;
pub(crate) mod spool;
use buffered::Buffered;

struct Reader {
    transfer: Transfer,
    peer: Option<Lease>,
}

impl Reader {
    fn finish(self) {
        if let Some(peer) = self.peer {
            peer.finish(self.transfer);
        }
    }

    async fn next(mut self) -> (Self, Result<Bytes, ProxyError>) {
        let bytes = self.transfer.read_available().await;
        (self, bytes)
    }
}

type Read = Pin<Box<dyn Future<Output = (Reader, Result<Bytes, ProxyError>)> + Send>>;

enum Source {
    Pull(Option<Read>),
    Buffered(Buffered),
}

pub(super) struct Stream {
    first: Option<Bytes>,
    source: Source,
    clock: Option<watch::Sender<bool>>,
}

impl Stream {
    fn waiting(&self, reading: bool) {
        if let Some(clock) = &self.clock {
            clock.send_if_modified(|old| {
                let changed = *old != reading;
                *old = reading;
                changed
            });
        }
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        if let Some(bytes) = self.first.take() {
            return Poll::Ready(Some(Ok(bytes)));
        }
        let result = match &mut self.source {
            Source::Pull(next) => poll_origin(next, cx),
            Source::Buffered(buffered) => buffered.poll(cx),
        };
        self.waiting(
            result.is_pending() && !matches!(&self.source, Source::Buffered(b) if b.reading_file()),
        );
        result
    }
}

fn poll_origin(next: &mut Option<Read>, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
    let Some(read) = next else {
        return Poll::Ready(None);
    };
    let Poll::Ready((reader, result)) = read.as_mut().poll(cx) else {
        return Poll::Pending;
    };
    *next = None;
    match result {
        Err(error) => Poll::Ready(Some(Err(io::Error::other(error)))),
        Ok(bytes) => {
            if reader.transfer.finished() {
                reader.finish();
            } else {
                *next = Some(Box::pin(reader.next()));
            }
            Poll::Ready((!bytes.is_empty()).then_some(Ok(bytes)))
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.waiting(false);
    }
}

// Static reads can share cloneable response heads. A proxy route has exactly one consumer.
#[derive(Clone)]
pub(super) struct Pending(Arc<Mutex<Option<Stream>>>);

impl Pending {
    pub(super) fn take(self) -> io::Result<Stream> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("origin body lock poisoned"))?
            .take()
            .ok_or_else(|| io::Error::other("origin body already taken"))
    }
}

pub(super) async fn prepare(
    response: Response<Transfer>,
    peer: Option<Lease>,
    pass: &barbican_config::ProxyPass,
    site: &crate::Site,
    scope: usize,
    extensions: &hyper::http::Extensions,
) -> Result<StaticResponse, ProxyError> {
    let (parts, transfer) = response.into_parts();
    if parts.status == hyper::StatusCode::SWITCHING_PROTOCOLS {
        let (origin, prefix) = transfer.into_websocket()?;
        let mut response = Response::from_parts(parts, Full::default());
        let tunnel = crate::websocket::Tunnel::new(origin, prefix, peer, pass);
        response.extensions_mut().insert(Arc::new(tunnel));
        return Ok(response);
    }
    let buffered = transfer.buffered(pass.buffering);
    let mut reader = Reader { transfer, peer };
    let first = if buffered && !reader.transfer.finished() {
        match reader.transfer.read(rustix::param::page_size()).await {
            Err(ProxyError::Timeout) => {
                return Err(ProxyError::BodyTimeout(
                    Box::new(parts),
                    reader.transfer.interrupted_prefix(),
                ));
            }
            result => result?,
        }
    } else {
        Bytes::new()
    };
    if reader.transfer.finished() {
        reader.finish();
        return Ok(Response::from_parts(parts, Full::new(first)));
    }
    let stream = Stream {
        first: (!first.is_empty()).then_some(first),
        source: if buffered {
            Source::Buffered(Buffered::new(
                reader,
                pass.buffers,
                spool::Spool::for_request(site, scope, pass, extensions.get())?,
            ))
        } else {
            Source::Pull(Some(Box::pin(reader.next())))
        },
        clock: extensions.get().cloned(),
    };
    let mut response = Response::from_parts(parts, Full::default());
    response
        .extensions_mut()
        .insert(Pending(Arc::new(Mutex::new(Some(stream)))));
    Ok(response)
}
