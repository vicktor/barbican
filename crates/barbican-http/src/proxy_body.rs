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

struct Reader {
    transfer: Transfer,
    peer: Option<Lease>,
    batch: usize,
}

impl Reader {
    fn finish(self) {
        if let Some(peer) = self.peer {
            peer.finish(self.transfer);
        }
    }

    async fn next(mut self) -> (Self, Result<Bytes, ProxyError>) {
        let bytes = self.transfer.read(self.batch).await;
        (self, bytes)
    }
}

type Read = Pin<Box<dyn Future<Output = (Reader, Result<Bytes, ProxyError>)> + Send>>;

pub(super) struct Stream {
    first: Option<Bytes>,
    next: Option<Read>,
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
        let Some(next) = &mut self.next else {
            return Poll::Ready(None);
        };
        let Poll::Ready((reader, result)) = next.as_mut().poll(cx) else {
            self.waiting(true);
            return Poll::Pending;
        };
        self.waiting(false);
        self.next = None;
        match result {
            Err(error) => Poll::Ready(Some(Err(io::Error::other(error)))),
            Ok(bytes) => {
                if reader.transfer.finished() {
                    reader.finish();
                } else {
                    self.next = Some(Box::pin(reader.next()));
                }
                Poll::Ready((!bytes.is_empty()).then_some(Ok(bytes)))
            }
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
    buffered: bool,
    clock: Option<watch::Sender<bool>>,
) -> Result<StaticResponse, ProxyError> {
    let (parts, transfer) = response.into_parts();
    let buffered = transfer.buffered(buffered);
    let mut reader = Reader {
        transfer,
        peer,
        batch: if buffered {
            rustix::param::page_size()
        } else {
            1
        },
    };
    let first = if buffered && !reader.transfer.finished() {
        match reader.transfer.read(reader.batch).await {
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
        next: Some(Box::pin(reader.next())),
        clock,
    };
    let mut response = Response::from_parts(parts, Full::default());
    response
        .extensions_mut()
        .insert(Pending(Arc::new(Mutex::new(Some(stream)))));
    Ok(response)
}
