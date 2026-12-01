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
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};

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

/// Reserve a queue slot before reading another origin batch. A blocked downstream
/// therefore bounds both queued data and ongoing reads.
async fn fill(mut reader: Reader, size: usize, queue: mpsc::Sender<Message>) {
    while let Ok(slot) = queue.reserve().await {
        match reader.transfer.read(size).await {
            Ok(bytes) if reader.transfer.finished() => {
                reader.finish();
                if bytes.is_empty() {
                    slot.send(Message::End);
                } else {
                    slot.send(Message::Data(bytes));
                    let _ = queue.send(Message::End).await;
                }
                return;
            }
            Ok(bytes) => {
                slot.send(Message::Data(bytes));
            }
            Err(error) => {
                let prefix = reader.transfer.interrupted_prefix();
                if prefix.is_empty() {
                    slot.send(Message::Error(error));
                } else {
                    slot.send(Message::Data(prefix));
                    let _ = queue.send(Message::Error(error)).await;
                }
                return;
            }
        }
    }
}

enum Message {
    Data(Bytes),
    Error(ProxyError),
    End,
}

struct Buffered {
    queue: mpsc::Receiver<Message>,
    task: JoinHandle<()>,
}

impl Drop for Buffered {
    fn drop(&mut self) {
        self.task.abort();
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
            Source::Buffered(buffered) => buffered.queue.poll_recv(cx).map(|event| match event {
                Some(Message::End) => None,
                Some(Message::Data(bytes)) => Some(Ok(bytes)),
                Some(Message::Error(error)) => Some(Err(io::Error::other(error))),
                None => Some(Err(io::Error::other(
                    "origin reader stopped before completion",
                ))),
            }),
        };
        self.waiting(result.is_pending());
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
    clock: Option<watch::Sender<bool>>,
) -> Result<StaticResponse, ProxyError> {
    let (parts, transfer) = response.into_parts();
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
            let (send, queue) = mpsc::channel(pass.buffers.count);
            Source::Buffered(Buffered {
                queue,
                task: tokio::spawn(fill(reader, pass.buffers.size, send)),
            })
        } else {
            Source::Pull(Some(Box::pin(reader.next())))
        },
        clock,
    };
    let mut response = Response::from_parts(parts, Full::default());
    response
        .extensions_mut()
        .insert(Pending(Arc::new(Mutex::new(Some(stream)))));
    Ok(response)
}
