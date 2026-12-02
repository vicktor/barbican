//! Idle HTTP/1 connections owned by one serving generation and upstream group.
use crate::{
    Address, OriginStream, ProxyError,
    io_time::{Progress, Socket},
};
use http_body_util::Full;
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    collections::VecDeque,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::oneshot,
    time::{Instant, sleep, timeout},
};

type Connection = http1::Connection<TokioIo<Socket>, Full<Bytes>>;

pub(super) struct Driver {
    connection: Connection,
    finished: bool,
}

impl Driver {
    pub(super) fn into_socket(self) -> (OriginStream, Bytes) {
        let parts = self.connection.into_parts();
        (parts.io.into_inner().stream, parts.read_buf)
    }

    pub(super) async fn drive<F: Future>(&mut self, operation: F) -> F::Output {
        tokio::pin!(operation);
        std::future::poll_fn(|cx| {
            let result = operation.as_mut().poll(cx);
            if result.is_ready() || self.finished {
                return result;
            }
            // The exchange owns the transport. Dropping Live closes a retired
            // socket; upgrades take it intact and cached connections stay open.
            if self.connection.poll_without_shutdown(cx).is_ready() {
                self.finished = true;
            }
            // Hyper can deliver the response to this operation during the
            // socket poll. Consume it before yielding the frontend task.
            operation.as_mut().poll(cx)
        })
        .await
    }
}

pub(super) struct Live {
    pub(super) client: http1::SendRequest<Full<Bytes>>,
    pub(super) driver: Driver,
    pub(super) progress: Arc<Progress>,
    created: Instant,
    requests: u64,
}

impl Live {
    pub(super) async fn connect(address: &Address, interval: Duration) -> Result<Self, ProxyError> {
        let created = Instant::now();
        let stream = timeout(interval, address.connect())
            .await
            .map_err(|_| ProxyError::ConnectTimeout)??;
        let progress = Arc::<Progress>::default();
        let io = Socket {
            stream,
            progress: Arc::clone(&progress),
        };
        let (client, connection) = http1::Builder::new()
            .max_buf_size(8192)
            .max_headers(64)
            .handshake(TokioIo::new(io))
            .await?;
        Ok(Self {
            client,
            driver: Driver {
                connection,
                finished: false,
            },
            progress,
            created,
            requests: 0,
        })
    }
}

struct Idle {
    address: Address,
    checkout: oneshot::Sender<oneshot::Sender<Live>>,
}

/// Bounded, most-recently-used-first list of idle connections for one upstream.
/// Checked-out sockets belong exclusively to the request that acquired them.
pub struct ConnectionCache {
    entries: Mutex<VecDeque<Idle>>,
    capacity: usize,
    requests: u64,
    idle: Duration,
    age: Duration,
}

impl ConnectionCache {
    /// Set cache capacity, maximum requests, idle timeout and maximum connection age.
    #[must_use]
    pub fn new(capacity: usize, requests: u64, idle: Duration, age: Duration) -> Self {
        Self {
            entries: Mutex::default(),
            capacity,
            requests,
            idle,
            age,
        }
    }

    pub(super) async fn take(&self, address: &Address) -> Option<Live> {
        loop {
            let entry = {
                let mut entries = self.entries.lock().ok()?;
                let index = entries.iter().position(|e| &e.address == address)?;
                entries.remove(index)?
            };
            let (send, receive) = oneshot::channel();
            if entry.checkout.send(send).is_ok()
                && let Ok(mut live) = receive.await
                && live.driver.drive(live.client.ready()).await.is_ok()
            {
                return Some(live);
            }
        }
    }

    pub(super) fn put(&self, address: Address, mut live: Live) {
        live.requests += 1;
        if live.driver.finished
            || live.client.is_closed()
            || live.requests >= self.requests
            || live.created.elapsed() > self.age
            || self.capacity == 0
        {
            return;
        }
        let (checkout, wait) = oneshot::channel::<oneshot::Sender<Live>>();
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() == self.capacity {
            entries.retain(|entry| !entry.checkout.is_closed());
            if entries.len() == self.capacity {
                entries.pop_back();
            }
        }
        entries.push_front(Idle { address, checkout });
        let expiry = sleep(self.idle);
        tokio::spawn(async move {
            // Drive EOF and the idle timer even when no new request arrives. Dropping
            // the cache or evicting this slot closes the checkout channel.
            tokio::select! {
                biased;
                _ = &mut live.driver.connection => {}
                () = expiry => {}
                slot = wait => if let Ok(slot) = slot { let _ = slot.send(live); }
            }
        });
    }
}
