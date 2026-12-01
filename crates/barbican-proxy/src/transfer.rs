//! An active exchange owns its origin socket until EOF or cancellation.
use crate::{ConnectionCache, ProxyError, cache::Live, io_time::Timeouts};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Incoming};
use std::net::SocketAddr;

/// A response body which reads upstream only when its downstream consumer asks.
pub struct Transfer {
    pub(super) address: SocketAddr,
    pub(super) live: Live,
    pub(super) incoming: Incoming,
    pub(super) timers: Timeouts,
    pub(super) chunked: bool,
    pub(super) switching: bool,
    pub(super) buffering: Option<bool>,
    pub(super) ended: bool,
    pub(super) tail: Bytes,
    pub(super) pending: Vec<u8>,
}

impl Transfer {
    /// Reclaim the switched origin socket and any already-read protocol data.
    ///
    /// # Errors
    /// The origin did not negotiate a WebSocket switch.
    pub fn into_websocket(self) -> Result<(tokio::net::TcpStream, Bytes), ProxyError> {
        if self.switching {
            Ok(self.live.driver.into_socket())
        } else {
            Err(ProxyError::UnsupportedResponse)
        }
    }

    /// Apply the origin's X-Accel-Buffering override to the location setting.
    #[must_use]
    pub fn buffered(&self, configured: bool) -> bool {
        self.buffering.unwrap_or(configured)
    }

    /// True when the parser received the end of the origin message.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.tail.is_empty()
            && self.pending.is_empty()
            && (self.ended || self.incoming.is_end_stream())
    }

    /// Receive up to the requested batch size.
    /// A buffered read waits for a full batch or EOF. A larger origin frame
    /// leaves its remaining bytes with the reader for the next call.
    ///
    /// # Errors
    /// Returns an origin read timeout or incomplete HTTP message.
    pub async fn read(&mut self, batch: usize) -> Result<Bytes, ProxyError> {
        self.receive(Some(batch)).await
    }

    /// Return the next frame as soon as the origin supplies data.
    ///
    /// # Errors
    /// Returns an origin read timeout or incomplete HTTP message.
    pub async fn read_available(&mut self) -> Result<Bytes, ProxyError> {
        self.receive(None).await
    }

    async fn receive(&mut self, batch: Option<usize>) -> Result<Bytes, ProxyError> {
        // A caller can cancel a partially collected batch and resume with a smaller one.
        if !self.pending.is_empty() && batch.is_none_or(|size| self.pending.len() >= size.max(1)) {
            let count = batch.map_or(self.pending.len(), |size| size.max(1));
            let rest = self.pending.split_off(count);
            return Ok(Bytes::from(std::mem::replace(&mut self.pending, rest)));
        }
        let read = async {
            loop {
                if self.tail.is_empty() {
                    let Some(frame) = self.incoming.frame().await else {
                        self.ended = true;
                        break;
                    };
                    let Ok(bytes) = frame?.into_data() else {
                        continue;
                    };
                    self.tail = bytes;
                }
                let Some(size) = batch else {
                    return Ok(std::mem::take(&mut self.tail));
                };
                let limit = size.max(1);
                let bytes = self
                    .tail
                    .split_to(self.tail.len().min(limit - self.pending.len()));
                if self.pending.is_empty()
                    && (bytes.len() == limit || self.incoming.is_end_stream())
                {
                    return Ok(bytes);
                }
                self.pending.extend_from_slice(&bytes);
                if self.pending.len() == limit {
                    break;
                }
            }
            Ok(Bytes::from(std::mem::take(&mut self.pending)))
        };
        self.timers
            .body(&self.live.progress, self.live.driver.drive(read))
            .await
            .ok_or(ProxyError::Timeout)?
    }

    /// Chunk data available to flush when an interrupted batch has no fixed length.
    pub fn interrupted_prefix(&mut self) -> Bytes {
        if self.chunked {
            Bytes::from(std::mem::take(&mut self.pending))
        } else {
            Bytes::new()
        }
    }

    /// Return a complete connection to its group's idle cache.
    pub fn recycle(self, cache: Option<&ConnectionCache>) {
        if !self.switching
            && self.finished()
            && let Some(cache) = cache
        {
            cache.put(self.address, self.live);
        }
    }
}
