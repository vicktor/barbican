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
    pub(super) buffering: Option<bool>,
    pub(super) ended: bool,
    pub(super) pending: Vec<u8>,
}

impl Transfer {
    /// Apply the origin's X-Accel-Buffering override to the location setting.
    #[must_use]
    pub fn buffered(&self, configured: bool) -> bool {
        self.buffering.unwrap_or(configured)
    }

    /// True when the parser received the end of the origin message.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.ended || self.incoming.is_end_stream()
    }

    /// Read until at least one batch is available or the origin finishes.
    ///
    /// # Errors
    /// Returns an origin read timeout or incomplete HTTP message.
    pub async fn read(&mut self, batch: usize) -> Result<Bytes, ProxyError> {
        let read = async {
            loop {
                let Some(frame) = self.incoming.frame().await else {
                    self.ended = true;
                    break;
                };
                if let Ok(bytes) = frame?.into_data() {
                    if self.pending.is_empty()
                        && (bytes.len() >= batch || self.incoming.is_end_stream())
                    {
                        return Ok(bytes);
                    }
                    self.pending.extend_from_slice(&bytes);
                    if self.pending.len() >= batch {
                        break;
                    }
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
        if self.finished()
            && let Some(cache) = cache
        {
            cache.put(self.address, self.live);
        }
    }
}
