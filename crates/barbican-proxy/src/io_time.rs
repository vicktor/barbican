//! Measure progress at the TCP boundary, including partial Hyper writes and reads.
use std::{
    future::{Future, poll_fn},
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, sleep, sleep_until},
};

#[derive(Default)]
pub(super) struct Progress {
    read: AtomicUsize,
    written: AtomicUsize,
    flushed: AtomicUsize,
}

pub(super) struct Socket {
    pub(super) stream: crate::OriginStream,
    pub(super) progress: Arc<Progress>,
}

impl AsyncRead for Socket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = self.stream.reader().poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.progress
                .read
                .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        }
        result
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.stream.writer().poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.progress.written.fetch_add(n, Ordering::Relaxed);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = self.stream.writer().poll_write_vectored(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.progress.written.fetch_add(n, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.stream.writer().poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.progress.flushed.store(
                self.progress.written.load(Ordering::Relaxed),
                Ordering::Relaxed,
            );
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.writer().poll_shutdown(cx)
    }
}

/// nginx keeps an existing event timer when rescheduling would move it by
/// less than 300 ms. The same read timer covers headers and buffered body.
pub(super) struct Timeouts {
    send: Duration,
    read: Duration,
    reading: bool,
    deadline: Instant,
}

fn deadline(interval: Duration) -> Instant {
    Instant::now()
        .checked_add(interval)
        .unwrap_or_else(|| sleep(interval).deadline())
}

impl Timeouts {
    pub(super) fn new(send: Duration, read: Duration) -> Self {
        Self {
            send,
            read,
            reading: false,
            deadline: deadline(send),
        }
    }

    pub(super) async fn headers<F: Future>(
        &mut self,
        progress: &Progress,
        work: F,
    ) -> Result<F::Output, crate::ProxyError> {
        let initial = progress.written.load(Ordering::Relaxed);
        self.timed(work, || {
            let written = progress.written.load(Ordering::Relaxed);
            (
                written != initial && progress.flushed.load(Ordering::Relaxed) == written,
                written,
            )
        })
        .await
        .ok_or(crate::ProxyError::Timeout)
    }

    pub(super) async fn body<F: Future>(
        &mut self,
        progress: &Progress,
        work: F,
    ) -> Option<F::Output> {
        self.timed(work, || (true, progress.read.load(Ordering::Relaxed)))
            .await
    }

    async fn timed<F: Future>(
        &mut self,
        work: F,
        clock: impl Fn() -> (bool, usize),
    ) -> Option<F::Output> {
        let mut previous = None;
        let timer = sleep_until(self.deadline);
        tokio::pin!(work, timer);
        poll_fn(|cx| {
            let result = work.as_mut().poll(cx);
            let state = clock();
            if previous != Some(state) {
                previous = Some(state);
                let next = deadline(if state.0 { self.read } else { self.send });
                if self.reading != state.0
                    || next.saturating_duration_since(self.deadline) >= Duration::from_millis(300)
                {
                    self.reading = state.0;
                    self.deadline = next;
                    timer.as_mut().reset(next);
                }
            }
            if let Poll::Ready(value) = result {
                return Poll::Ready(Some(value));
            }
            timer.as_mut().poll(cx).map(|()| None)
        })
        .await
    }
}
