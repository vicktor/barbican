//! Frontend response deadlines and framing for an interrupted buffered origin body.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use http_body_util::Full;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use tokio::{
    sync::watch,
    time::{sleep, timeout},
};

#[derive(Clone, Copy)]
pub(super) struct Incomplete(pub(super) usize);

pub(super) enum WireBody {
    Fixed { body: Full<Bytes>, incomplete: bool },
    Proxy(crate::proxy_body::Stream),
}

impl Body for WireBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match &mut *self {
            Self::Fixed {
                body,
                incomplete: true,
            } if body.is_end_stream() => Poll::Pending,
            Self::Fixed { body, .. } => Pin::new(body)
                .poll_frame(cx)
                .map(|frame| frame.map(|r| r.map_err(|never| match never {}))),
            Self::Proxy(stream) => stream
                .poll(cx)
                .map(|frame| frame.map(|r| r.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Fixed { body, incomplete: false } if body.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Fixed {
                body,
                incomplete: false,
            } => body.size_hint(),
            _ => SizeHint::default(),
        }
    }
}

pub(super) struct Timing {
    origin: watch::Sender<bool>,
    pub(super) pressure: watch::Sender<bool>,
}

impl Timing {
    pub(super) fn new() -> Self {
        Self {
            origin: watch::Sender::new(false),
            pressure: watch::Sender::new(false),
        }
    }

    pub(super) fn attach(&self, extensions: &mut hyper::http::Extensions) {
        extensions.insert(self.origin.clone());
        extensions.insert(self.pressure.subscribe());
    }
}

pub(super) async fn frontend<F: Future>(
    work: F,
    timing: Option<&Timing>,
    interval: Duration,
) -> Result<F::Output, ()> {
    let Some(timing) = timing else {
        return timeout(interval, work).await.map_err(|_| ());
    };
    let mut origin = timing.origin.subscribe();
    let mut pressure = timing.pressure.subscribe();
    let timer = sleep(interval);
    tokio::pin!(work, timer);
    // HTTP/1 changes both signals while polling this exchange (origin reads
    // and frontend writes). Polling their receivers separately wakes the same
    // task again for transitions it already observed.
    std::future::poll_fn(|cx| {
        if let Poll::Ready(value) = work.as_mut().poll(cx) {
            return Poll::Ready(Ok(value));
        }
        let changed =
            origin.has_changed().unwrap_or(false) || pressure.has_changed().unwrap_or(false);
        let in_origin = *origin.borrow_and_update();
        let blocked = *pressure.borrow_and_update();
        if blocked || !in_origin {
            if changed {
                timer.as_mut().reset(tokio::time::Instant::now() + interval);
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(()));
            }
        }
        Poll::Pending
    })
    .await
}
