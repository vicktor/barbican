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

pub(super) async fn frontend<F: Future>(
    work: F,
    origin: Option<watch::Receiver<bool>>,
    interval: Duration,
) -> Result<F::Output, ()> {
    let Some(mut origin) = origin else {
        return timeout(interval, work).await.map_err(|_| ());
    };
    tokio::pin!(work);
    loop {
        let in_origin = *origin.borrow_and_update();
        tokio::select! {
            biased;
            result = &mut work => return Ok(result),
            Ok(()) = origin.changed() => {}
            () = sleep(interval), if !in_origin => return Err(()),
        }
    }
}
