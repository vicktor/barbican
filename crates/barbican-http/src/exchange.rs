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

pub(super) struct WireBody {
    pub(super) body: Full<Bytes>,
    pub(super) incomplete: bool,
}

impl Body for WireBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.incomplete && self.body.is_end_stream() {
            // The socket writer closes after flushing the accepted prefix.
            Poll::Pending
        } else {
            Pin::new(&mut self.body).poll_frame(cx)
        }
    }

    fn is_end_stream(&self) -> bool {
        !self.incomplete && self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        if self.incomplete {
            SizeHint::default()
        } else {
            self.body.size_hint()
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
