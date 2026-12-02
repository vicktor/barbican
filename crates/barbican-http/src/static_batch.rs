//! Let a bounded file worker deliver an ordinary GET to all waiting connections.
use super::{Site, StaticResponse, diagnostics::Issues, finish_response};
use hyper::http::request::Parts;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock, PoisonError},
};
use tokio::sync::{Notify, Semaphore};

#[derive(Default)]
struct Delivery {
    result: OnceLock<Option<StaticResponse>>,
    ready: Notify,
}

impl Delivery {
    async fn receive(self: Arc<Self>) -> Option<StaticResponse> {
        {
            // Register before checking the result so publication between
            // this check and the first poll cannot strand a waiter.
            let notified = self.ready.notified();
            if self.result.get().is_none() {
                notified.await;
            }
        }
        match Arc::try_unwrap(self) {
            Ok(delivery) => delivery.result.into_inner().flatten(),
            Err(shared) => shared.result.get()?.clone(),
        }
    }
}

struct Publisher(Arc<Delivery>);

impl Publisher {
    fn publish(self, response: StaticResponse) {
        let _ = self.0.result.set(Some(response));
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        // Closing a deferred or cancelled batch sends waiters to the regular path.
        self.0.result.get_or_init(|| None);
        self.0.ready.notify_waiters();
    }
}

struct Batch {
    parts: Parts,
    host: String,
    publisher: Publisher,
}

impl Batch {
    fn new(host: &str, parts: &Parts) -> (Self, Arc<Delivery>) {
        let delivery = Arc::<Delivery>::default();
        (
            Self {
                parts: parts.clone(),
                host: host.to_owned(),
                publisher: Publisher(Arc::clone(&delivery)),
            },
            delivery,
        )
    }

    fn respond(self, site: &Site) {
        if Arc::strong_count(&self.publisher.0) == 1 {
            return;
        }
        let mut scope = site.routes.listener().default_files();
        let mut issues = Issues::default();
        if let Ok(response) = site
            .routes
            .response(&self.host, self.parts, &mut scope, &mut issues)
        {
            self.publisher
                .publish(finish_response(site, scope, issues, response));
        }
        // A deferred route drops the sender; each caller still owns its
        // original request and resumes through the general dispatcher.
    }
}

// A waiting connection holds a slot only until it receives the worker's result.
const MAX_WAITING_GETS: usize = 24;

pub(super) struct Batches {
    keys: Mutex<HashMap<String, Option<Batch>>>,
    receivers: Semaphore,
}

impl Default for Batches {
    fn default() -> Self {
        Self {
            keys: Mutex::default(),
            receivers: Semaphore::new(MAX_WAITING_GETS),
        }
    }
}

struct Reader {
    site: Arc<Site>,
    key: Option<String>,
}

impl Reader {
    fn detach(&mut self) -> Option<Batch> {
        let key = self.key.take()?;
        self.site
            .pending
            .batches
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
            .flatten()
    }

    fn run(mut self) {
        let first = self.key.as_ref().and_then(|key| {
            self.site
                .pending
                .batches
                .keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(key)
                .and_then(Option::take)
        });
        if let Some(batch) = first {
            batch.respond(&self.site);
        }
        // Detach before the second lookup so arrivals cannot use its file.
        if let Some(batch) = self.detach() {
            batch.respond(&self.site);
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        // Dropping outstanding senders also releases waiters if a worker exits early.
        self.detach();
    }
}

pub(super) async fn lookup(
    site: &Arc<Site>,
    key: &str,
    host: &str,
    parts: &Parts,
) -> Option<StaticResponse> {
    let _slot = if site.tls.is_none() {
        Some(site.pending.batches.receivers.acquire().await.ok()?)
    } else {
        None
    };
    submit(site, key, host, parts)?.receive().await
}

fn submit(site: &Arc<Site>, key: &str, host: &str, parts: &Parts) -> Option<Arc<Delivery>> {
    let batches = &site.pending.batches;
    let mut keys = batches.keys.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(slot) = keys.get_mut(key) {
        if let Some(batch) = slot {
            return Some(Arc::clone(&batch.publisher.0));
        }
        let (batch, receiver) = Batch::new(host, parts);
        *slot = Some(batch);
        return Some(receiver);
    }
    // Never queue a detached worker waiting for admission. Saturated new
    // paths take the ordinary, cancellation-aware file permit path.
    let permit = site.file_reads.clone().try_acquire_owned().ok()?;
    let (batch, receiver) = Batch::new(host, parts);
    keys.insert(key.to_owned(), Some(batch));
    drop(keys);
    let reader = Reader {
        site: Arc::clone(site),
        key: Some(key.to_owned()),
    };
    tokio::task::spawn_blocking(move || {
        let _read = permit;
        reader.run();
    });
    Some(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    #[test]
    fn cancelled_lookup_releases_admission_before_another_response_is_written() {
        let root = crate::support::TempDir::new();
        root.write("photo.jpg", b"first");
        let site = crate::concurrent_tests::static_site(&root);
        let parts = hyper::Request::builder()
            .uri("/photo.jpg")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let slots = &site.pending.batches.receivers;
                let _occupied = slots
                    .try_acquire_many(u32::try_from(MAX_WAITING_GETS - 1).unwrap())
                    .unwrap();
                let (release, parked) = std::sync::mpsc::channel();
                let worker = tokio::task::spawn_blocking(move || parked.recv());
                let mut first = Box::pin(lookup(&site, "/photo.jpg", "", &parts));
                let mut next = Box::pin(lookup(&site, "/photo.jpg", "", &parts));
                let mut context = Context::from_waker(Waker::noop());
                assert!(first.as_mut().poll(&mut context).is_pending());
                assert!(next.as_mut().poll(&mut context).is_pending());
                assert_eq!(slots.available_permits(), 0);
                drop(first);
                assert!(next.as_mut().poll(&mut context).is_pending());
                release.send(()).unwrap();
                worker.await.unwrap().unwrap();
                let response = next.await.unwrap();
                assert_eq!(slots.available_permits(), 1);
                assert_eq!(response.status(), hyper::StatusCode::OK);
            });
    }

    #[tokio::test]
    async fn early_and_late_receivers_observe_one_publication() {
        let delivery = Arc::<Delivery>::default();
        let writer = Publisher(Arc::clone(&delivery));
        let mut early = pin!(Arc::clone(&delivery).receive());
        assert!(
            early
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        writer.publish(StaticResponse::default());
        assert!(matches!(
            early.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Some(_))
        ));
        assert!(delivery.receive().await.is_some());
    }

    #[tokio::test]
    async fn abandoned_publisher_releases_waiters() {
        let delivery = Arc::<Delivery>::default();
        let writer = Publisher(Arc::clone(&delivery));
        let mut early = pin!(Arc::clone(&delivery).receive());
        assert!(
            early
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(writer);
        assert!(matches!(
            early.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(None)
        ));
        assert!(delivery.receive().await.is_none());
    }
}
