//! Let a bounded file worker deliver an ordinary GET to all waiting connections.
use super::{Site, StaticResponse, diagnostics::Issues, finish_response};
use hyper::http::request::Parts;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};
use tokio::sync::watch;

type Delivery = watch::Receiver<Option<StaticResponse>>;

struct Batch {
    parts: Parts,
    host: String,
    result: watch::Sender<Option<StaticResponse>>,
}

impl Batch {
    fn new(host: &str, parts: &Parts) -> (Self, Delivery) {
        let (result, delivery) = watch::channel(None);
        (
            Self {
                parts: parts.clone(),
                host: host.to_owned(),
                result,
            },
            delivery,
        )
    }

    fn respond(self, site: &Site) {
        if self.result.is_closed() {
            return;
        }
        let mut scope = site.routes.listener().default_files();
        let mut issues = Issues::default();
        if let Ok(response) = site
            .routes
            .response(&self.host, self.parts, &mut scope, &mut issues)
        {
            self.result
                .send_replace(Some(finish_response(site, scope, issues, response)));
        }
        // A deferred route drops the sender; each caller still owns its
        // original request and resumes through the general dispatcher.
    }
}

#[derive(Default)]
pub(super) struct Batches(Mutex<HashMap<String, Option<Batch>>>);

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
            .0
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
                .0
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

pub(super) fn submit(site: &Arc<Site>, key: &str, host: &str, parts: &Parts) -> Option<Delivery> {
    let batches = &site.pending.batches;
    let mut keys = batches.0.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(slot) = keys.get_mut(key) {
        if let Some(batch) = slot {
            return Some(batch.result.subscribe());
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
