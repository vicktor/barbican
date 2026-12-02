//! Group requests for the same static GET only while they are waiting for file I/O.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError, Weak},
};

use tokio::sync::OnceCell;

use super::StaticResponse;

type Group = OnceCell<StaticResponse>;

#[derive(Default)]
pub(super) struct PendingGets {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub(super) batches: super::static_batch::Batches,
    groups: Mutex<HashMap<String, Weak<Group>>>,
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    reading: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
}

impl PendingGets {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    pub(super) fn read_gate(&self, path: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut reading = self.reading.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(gate) = reading.get(path).and_then(Weak::upgrade) {
            return gate;
        }
        reading.retain(|_, gate| gate.strong_count() != 0);
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        reading.insert(path.to_owned(), Arc::downgrade(&gate));
        gate
    }

    pub(super) fn join(&self, path: &str) -> Arc<Group> {
        let mut groups = self.groups.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(group) = groups.get(path).and_then(Weak::upgrade) {
            return group;
        }
        // Cancelled waiters drop their last strong reference. Sweep on insertion
        // so the table is bounded by the number of admitted responses.
        groups.retain(|_, group| group.strong_count() != 0);
        let group = Arc::new(OnceCell::new());
        groups.insert(path.to_owned(), Arc::downgrade(&group));
        group
    }

    pub(super) fn seal(&self, path: &str, group: &Arc<Group>) {
        let mut groups = self.groups.lock().unwrap_or_else(PoisonError::into_inner);
        if groups
            .get(path)
            .is_some_and(|entry| entry.ptr_eq(&Arc::downgrade(group)))
        {
            groups.remove(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn busy_reads_share_a_gate_only_for_the_same_key() {
        let pending = PendingGets::default();
        let busy = pending.read_gate("/first");
        assert!(Arc::ptr_eq(&busy, &pending.read_gate("/first")));
        assert!(!Arc::ptr_eq(&busy, &pending.read_gate("/second")));
        drop(busy);
        let _next = pending.read_gate("/third");
        assert_eq!(pending.reading.lock().unwrap().len(), 1);
    }

    #[test]
    fn late_requests_get_a_new_read_even_while_an_earlier_reply_is_live() {
        let pending = PendingGets::default();
        let first = pending.join("/picture.jpg");
        assert!(Arc::ptr_eq(&first, &pending.join("/picture.jpg")));
        pending.seal("/picture.jpg", &first);
        let later = pending.join("/picture.jpg");
        assert!(!Arc::ptr_eq(&first, &later));
        // A cancelled initializer may be retried by an earlier waiter.
        pending.seal("/picture.jpg", &first);
        assert!(Arc::ptr_eq(&later, &pending.join("/picture.jpg")));
    }

    #[test]
    fn abandoned_paths_do_not_accumulate() {
        let pending = PendingGets::default();
        for n in 0..100 {
            drop(pending.join(&format!("/{n}")));
        }
        assert_eq!(pending.groups.lock().unwrap().len(), 1);
    }
}
