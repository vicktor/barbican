//! Bounded, generation-local stateful resumption. Each TLS policy has its own key namespace.
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_rustls::rustls::server::{NoServerSessionStorage, StoresServerSessions};
use zeroize::Zeroizing;

type Key = (u64, [u8; 32]);

struct Entry {
    secret: Zeroizing<Vec<u8>>,
    expires: Instant,
    sequence: u64,
    cost: usize,
}

#[derive(Default)]
struct Cache {
    entries: BTreeMap<Key, Entry>,
    by_age: BTreeMap<u64, Key>,
    sequence: u64,
    bytes: usize,
}

impl Cache {
    fn remove(&mut self, key: &Key) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        self.by_age.remove(&entry.sequence);
        self.bytes -= entry.cost;
        Some(entry)
    }
}

struct Zone {
    limit: usize,
    cache: Mutex<Cache>,
}

struct Storage {
    zone: Arc<Zone>,
    scope: u64,
    ttl: Duration,
}

impl fmt::Debug for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Storage")
            .field("limit", &self.zone.limit)
            .finish_non_exhaustive()
    }
}

impl StoresServerSessions for Storage {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let secret = Zeroizing::new(value);
        let Ok(id) = key.as_slice().try_into() else {
            return false;
        };
        let key = (self.scope, id);
        // Includes keys, indices and conservative tree-node overhead.
        let cost = secret.capacity().saturating_add(512);
        if cost > self.zone.limit {
            return false;
        }
        let Ok(mut cache) = self.zone.cache.lock() else {
            return false;
        };
        let Some(sequence) = cache.sequence.checked_add(1) else {
            return false;
        };
        cache.remove(&key);
        while cache.bytes > self.zone.limit - cost {
            let Some((_, &oldest)) = cache.by_age.first_key_value() else {
                return false;
            };
            cache.remove(&oldest);
        }
        cache.sequence = sequence;
        cache.entries.insert(
            key,
            Entry {
                secret,
                expires: Instant::now() + self.ttl,
                sequence,
                cost,
            },
        );
        cache.by_age.insert(sequence, key);
        cache.bytes += cost;
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = (self.scope, key.try_into().ok()?);
        let mut cache = self.zone.cache.lock().ok()?;
        let entry = cache.entries.get(&key)?;
        if entry.expires <= Instant::now() {
            cache.remove(&key);
            return None;
        }
        Some(entry.secret.to_vec())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let key = (self.scope, key.try_into().ok()?);
        let mut entry = self.zone.cache.lock().ok()?.remove(&key)?;
        (entry.expires > Instant::now()).then(|| std::mem::take(&mut *entry.secret))
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// Named budgets shared across all listeners of one generation.
#[derive(Default)]
pub struct SessionZones {
    zones: BTreeMap<String, Arc<Zone>>,
    next_scope: u64,
}

impl SessionZones {
    pub(super) fn storage(
        &mut self,
        policy: &barbican_config::TlsPolicy,
    ) -> Result<Arc<dyn StoresServerSessions>, super::Error> {
        let Some(setting) = &policy.session_zone else {
            return Ok(Arc::new(NoServerSessionStorage {}));
        };
        let zone = self.zones.entry(setting.name.clone()).or_insert_with(|| {
            Arc::new(Zone {
                limit: setting.bytes,
                cache: Mutex::default(),
            })
        });
        if zone.limit != setting.bytes {
            return Err(super::Error::SessionZone);
        }
        self.next_scope = self
            .next_scope
            .checked_add(1)
            .ok_or(super::Error::SessionZone)?;
        Ok(Arc::new(Storage {
            zone: Arc::clone(zone),
            scope: self.next_scope,
            ttl: Duration::from_secs(u64::from(policy.session_timeout)),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use barbican_config::{SessionZone, TlsPolicy};

    #[test]
    fn hosts_share_one_budget_but_cannot_resume_each_others_sessions() {
        let mut zones = SessionZones::default();
        let policy = TlsPolicy {
            session_zone: Some(SessionZone {
                name: "sites".into(),
                bytes: 32 * 1024,
            }),
            ..TlsPolicy::default()
        };
        let a = zones.storage(&policy).unwrap();
        let b = zones.storage(&policy).unwrap();
        let id = vec![1; 32];
        assert!(a.put(id.clone(), vec![12; 20 * 1024]));
        assert!(b.get(&id).is_none());
        assert!(b.put(id.clone(), vec![13; 20 * 1024]));
        assert!(a.get(&id).is_none());
        assert_eq!(b.take(&id).unwrap()[0], 13);
        assert!(b.get(&id).is_none());
        assert!(!b.put(id, vec![0; 32 * 1024]));
    }
}
