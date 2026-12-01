//! Bound AWS-LC ticket-key use to the configured per-identity lifetime.
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_rustls::rustls::{crypto::aws_lc_rs::Ticketer, server::ProducesTickets};

#[derive(Debug)]
struct Key {
    created: Instant,
    provider: Arc<dyn ProducesTickets>,
}

#[derive(Debug)]
struct Keys {
    active: Key,
    previous: Option<Key>,
}

#[derive(Debug)]
pub(super) struct Rotating {
    ttl: u32,
    keys: Mutex<Keys>,
}

impl Key {
    fn new(now: Instant) -> Result<Self, super::Error> {
        Ok(Self {
            created: now,
            provider: Ticketer::new().map_err(|_| super::Error::Tickets)?,
        })
    }
}

impl Rotating {
    pub(super) fn new(ttl: u32) -> Result<Self, super::Error> {
        Ok(Self {
            ttl,
            keys: Mutex::new(Keys {
                active: Key::new(Instant::now())?,
                previous: None,
            }),
        })
    }

    fn keys(&self) -> Option<KeysForHandshake> {
        let mut keys = self.keys.lock().ok()?;
        let now = Instant::now();
        let limit = Duration::from_secs(u64::from(self.ttl));
        if keys
            .previous
            .as_ref()
            .is_some_and(|k| now.duration_since(k.created) >= limit)
        {
            keys.previous = None;
        }
        let age = now.duration_since(keys.active.created);
        if age >= limit / 2 {
            let replacement = Key::new(now).ok()?;
            let old = std::mem::replace(&mut keys.active, replacement);
            keys.previous = (age < limit).then_some(old);
        }
        Some(KeysForHandshake {
            active: Arc::clone(&keys.active.provider),
            previous: keys.previous.as_ref().map(|k| Arc::clone(&k.provider)),
        })
    }
}

struct KeysForHandshake {
    active: Arc<dyn ProducesTickets>,
    previous: Option<Arc<dyn ProducesTickets>>,
}

impl ProducesTickets for Rotating {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.ttl
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.keys()?.active.encrypt(plain)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let keys = self.keys()?;
        keys.active
            .decrypt(ciphertext)
            .or_else(|| keys.previous?.decrypt(ciphertext))
    }
}
