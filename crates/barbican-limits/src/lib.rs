//! Bounded, process-local admission state shared across virtual hosts and listeners.
#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Default)]
struct Clients {
    debt: BTreeMap<IpAddr, (Instant, u64)>,
    oldest: BTreeSet<(Instant, IpAddr)>,
}

/// One bounded zone keyed by the effective binary remote address.
pub struct Zone {
    capacity: usize,
    clients: Mutex<Clients>,
}

impl Zone {
    /// Create an empty zone with a bounded number of resident addresses.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        // Reserve headroom for both B-tree indexes and their partially filled nodes.
        Self {
            capacity: bytes / 256,
            clients: Mutex::default(),
        }
    }

    /// Check the current request against the configured rate and immediate burst.
    /// Rate uses thousandths of a request per second.
    pub fn admit(&self, ip: IpAddr, rate: u64, burst: u32) -> bool {
        self.admit_at(ip, rate, burst, Instant::now())
    }

    fn admit_at(&self, ip: IpAddr, rate: u64, burst: u32, now: Instant) -> bool {
        let Ok(mut state) = self.clients.lock() else {
            return false;
        };
        if self.capacity == 0 || rate == 0 {
            return false;
        }
        let debt = if let Some((last, prior)) = state.debt.get(&ip).copied() {
            let elapsed = u64::try_from(now.duration_since(last).as_millis()).unwrap_or(u64::MAX);
            let next = prior
                .saturating_add(1000)
                .saturating_sub(elapsed.saturating_mul(rate) / 1000);
            if next > u64::from(burst) * 1000 {
                return false;
            }
            state.oldest.remove(&(last, ip));
            next
        } else {
            if state.debt.len() >= self.capacity
                && let Some((_, old)) = state.oldest.pop_first()
            {
                state.debt.remove(&old);
            }
            0
        };
        state.debt.insert(ip, (now, debt));
        state.oldest.insert((now, ip));
        true
    }
}

/// Bounded active-request counts for one connection-limit zone.
pub struct ConnectionZone {
    capacity: usize,
    active: Mutex<BTreeMap<IpAddr, u16>>,
}

impl ConnectionZone {
    /// Allow a conservative 128 bytes per resident client, including tree nodes.
    #[must_use]
    pub fn new(bytes: usize) -> Self {
        Self {
            capacity: bytes / 128,
            active: Mutex::default(),
        }
    }

    /// Retain the slot until the caller finishes serving the request or cancels it.
    #[must_use]
    pub fn acquire(self: &Arc<Self>, ip: IpAddr, maximum: u16) -> Option<ConnectionPermit> {
        let mut active = self.active.lock().ok()?;
        if maximum == 0 {
            return None;
        }
        if let Some(count) = active.get_mut(&ip) {
            if *count >= maximum {
                return None;
            }
            *count += 1;
        } else {
            if active.len() >= self.capacity {
                return None;
            }
            active.insert(ip, 1);
        }
        Some(ConnectionPermit {
            zone: Arc::clone(self),
            ip,
        })
    }
}

/// Dropping the last request slot removes the client from its zone.
pub struct ConnectionPermit {
    zone: Arc<ConnectionZone>,
    ip: IpAddr,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.zone.active.lock()
            && let Some(n) = active.get_mut(&self.ip)
        {
            *n -= 1;
            if *n == 0 {
                active.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn connection_capacity_never_evicts_active_clients() {
        let zone = Arc::new(ConnectionZone::new(128));
        let a = IpAddr::from([192, 0, 2, 1]);
        let b = IpAddr::from([192, 0, 2, 2]);
        let first = zone.acquire(a, 2);
        let second = zone.acquire(a, 2);
        assert!(first.is_some() && second.is_some());
        assert!(zone.acquire(a, 2).is_none() && zone.acquire(b, 2).is_none());
        drop(first);
        assert!(zone.acquire(b, 2).is_none());
        drop(second);
        assert!(zone.acquire(b, 2).is_some());
    }

    #[test]
    fn immediate_burst_recovers_at_the_configured_rate() {
        let zone = Zone::new(1024);
        let ip = IpAddr::from([127, 0, 0, 1]);
        let at = Instant::now();
        for _ in 0..3 {
            assert!(zone.admit_at(ip, 1000, 2, at));
        }
        assert!(!zone.admit_at(ip, 1000, 2, at + Duration::from_millis(999)));
        assert!(zone.admit_at(ip, 1000, 2, at + Duration::from_secs(1)));
        assert!(zone.admit_at(IpAddr::from([127, 0, 0, 2]), 1000, 2, at));
    }
}
