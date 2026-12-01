//! Bounded, process-local admission state shared across virtual hosts and listeners.
#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Mutex,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
