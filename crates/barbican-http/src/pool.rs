//! Peer selection and in-flight accounting shared by locations using one upstream.
use barbican_config::{Balance, UpstreamGroup};
use std::cmp::Ordering;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) struct Pool {
    group: Arc<UpstreamGroup>,
    total_weight: u32,
    state: Mutex<Vec<PeerState>>,
}

#[derive(Default)]
struct PeerState {
    active: u64,
    current: i64,
    effective: i64,
    failed: Option<Instant>,
}

impl Pool {
    pub(super) fn new(group: Arc<UpstreamGroup>) -> Self {
        let peers = group
            .peers
            .iter()
            .map(|p| PeerState {
                effective: i64::from(p.weight),
                ..PeerState::default()
            })
            .collect();
        let total_weight = group.peers.iter().map(|p| p.weight).sum();
        Self {
            group,
            total_weight,
            state: Mutex::new(peers),
        }
    }

    pub(super) fn select(&self, attempts: &mut Attempts) -> Option<Lease<'_>> {
        let mut state = self.state.lock().ok()?;
        let now = Instant::now();
        for backup in [false, true] {
            let candidates = self.candidates(&state, attempts.tried, backup, now);
            if candidates != 0 {
                let index = match self.group.balance {
                    Balance::LeastConn if candidates.is_power_of_two() => {
                        candidates.trailing_zeros() as usize
                    }
                    Balance::IpHash => self
                        .ip_hash(attempts, candidates)
                        .unwrap_or_else(|| self.weighted(&mut state, candidates)),
                    _ => self.weighted(&mut state, candidates),
                };
                attempts.tried |= 1_u64 << index;
                state[index].active += 1;
                return Some(Lease {
                    pool: self,
                    index,
                    failed: false,
                });
            }
        }
        None
    }

    fn ip_hash(&self, attempts: &mut Attempts, candidates: u64) -> Option<usize> {
        while self.group.peers.len() > 1 && attempts.skipped <= 20 {
            let hash = match attempts.client {
                IpAddr::V4(ip) => address_hash(attempts.hash, &ip.octets()[..3]),
                IpAddr::V6(ip) => address_hash(attempts.hash, &ip.octets()),
            };
            attempts.hash = hash;
            let mut slot = hash % self.total_weight;
            let index = self.group.peers.iter().position(|peer| {
                if slot < peer.weight {
                    true
                } else {
                    slot -= peer.weight;
                    false
                }
            })?;
            if candidates & (1_u64 << index) != 0 {
                return Some(index);
            }
            attempts.skipped += 1;
        }
        None
    }

    fn candidates(&self, state: &[PeerState], tried: u64, backup: bool, now: Instant) -> u64 {
        let mut candidates = 0;
        let mut minimum: Option<(u64, u64)> = None;
        for (i, (peer, state)) in self.group.peers.iter().zip(state).enumerate() {
            if peer.backup != backup
                || peer.down
                || tried & (1_u64 << i) != 0
                || (peer.max_conns != 0 && state.active >= peer.max_conns)
                || state
                    .failed
                    .is_some_and(|time| now.duration_since(time) < Duration::from_secs(10))
            {
                continue;
            }
            if self.group.balance == Balance::LeastConn {
                let weight = u64::from(peer.weight);
                if let Some((connections, prior_weight)) = minimum {
                    match (state.active * prior_weight).cmp(&(connections * weight)) {
                        Ordering::Less => candidates = 0,
                        Ordering::Equal => {}
                        Ordering::Greater => continue,
                    }
                }
                minimum = Some((state.active, weight));
            }
            candidates |= 1_u64 << i;
        }
        candidates
    }

    fn weighted(&self, states: &mut [PeerState], mut candidates: u64) -> usize {
        let mut best = candidates.trailing_zeros() as usize;
        let mut highest = i64::MIN;
        let mut total = 0;
        while candidates != 0 {
            let i = candidates.trailing_zeros() as usize;
            candidates &= candidates - 1;
            let state = &mut states[i];
            state.current += state.effective;
            total += state.effective;
            if state.effective < i64::from(self.group.peers[i].weight) {
                state.effective += 1;
            }
            if state.current > highest {
                best = i;
                highest = state.current;
            }
        }
        states[best].current -= total;
        best
    }
}

pub(super) struct Attempts {
    client: IpAddr,
    tried: u64,
    hash: u32,
    skipped: u8,
}

impl Attempts {
    pub(super) fn new(client: IpAddr) -> Self {
        Self {
            client,
            tried: 0,
            hash: 89,
            skipped: 0,
        }
    }
}

fn address_hash(seed: u32, bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(seed, |h, &b| (h * 113 + u32::from(b)) % 6271)
}

/// Reserve a connection slot from selection until the exchange finishes or is cancelled.
pub(super) struct Lease<'a> {
    pool: &'a Pool,
    pub(super) index: usize,
    pub(super) failed: bool,
}

impl Lease<'_> {
    pub(super) fn address(&self) -> SocketAddr {
        self.pool.group.peers[self.index].address
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Ok(mut states) = self.pool.state.lock() {
            let state = &mut states[self.index];
            state.active -= 1;
            if self.failed && self.pool.group.peers.len() > 1 {
                state.failed = Some(Instant::now());
                state.effective = 0;
            }
        }
    }
}
