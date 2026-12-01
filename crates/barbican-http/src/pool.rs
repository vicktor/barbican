//! Peer selection and in-flight accounting shared by locations using one upstream.
use barbican_config::UpstreamGroup;
use std::cmp::Ordering;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) struct Pool {
    group: Arc<UpstreamGroup>,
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
        Self {
            group,
            state: Mutex::new(peers),
        }
    }

    pub(super) fn select(&self, tried: u64) -> Option<Lease<'_>> {
        let mut state = self.state.lock().ok()?;
        let now = Instant::now();
        for backup in [false, true] {
            let candidates = self.candidates(&state, tried, backup, now);
            if candidates != 0 {
                let index = if self.group.least_conn && candidates.is_power_of_two() {
                    candidates.trailing_zeros() as usize
                } else {
                    self.weighted(&mut state, candidates)
                };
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
            if self.group.least_conn {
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
