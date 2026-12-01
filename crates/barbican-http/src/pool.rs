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
    enabled_peers: u32,
    pub(super) cache: Option<barbican_proxy::ConnectionCache>,
    started: Instant,
    ring: Option<crate::hash_ring::Ring>,
    state: Mutex<Vec<PeerState>>,
}

#[derive(Default)]
struct PeerState {
    active: u64,
    current: i64,
    effective: i64,
    failures: u64,
    checked: Option<u64>,
    last_failure: Option<u64>,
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
        let ring = matches!(
            group.balance,
            Balance::Hash {
                consistent: true,
                ..
            }
        )
        .then(|| crate::hash_ring::Ring::new(&group.peers));
        Self {
            cache: group.keepalive.map(|k| {
                barbican_proxy::ConnectionCache::new(k.capacity, k.requests, k.idle, k.age)
            }),
            enabled_peers: group.peers.iter().map(|p| u32::from(!p.down)).sum(),
            group,
            total_weight,
            started: Instant::now(),
            ring,
            state: Mutex::new(peers),
        }
    }

    pub(super) fn attempts<'a>(
        &self,
        client: IpAddr,
        key: &'a [u8],
        limit: u64,
        window: Duration,
    ) -> Attempts<'a> {
        Attempts {
            client,
            tried: 0,
            window: (!window.is_zero()).then(|| (Instant::now(), window)),
            limit: if limit == 0 {
                u64::from(self.enabled_peers)
            } else {
                limit.min(u64::from(self.enabled_peers))
            },
            hash: if self.group.balance == Balance::IpHash {
                89
            } else {
                0
            },
            skipped: 0,
            first_crc: if matches!(
                self.group.balance,
                Balance::Hash {
                    consistent: false,
                    ..
                }
            ) {
                crate::hash_ring::crc32(0, key)
            } else {
                0
            },
            rehash: 0,
            point: self.ring.as_ref().map_or(0, |r| r.start(key)),
            key,
        }
    }

    pub(super) fn select(self: &Arc<Self>, attempts: &mut Attempts<'_>) -> Option<Lease> {
        let mut state = self.state.lock().ok()?;
        let now = self.started.elapsed().as_secs();
        for backup in [false, true] {
            let candidates = self.candidates(&state, attempts.tried, backup, now);
            if candidates != 0 {
                let index = match self.group.balance {
                    Balance::LeastConn if candidates.is_power_of_two() => {
                        candidates.trailing_zeros() as usize
                    }
                    Balance::Hash { .. } if attempts.key.is_empty() => {
                        self.weighted(&mut state, candidates)
                    }
                    Balance::Hash {
                        consistent: true, ..
                    } => {
                        let members = self.ring_candidates(attempts, candidates);
                        self.weighted(&mut state, members)
                    }
                    Balance::IpHash | Balance::Hash { .. } => self
                        .hash_peer(attempts, candidates)
                        .unwrap_or_else(|| self.weighted(&mut state, candidates)),
                    _ => self.weighted(&mut state, candidates),
                };
                attempts.tried |= 1_u64 << index;
                let peer = &self.group.peers[index];
                let state = &mut state[index];
                state.active += 1;
                if state
                    .checked
                    .is_none_or(|t| now - t > peer.fail_timeout.as_secs())
                {
                    state.checked = Some(now);
                }
                return Some(Lease {
                    pool: Arc::clone(self),
                    index,
                    result: None,
                });
            }
        }
        None
    }

    fn ring_candidates(&self, attempts: &mut Attempts<'_>, candidates: u64) -> u64 {
        if let Some(ring) = &self.ring {
            while attempts.skipped <= 20 {
                let members = candidates & ring.members(attempts.point);
                if members != 0 {
                    return members;
                }
                attempts.point += 1;
                attempts.skipped += 1;
            }
        }
        candidates
    }

    fn hash_peer(&self, attempts: &mut Attempts<'_>, candidates: u64) -> Option<usize> {
        while self.group.peers.len() > 1 && attempts.skipped <= 20 {
            let hash = if self.group.balance == Balance::IpHash {
                match attempts.client {
                    IpAddr::V4(ip) => address_hash(attempts.hash, &ip.octets()[..3]),
                    IpAddr::V6(ip) => address_hash(attempts.hash, &ip.octets()),
                }
            } else {
                let crc = if attempts.rehash == 0 {
                    attempts.first_crc
                } else {
                    let seed = crate::hash_ring::crc32(0, attempts.rehash.to_string().as_bytes());
                    crate::hash_ring::crc32(seed, attempts.key)
                };
                attempts.rehash += 1;
                attempts.hash + ((crc >> 16) & 0x7fff)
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

    fn candidates(&self, state: &[PeerState], tried: u64, backup: bool, now: u64) -> u64 {
        let mut candidates = 0;
        let mut minimum: Option<(u64, u64)> = None;
        for (i, (peer, state)) in self.group.peers.iter().zip(state).enumerate() {
            if peer.backup != backup
                || peer.down
                || tried & (1_u64 << i) != 0
                || (peer.max_conns != 0 && state.active >= peer.max_conns)
                || (peer.max_fails != 0
                    && state.failures >= peer.max_fails
                    && state
                        .checked
                        .is_some_and(|t| now - t <= peer.fail_timeout.as_secs()))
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

pub(super) struct Attempts<'a> {
    client: IpAddr,
    tried: u64,
    window: Option<(Instant, Duration)>,
    limit: u64,
    hash: u32,
    skipped: u8,
    first_crc: u32,
    rehash: u32,
    point: usize,
    key: &'a [u8],
}

impl Attempts<'_> {
    pub(super) fn can_retry(&self) -> bool {
        u64::from(self.tried.count_ones()) < self.limit
            && self
                .window
                .is_none_or(|(start, window)| start.elapsed() < window)
    }
}

fn address_hash(seed: u32, bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(seed, |h, &b| (h * 113 + u32::from(b)) % 6271)
}

/// Reserve a connection slot from selection until the exchange finishes or is cancelled.
pub(super) struct Lease {
    pool: Arc<Pool>,
    index: usize,
    result: Option<bool>,
}

impl Lease {
    pub(super) fn finish(mut self, transfer: barbican_proxy::Transfer) {
        transfer.recycle(self.pool.cache.as_ref());
        self.completed(true);
    }

    pub(super) fn completed(&mut self, success: bool) {
        self.result = Some(success);
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.pool.group.peers[self.index].address
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut states) = self.pool.state.lock() {
            let state = &mut states[self.index];
            state.active -= 1;
            if self.pool.group.peers.len() == 1 {
                return;
            }
            let peer = &self.pool.group.peers[self.index];
            match self.result {
                Some(false) if peer.max_fails != 0 => {
                    let now = self.pool.started.elapsed().as_secs();
                    state.last_failure = Some(now);
                    state.checked = Some(now);
                    state.failures = state.failures.saturating_add(1);
                    let reduction = u64::from(peer.weight) / peer.max_fails;
                    state.effective =
                        (state.effective - i64::try_from(reduction).unwrap_or(i64::MAX)).max(0);
                }
                Some(true) if state.last_failure < state.checked => state.failures = 0,
                _ => {}
            }
        }
    }
}
