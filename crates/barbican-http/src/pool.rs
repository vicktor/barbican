//! Shared smooth weighted round robin for a compiled upstream group.
use barbican_config::UpstreamGroup;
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

    pub(super) fn select(&self, tried: u64) -> Option<(usize, SocketAddr)> {
        let mut state = self.state.lock().ok()?;
        let now = Instant::now();
        for backup in [false, true] {
            let mut selected = None;
            let mut highest = i64::MIN;
            let mut total = 0;
            for (i, (peer, state)) in self.group.peers.iter().zip(state.iter_mut()).enumerate() {
                if peer.backup != backup || peer.down || tried & (1_u64 << i) != 0 {
                    continue;
                }
                if state
                    .failed
                    .is_some_and(|time| now.duration_since(time) < Duration::from_secs(10))
                {
                    continue;
                }
                state.current += state.effective;
                total += state.effective;
                if state.effective < i64::from(peer.weight) {
                    state.effective += 1;
                }
                if state.current > highest {
                    selected = Some(i);
                    highest = state.current;
                }
            }
            if let Some(i) = selected {
                state[i].current -= total;
                return Some((i, self.group.peers[i].address));
            }
        }
        None
    }

    pub(super) fn failed(&self, index: usize) {
        // nginx keeps retrying the only configured peer on subsequent requests.
        if self.group.peers.len() == 1 {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            state[index].failed = Some(Instant::now());
            state[index].effective = 0;
        }
    }
}
