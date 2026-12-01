//! nginx-compatible CRC32 key placement and immutable ketama points.
use barbican_config::Peer;

const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0u8;
    loop {
        let mut v = i as u32;
        let mut bit = 0;
        while bit < 8 {
            v = if v & 1 == 0 {
                v >> 1
            } else {
                (v >> 1) ^ 0xedb8_8320
            };
            bit += 1;
        }
        table[i as usize] = v;
        if i == 255 {
            break;
        }
        i += 1;
    }
    table
};

/// Extend a finalized IEEE CRC32. Seed with zero for a fresh key.
pub(super) fn crc32(prior: u32, bytes: &[u8]) -> u32 {
    !bytes.iter().fold(!prior, |state, &b| {
        (state >> 8) ^ TABLE[usize::from(state.to_le_bytes()[0] ^ b)]
    })
}

pub(super) struct Ring(Vec<(u32, u64)>);

impl Ring {
    pub(super) fn new(peers: &[Peer]) -> Self {
        let mut points = Vec::new();
        for peer in peers {
            // Numeric server addresses always end in an explicit port.
            let Some((host, port)) = peer.identity.rsplit_once(':') else {
                continue;
            };
            let mask = peers
                .iter()
                .enumerate()
                .filter(|(_, other)| peer.identity == other.identity)
                .fold(0, |mask, (i, _)| mask | (1_u64 << i));
            let base = crc32(crc32(crc32(0, host.as_bytes()), &[0]), port.as_bytes());
            let mut last = 0_u32;
            for _ in 0..peer.weight * 160 {
                last = crc32(base, &last.to_le_bytes());
                points.push((last, mask));
            }
        }
        points.sort_by_key(|p| p.0);
        points.dedup_by_key(|p| p.0);
        Self(points)
    }

    pub(super) fn start(&self, key: &[u8]) -> usize {
        let hash = crc32(0, key);
        self.0.partition_point(|p| p.0 < hash)
    }

    pub(super) fn members(&self, point: usize) -> u64 {
        self.0[point % self.0.len()].1
    }
}
