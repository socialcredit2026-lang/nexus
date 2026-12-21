//! Explicit resource limits and per-peer rate limiting (DoS protection).

use crate::error::NetworkError;
use crate::framing::MAX_FRAME_BYTES;
use crate::identity::PeerId;
use std::collections::{BTreeMap, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_peers: usize,
    pub max_concurrent_connections: usize,
    pub max_messages_per_second_per_peer: usize,
    pub max_dedup_entries: usize,
    pub max_frame_bytes: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_peers: 64,
            max_concurrent_connections: 32,
            max_messages_per_second_per_peer: 100,
            max_dedup_entries: 4096,
            max_frame_bytes: MAX_FRAME_BYTES,
        }
    }
}

/// Tracks active connection slots against `max_concurrent_connections`.
pub struct ConnectionBudget {
    max_connections: usize,
    active: usize,
}

impl ConnectionBudget {
    pub fn new(max_connections: usize) -> Self {
        Self {
            max_connections,
            active: 0,
        }
    }

    pub fn try_acquire(&mut self) -> Result<(), NetworkError> {
        if self.active >= self.max_connections {
            return Err(NetworkError::MaxConnectionsReached(self.max_connections));
        }
        self.active += 1;
        Ok(())
    }

    pub fn release(&mut self) {
        self.active = self.active.saturating_sub(1);
    }

    pub fn active_count(&self) -> usize {
        self.active
    }
}

/// Deterministic per-peer sliding-window (1000 ms) message rate limiter.
pub struct PeerRateLimiter {
    max_per_sec: usize,
    max_peers: usize,
    windows: BTreeMap<PeerId, VecDeque<u64>>,
}

impl PeerRateLimiter {
    pub fn new(max_per_sec: usize, max_peers: usize) -> Self {
        Self {
            max_per_sec,
            max_peers,
            windows: BTreeMap::new(),
        }
    }

    pub fn check_and_record(&mut self, peer: PeerId, now_ms: u64) -> Result<(), NetworkError> {
        if !self.windows.contains_key(&peer) && self.windows.len() >= self.max_peers {
            return Err(NetworkError::MaxPeersReached(self.max_peers));
        }
        let q = self.windows.entry(peer).or_default();
        let cutoff = now_ms.saturating_sub(1000);
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_per_sec {
            return Err(NetworkError::RateLimitExceeded);
        }
        q.push_back(now_ms);
        Ok(())
    }
}
