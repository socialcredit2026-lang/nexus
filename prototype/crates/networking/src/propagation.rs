//! Deterministic gossip propagation policy (fanout, TTL/hop cap, no echo).

use crate::error::NetworkError;
use crate::identity::PeerId;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagationPolicy {
    pub max_hops: u8,
    pub fanout: usize,
}

impl Default for PropagationPolicy {
    fn default() -> Self {
        Self {
            max_hops: 6,
            fanout: 4,
        }
    }
}

impl PropagationPolicy {
    /// Select forwarding targets excluding the immediate sender and enforcing `max_hops` and `fanout`.
    pub fn select_targets(
        &self,
        hop_count: u8,
        from_peer: &PeerId,
        neighbors: &BTreeSet<PeerId>,
    ) -> Result<Vec<PeerId>, NetworkError> {
        if hop_count >= self.max_hops {
            return Err(NetworkError::TtlExceeded);
        }
        Ok(neighbors
            .iter()
            .filter(|p| *p != from_peer)
            .take(self.fanout)
            .copied()
            .collect())
    }
}
