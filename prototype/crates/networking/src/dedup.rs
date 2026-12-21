//! Bounded deduplication & replay-protection cache for authenticated envelopes.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use crate::identity::PeerId;
use crypto::Digest;
use std::collections::{HashSet, VecDeque};

/// Bounded LRU/FIFO cache rejecting duplicate envelope digests and replayed `(PeerId, nonce)` pairs.
pub struct DedupCache {
    max_entries: usize,
    seen_digests: HashSet<Digest>,
    digest_order: VecDeque<Digest>,
    seen_nonces: HashSet<(PeerId, u64)>,
    nonce_order: VecDeque<(PeerId, u64)>,
}

impl DedupCache {
    pub fn new(max_entries: usize) -> Self {
        assert!(max_entries > 0, "DedupCache max_entries must be > 0");
        Self {
            max_entries,
            seen_digests: HashSet::new(),
            digest_order: VecDeque::new(),
            seen_nonces: HashSet::new(),
            nonce_order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.seen_digests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen_digests.is_empty()
    }

    /// Check and record an already-verified envelope.
    /// Rejects duplicate digests and replayed `(sender_peer_id, nonce)` pairs.
    pub fn check_and_record(&mut self, env: &SignedEnvelope) -> Result<Digest, NetworkError> {
        let digest = env.digest()?;
        if self.seen_digests.contains(&digest) {
            return Err(NetworkError::DuplicateEnvelope);
        }
        let nonce_key = (env.payload.sender_peer_id, env.payload.nonce);
        if self.seen_nonces.contains(&nonce_key) {
            return Err(NetworkError::DuplicateNonce);
        }

        if self.digest_order.len() >= self.max_entries {
            if let Some(old) = self.digest_order.pop_front() {
                self.seen_digests.remove(&old);
            }
        }
        if self.nonce_order.len() >= self.max_entries {
            if let Some(old) = self.nonce_order.pop_front() {
                self.seen_nonces.remove(&old);
            }
        }

        self.seen_digests.insert(digest);
        self.digest_order.push_back(digest);
        self.seen_nonces.insert(nonce_key);
        self.nonce_order.push_back(nonce_key);
        Ok(digest)
    }
}
