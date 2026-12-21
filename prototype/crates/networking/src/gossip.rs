//! Pure transport-agnostic gossip engine enforcing strict layer separation:
//!   1. Transport authentication (`PeerRegistry`)
//!   2. Rate limiting & peer scoring (`PeerRateLimiter`, `PeerScorer`)
//!   3. Envelope integrity & epoch verification (`SignedEnvelope::verify`)
//!   4. Deduplication & replay protection (`DedupCache`)
//!   5. Bounded forwarding (`PropagationPolicy`)
//!
//! Consensus validity is NEVER inferred by gossip; verified envelopes are handed
//! upward to the consensus layer for protocol-level verification.

use crate::backpressure::BoundedQueue;
use crate::dedup::DedupCache;
use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use crate::identity::PeerId;
use crate::inventory::PendingInventory;
use crate::limits::{PeerRateLimiter, ResourceLimits};
use crate::message_id::MessageId;
use crate::peer::PeerRegistry;
use crate::peer_scoring::{PeerMisbehavior, PeerScorer};
use crate::propagation::PropagationPolicy;
use crate::sync::SyncBuffer;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedEnvelope {
    pub message_id: MessageId,
    pub hop_count: u8,
    pub envelope: SignedEnvelope,
    pub targets: Vec<PeerId>,
}

pub struct GossipEngine {
    pub local_peer_id: PeerId,
    pub active_epoch: u64,
    pub neighbors: BTreeSet<PeerId>,
    pub dedup: DedupCache,
    pub rate_limiter: PeerRateLimiter,
    pub scorer: PeerScorer,
    pub policy: PropagationPolicy,
    pub inbound_queue: BoundedQueue<(PeerId, MessageId)>,
    pub pending_inventory: PendingInventory,
    pub sync_buffer: SyncBuffer,
}

impl GossipEngine {
    pub fn new(
        local_peer_id: PeerId,
        active_epoch: u64,
        limits: &ResourceLimits,
        policy: PropagationPolicy,
    ) -> Self {
        Self {
            local_peer_id,
            active_epoch,
            neighbors: BTreeSet::new(),
            dedup: DedupCache::new(limits.max_dedup_entries),
            rate_limiter: PeerRateLimiter::new(
                limits.max_messages_per_second_per_peer,
                limits.max_peers,
            ),
            scorer: PeerScorer::new(-100),
            policy,
            inbound_queue: BoundedQueue::new(limits.max_dedup_entries),
            pending_inventory: PendingInventory::new(limits.max_dedup_entries),
            sync_buffer: SyncBuffer::new(limits.max_dedup_entries),
        }
    }

    pub fn add_neighbor(&mut self, peer_id: PeerId) {
        if peer_id != self.local_peer_id {
            self.neighbors.insert(peer_id);
        }
    }

    pub fn remove_neighbor(&mut self, peer_id: &PeerId) {
        self.neighbors.remove(peer_id);
    }

    /// Process an inbound gossip envelope from `from_peer`.
    /// Never applies consensus state — returns a `ForwardedEnvelope` only if every
    /// transport, rate-limit, cryptographic, epoch, and replay check passes.
    pub fn handle_inbound(
        &mut self,
        from_peer: PeerId,
        env: SignedEnvelope,
        hop_count: u8,
        now_ms: u64,
        registry: &PeerRegistry,
    ) -> Result<ForwardedEnvelope, NetworkError> {
        // 1. Transport auth check.
        if !registry.is_authenticated(&from_peer) {
            return Err(NetworkError::UnauthenticatedPeer);
        }
        // 2. Peer score / ban check.
        if self.scorer.is_penalized(&from_peer) {
            return Err(NetworkError::PeerPenalized(self.scorer.score(&from_peer)));
        }
        // 3. Rate limit check.
        if let Err(err) = self.rate_limiter.check_and_record(from_peer, now_ms) {
            self.scorer.penalize(from_peer, PeerMisbehavior::RateLimited);
            return Err(err);
        }
        // 4. Envelope cryptographic & epoch verification (rejects forged relays & old epochs).
        if let Err(err) = env.verify(self.active_epoch) {
            match err {
                NetworkError::EpochMismatch { .. } => {
                    self.scorer.penalize(from_peer, PeerMisbehavior::WrongEpoch);
                }
                _ => {
                    self.scorer
                        .penalize(from_peer, PeerMisbehavior::InvalidSignature);
                }
            }
            return Err(err);
        }
        // 5. Deduplication / replay protection.
        self.dedup.check_and_record(&env)?;

        let msg_id = MessageId::from_envelope(&env)?;
        self.pending_inventory.resolve(&from_peer, &msg_id);
        self.sync_buffer.mark_verified(msg_id);
        self.inbound_queue.try_push((from_peer, msg_id))?;
        self.scorer.record_valid(from_peer);

        // 6. Compute bounded forwarding targets (no echo back to immediate sender).
        let targets = self
            .policy
            .select_targets(hop_count, &from_peer, &self.neighbors)?;

        Ok(ForwardedEnvelope {
            message_id: msg_id,
            hop_count: hop_count.saturating_add(1),
            envelope: env,
            targets,
        })
    }

    /// Record that a peer advertised an inventory item and failed to deliver or lied.
    pub fn penalize_lying_inventory(&mut self, peer: PeerId, msg_id: &MessageId) {
        self.pending_inventory.resolve(&peer, msg_id);
        self.scorer.penalize(peer, PeerMisbehavior::LyingInventory);
    }
}
