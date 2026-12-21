//! Untrusted inventory announcements (`Have` / `Want`).
//!
//! SECURITY: An inventory announcement is strictly an UNTRUSTED hint. Receiving
//! `InventoryMessage::Have` NEVER marks a message as valid, seen, or delivered;
//! only a verified `SignedEnvelope` satisfies delivery.

use crate::identity::PeerId;
use crate::message_id::MessageId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryMessage {
    Have(Vec<MessageId>),
    Want(Vec<MessageId>),
}

/// Computes which advertised `MessageId`s are missing locally (untrusted hints only).
pub fn missing_from_inventory(
    advertised: &[MessageId],
    known_verified: &BTreeSet<MessageId>,
    max_want: usize,
) -> Vec<MessageId> {
    advertised
        .iter()
        .filter(|id| !known_verified.contains(*id))
        .take(max_want)
        .copied()
        .collect()
}

/// Tracks pending `Want` requests so a peer that fails to deliver or sends invalid
/// data can be detected and penalized for lying inventory.
pub struct PendingInventory {
    pending: BTreeSet<(PeerId, MessageId)>,
    max_pending: usize,
}

impl PendingInventory {
    pub fn new(max_pending: usize) -> Self {
        Self {
            pending: BTreeSet::new(),
            max_pending,
        }
    }

    pub fn track_want(&mut self, peer: PeerId, msg_id: MessageId) -> bool {
        if self.pending.len() >= self.max_pending {
            return false;
        }
        self.pending.insert((peer, msg_id))
    }

    pub fn resolve(&mut self, peer: &PeerId, msg_id: &MessageId) -> bool {
        self.pending.remove(&(*peer, *msg_id))
    }

    pub fn has_pending(&self, peer: &PeerId, msg_id: &MessageId) -> bool {
        self.pending.contains(&(*peer, *msg_id))
    }
}
