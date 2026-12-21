//! Bounded out-of-order message buffer & reconnect sync tracking.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use crate::message_id::MessageId;
use std::collections::{BTreeMap, BTreeSet};

/// Holds verified-envelope hints or future-epoch/round envelopes strictly bounded by capacity.
pub struct SyncBuffer {
    max_entries: usize,
    verified_ids: BTreeSet<MessageId>,
    buffered: BTreeMap<MessageId, SignedEnvelope>,
}

impl SyncBuffer {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            verified_ids: BTreeSet::new(),
            buffered: BTreeMap::new(),
        }
    }

    pub fn mark_verified(&mut self, id: MessageId) {
        if self.verified_ids.len() >= self.max_entries {
            if let Some(first) = self.verified_ids.iter().next().copied() {
                self.verified_ids.remove(&first);
            }
        }
        self.verified_ids.insert(id);
    }

    pub fn has_verified(&self, id: &MessageId) -> bool {
        self.verified_ids.contains(id)
    }

    pub fn verified_set(&self) -> &BTreeSet<MessageId> {
        &self.verified_ids
    }

    pub fn buffer_out_of_order(
        &mut self,
        id: MessageId,
        env: SignedEnvelope,
    ) -> Result<(), NetworkError> {
        if self.buffered.contains_key(&id) {
            return Err(NetworkError::DuplicateEnvelope);
        }
        if self.buffered.len() >= self.max_entries {
            return Err(NetworkError::QueueFull(self.max_entries));
        }
        self.buffered.insert(id, env);
        Ok(())
    }

    pub fn drain_ready(&mut self, ready_ids: &[MessageId]) -> Vec<SignedEnvelope> {
        let mut out = Vec::new();
        for id in ready_ids {
            if let Some(env) = self.buffered.remove(id) {
                out.push(env);
            }
        }
        out
    }
}
