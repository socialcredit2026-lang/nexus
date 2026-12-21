//! Local per-peer misbehavior scoring for DoS and invalid-relay mitigation.

use crate::identity::PeerId;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerMisbehavior {
    InvalidSignature,
    WrongEpoch,
    RateLimited,
    LyingInventory,
}

impl PeerMisbehavior {
    pub fn penalty(self) -> i64 {
        match self {
            PeerMisbehavior::InvalidSignature => -50,
            PeerMisbehavior::WrongEpoch => -20,
            PeerMisbehavior::RateLimited => -10,
            PeerMisbehavior::LyingInventory => -30,
        }
    }
}

pub struct PeerScorer {
    scores: BTreeMap<PeerId, i64>,
    ban_threshold: i64,
}

impl PeerScorer {
    pub fn new(ban_threshold: i64) -> Self {
        Self {
            scores: BTreeMap::new(),
            ban_threshold,
        }
    }

    pub fn score(&self, peer: &PeerId) -> i64 {
        self.scores.get(peer).copied().unwrap_or(0)
    }

    pub fn record_valid(&mut self, peer: PeerId) {
        let s = self.scores.entry(peer).or_insert(0);
        *s = (*s + 1).min(100);
    }

    pub fn penalize(&mut self, peer: PeerId, reason: PeerMisbehavior) -> i64 {
        let s = self.scores.entry(peer).or_insert(0);
        *s += reason.penalty();
        *s
    }

    pub fn is_penalized(&self, peer: &PeerId) -> bool {
        self.score(peer) <= self.ban_threshold
    }
}
