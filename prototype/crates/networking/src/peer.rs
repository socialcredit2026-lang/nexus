//! Authenticated peer registry with epoch binding, capacity limits, and key revocation.

use crate::error::NetworkError;
use crate::identity::{PeerId, ValidatorLink};
use crypto::PublicKeyBytes;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    Authenticated,
    Disconnected,
    Revoked,
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub peer_id: PeerId,
    pub validator_id: String,
    pub epoch_id: u64,
    pub state: PeerState,
}

pub struct PeerRegistry {
    active_epoch: u64,
    max_peers: usize,
    authorized_validators: BTreeMap<String, PublicKeyBytes>,
    validator_operators: BTreeMap<String, String>,
    peers: BTreeMap<PeerId, PeerEntry>,
    active_peer_by_validator: BTreeMap<String, PeerId>,
    revoked_peers: BTreeSet<PeerId>,
}

impl PeerRegistry {
    pub fn new(
        active_epoch: u64,
        authorized_validators: BTreeMap<String, PublicKeyBytes>,
        max_peers: usize,
    ) -> Self {
        Self {
            active_epoch,
            max_peers,
            authorized_validators,
            validator_operators: BTreeMap::new(),
            peers: BTreeMap::new(),
            active_peer_by_validator: BTreeMap::new(),
            revoked_peers: BTreeSet::new(),
        }
    }

    pub fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    pub fn authorized_validators(&self) -> &BTreeMap<String, PublicKeyBytes> {
        &self.authorized_validators
    }

    /// Register or rotate a validator's authenticated transport peer.
    /// If the validator previously used a different `PeerId`, the old `PeerId` is
    /// immediately marked `Revoked` so stale `ValidatorLink`s cannot be reused.
    pub fn register_authenticated(&mut self, link: &ValidatorLink) -> Result<(), NetworkError> {
        link.verify(self.active_epoch)?;
        let vid = &link.payload.validator_id;
        let Some(expected_pk) = self.authorized_validators.get(vid) else {
            return Err(NetworkError::UnauthorizedValidator);
        };
        if *expected_pk != link.payload.validator_public_key {
            return Err(NetworkError::UnauthorizedValidator);
        }
        let peer_id = link.payload.peer_id;
        if self.revoked_peers.contains(&peer_id) {
            return Err(NetworkError::RevokedPeer);
        }
        if !self.peers.contains_key(&peer_id) && self.peers.len() >= self.max_peers {
            return Err(NetworkError::MaxPeersReached(self.max_peers));
        }

        if let Some(old_peer_id) = self.active_peer_by_validator.insert(vid.clone(), peer_id) {
            if old_peer_id != peer_id {
                self.revoked_peers.insert(old_peer_id);
                if let Some(entry) = self.peers.get_mut(&old_peer_id) {
                    entry.state = PeerState::Revoked;
                }
            }
        }

        self.peers.insert(
            peer_id,
            PeerEntry {
                peer_id,
                validator_id: vid.clone(),
                epoch_id: self.active_epoch,
                state: PeerState::Authenticated,
            },
        );
        Ok(())
    }

    /// Advance the registry to a new epoch committee, revoking any peers not in the new set.
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_authorized: BTreeMap<String, PublicKeyBytes>,
    ) {
        self.active_epoch = new_epoch;
        self.authorized_validators = new_authorized;
        for (pid, entry) in self.peers.iter_mut() {
            entry.state = PeerState::Revoked;
            self.revoked_peers.insert(*pid);
        }
        self.active_peer_by_validator.clear();
    }

    pub fn is_authenticated(&self, peer_id: &PeerId) -> bool {
        if self.revoked_peers.contains(peer_id) {
            return false;
        }
        self.peers
            .get(peer_id)
            .map(|e| e.state == PeerState::Authenticated && e.epoch_id == self.active_epoch)
            .unwrap_or(false)
    }

    pub fn mark_disconnected(&mut self, peer_id: &PeerId) {
        if let Some(entry) = self.peers.get_mut(peer_id) {
            if entry.state == PeerState::Authenticated {
                entry.state = PeerState::Disconnected;
            }
        }
    }

    pub fn state_of(&self, peer_id: &PeerId) -> Option<PeerState> {
        self.peers.get(peer_id).map(|e| e.state)
    }

    /// Register attested operator ownership metadata for a validator (SEC-06 fix).
    pub fn set_validator_operator(&mut self, validator_id: impl Into<String>, operator_id: impl Into<String>) {
        self.validator_operators
            .insert(validator_id.into(), operator_id.into());
    }

    /// Eclipse-resistance health check based strictly on distinct `validator_id`s.
    /// Note: by itself, this does NOT detect single-operator ownership of multiple keys.
    /// Prefer [`Self::eclipse_health_operators`] when operator ownership data is available.
    pub fn eclipse_health(&self, min_honest_diversity: usize) -> bool {
        let count = self
            .peers
            .values()
            .filter(|e| {
                e.state == PeerState::Authenticated
                    && e.epoch_id == self.active_epoch
                    && !self.revoked_peers.contains(&e.peer_id)
            })
            .map(|e| &e.validator_id)
            .collect::<BTreeSet<_>>()
            .len();
        count >= min_honest_diversity
    }

    /// Operator-aware eclipse-resistance health check (fixes SEC-06).
    /// Fails closed (`false`) if any authenticated validator lacks an operator
    /// mapping OR if fewer than `min_independent_operators` distinct operators exist.
    pub fn eclipse_health_operators(&self, min_independent_operators: usize) -> bool {
        let mut ops = BTreeSet::new();
        for e in self.peers.values() {
            if e.state == PeerState::Authenticated
                && e.epoch_id == self.active_epoch
                && !self.revoked_peers.contains(&e.peer_id)
            {
                let Some(op) = self.validator_operators.get(&e.validator_id) else {
                    return false; // unattested operator -> fail closed
                };
                ops.insert(op.as_str());
            }
        }
        ops.len() >= min_independent_operators
    }
}
