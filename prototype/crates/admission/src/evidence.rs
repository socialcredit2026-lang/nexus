//! Self-contained cryptographic `EquivocationEvidence` fraud proofs.

use canonical_encoding::encode_canonical;
use certificates::{EpochTransitionVote, Vote, EPOCH_TRANSITION_DOMAIN, VOTE_DOMAIN};
use crypto::{verify_domain, PublicKeyBytes, SignatureBytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("validator {0} is not in the referenced committee")]
    UnknownValidator(String),
    #[error("votes are not from the same validator")]
    DifferentValidators,
    #[error("votes do not conflict on the same (epoch, object, version, round)")]
    NotEquivocating,
    #[error("invalid vote signature in evidence for {0}")]
    InvalidSignature(String),
    #[error("encoding error: {0}")]
    Encoding(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EquivocationKind {
    DoubleVote,
    DoubleEpochTransition,
}

/// Objective, publicly verifiable proof that a validator signed two conflicting
/// votes for the exact same `(epoch_id, object_id, state_version, round)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationEvidence {
    pub kind: EquivocationKind,
    pub epoch_id: u64,
    pub offender_id: String,
    pub vote_a: Vote,
    pub vote_b: Vote,
}

impl EquivocationEvidence {
    pub fn verify(
        &self,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), EvidenceError> {
        if self.vote_a.validator_id != self.offender_id
            || self.vote_b.validator_id != self.offender_id
        {
            return Err(EvidenceError::DifferentValidators);
        }
        let Some(expected_pk) = committee_keys.get(&self.offender_id) else {
            return Err(EvidenceError::UnknownValidator(self.offender_id.clone()));
        };

        let pa = &self.vote_a.payload;
        let pb = &self.vote_b.payload;
        let same_slot = pa.epoch_id == self.epoch_id
            && pb.epoch_id == self.epoch_id
            && pa.object_id == pb.object_id
            && pa.state_version == pb.state_version
            && pa.round == pb.round;
        let conflicts = pa.event_id != pb.event_id
            || pa.next_state_commitment != pb.next_state_commitment
            || pa.parent_qc_commitment != pb.parent_qc_commitment;
        if !same_slot || !conflicts {
            return Err(EvidenceError::NotEquivocating);
        }

        for vote in [&self.vote_a, &self.vote_b] {
            let bytes = encode_canonical(&vote.payload)
                .map_err(|e| EvidenceError::Encoding(e.to_string()))?;
            let sig: SignatureBytes = vote
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| EvidenceError::InvalidSignature(self.offender_id.clone()))?;
            verify_domain(expected_pk, VOTE_DOMAIN, &bytes, &sig)
                .map_err(|_| EvidenceError::InvalidSignature(self.offender_id.clone()))?;
        }
        Ok(())
    }
}

/// Objective, publicly verifiable, slashable fraud proof that a validator signed
/// two conflicting `EpochTransitionVote`s for the same `(from_epoch, to_epoch)`
/// targeting different `to_committee_hash` values (remediates v0.14 finding F4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtcEquivocationEvidence {
    pub kind: EquivocationKind,
    pub from_epoch: u64,
    pub offender_id: String,
    pub vote_a: EpochTransitionVote,
    pub vote_b: EpochTransitionVote,
}

impl EtcEquivocationEvidence {
    pub fn verify(
        &self,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), EvidenceError> {
        if self.kind != EquivocationKind::DoubleEpochTransition {
            return Err(EvidenceError::NotEquivocating);
        }
        if self.vote_a.validator_id != self.offender_id
            || self.vote_b.validator_id != self.offender_id
        {
            return Err(EvidenceError::DifferentValidators);
        }
        let Some(expected_pk) = committee_keys.get(&self.offender_id) else {
            return Err(EvidenceError::UnknownValidator(self.offender_id.clone()));
        };
        let pa = &self.vote_a.payload;
        let pb = &self.vote_b.payload;
        let same_slot = pa.from_epoch == self.from_epoch && pb.from_epoch == self.from_epoch;
        let conflicts = pa.to_epoch != pb.to_epoch
            || pa.to_committee_hash != pb.to_committee_hash
            || pa.from_committee_hash != pb.from_committee_hash;
        if !same_slot || !conflicts {
            return Err(EvidenceError::NotEquivocating);
        }
        for vote in [&self.vote_a, &self.vote_b] {
            let bytes = encode_canonical(&vote.payload)
                .map_err(|e| EvidenceError::Encoding(e.to_string()))?;
            let sig: SignatureBytes = vote
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| EvidenceError::InvalidSignature(self.offender_id.clone()))?;
            verify_domain(expected_pk, EPOCH_TRANSITION_DOMAIN, &bytes, &sig)
                .map_err(|_| EvidenceError::InvalidSignature(self.offender_id.clone()))?;
        }
        Ok(())
    }
}
