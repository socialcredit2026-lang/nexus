//! Dual-proof epoch transition verification (`NEXUS v0.7`).
//!
//! A transition `from_epoch -> from_epoch + 1` is accepted ONLY when BOTH
//! logically independent proofs verify AND agree on `(from_epoch, to_epoch,
//! from_committee_hash, to_committee_hash)`:
//!   1. `EpochTransitionCertificate`: authorization by the outgoing committee quorum.
//!   2. `ElectionProof`: deterministic, independently verifiable selection of the
//!      incoming committee (prevents a rogue outgoing quorum from picking arbitrary
//!      successors).

use crate::committee::CommitteeConfig;
use crate::proof::{verify_election_proof, ElectionProof, ProofError};
use certificates::{
    verify_epoch_transition_certificate, CertificateError, EpochTransitionCertificate,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransitionError {
    #[error("outgoing committee authorization failed: {0}")]
    Certificate(#[from] CertificateError),
    #[error("incoming committee election proof failed: {0}")]
    Proof(#[from] ProofError),
    #[error("epoch mismatch between ETC ({etc_from}->{etc_to}) and ElectionProof ({proof_from}->{proof_to})")]
    EpochMismatch {
        etc_from: u64,
        etc_to: u64,
        proof_from: u64,
        proof_to: u64,
    },
    #[error("ETC to_committee_hash does not match ElectionProof committee_hash")]
    CommitteeHashMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedEpochTransition {
    pub etc: EpochTransitionCertificate,
    pub election_proof: ElectionProof,
}

/// Verify both outgoing committee authorization AND incoming election legitimacy,
/// and enforce strict cross-binding between the two proofs.
pub fn verify_verified_epoch_transition(
    transition: &VerifiedEpochTransition,
    prev_committee: &CommitteeConfig,
) -> Result<(), TransitionError> {
    let expected_from = prev_committee.epoch_id;
    let expected_to = expected_from.saturating_add(1);

    // 1. Cross-binding on epochs.
    if transition.etc.payload.from_epoch != expected_from
        || transition.etc.payload.to_epoch != expected_to
        || transition.election_proof.from_epoch != expected_from
        || transition.election_proof.target_epoch != expected_to
    {
        return Err(TransitionError::EpochMismatch {
            etc_from: transition.etc.payload.from_epoch,
            etc_to: transition.etc.payload.to_epoch,
            proof_from: transition.election_proof.from_epoch,
            proof_to: transition.election_proof.target_epoch,
        });
    }

    // 2. Verify incoming committee legitimacy independently from scratch.
    verify_election_proof(&transition.election_proof, prev_committee, expected_to)?;

    // 3. Cross-binding on target committee hash (outgoing committee CANNOT substitute successors).
    if transition.etc.payload.to_committee_hash
        != transition.election_proof.result.committee_hash
    {
        return Err(TransitionError::CommitteeHashMismatch);
    }

    // 4. Verify outgoing committee quorum authorization.
    verify_epoch_transition_certificate(
        &transition.etc,
        &prev_committee.members,
        &transition.election_proof.result.elected_committee.members,
    )?;

    Ok(())
}
