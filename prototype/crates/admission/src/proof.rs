//! Reconstructable `ElectionProof` carrying full input material so any independent
//! validator can recompute and verify the committee selection without trusting a boolean flag.

use crate::committee::CommitteeConfig;
use crate::election::{
    derive_epoch_seed, elect_committee, ElectionError, ElectionResult, SeedCommit, SeedOutcome,
    SeedReveal,
};
use crate::evidence::{EquivocationEvidence, EvidenceError};
use crypto::{Digest, PublicKeyBytes};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("election error: {0}")]
    Election(#[from] ElectionError),
    #[error("equivocation evidence error: {0}")]
    Evidence(#[from] EvidenceError),
    #[error("target epoch mismatch: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },
    #[error("eligible_set_root mismatch")]
    EligibleRootMismatch,
    #[error("final_seed mismatch")]
    SeedMismatch,
    #[error("elected committee hash mismatch")]
    CommitteeHashMismatch,
    #[error("churn bound exceeded: replaced {replaced}, max {max_churn}")]
    ChurnExceeded { replaced: usize, max_churn: usize },
    #[error("duplicate public key across distinct validator IDs in eligible set")]
    DuplicatePublicKey,
    #[error("election result metadata mismatch (replaced_seats)")]
    ResultMetadataMismatch,
}

/// Complete, independently verifiable election proof for `prev_committee.epoch_id -> target_epoch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionProof {
    pub from_epoch: u64,
    pub target_epoch: u64,
    pub prev_epoch_seed: Digest,
    pub eligible_candidates: BTreeMap<String, PublicKeyBytes>,
    pub disqualifications: Vec<EquivocationEvidence>,
    pub seed_commits: Vec<SeedCommit>,
    pub seed_reveals: Vec<SeedReveal>,
    pub seed_outcome: SeedOutcome,
    pub result: ElectionResult,
}

/// Independently reconstruct `eligible_set_root`, `final_seed`, disqualification set,
/// and `elected_committee` from scratch and assert exact equality with `proof`.
pub fn verify_election_proof(
    proof: &ElectionProof,
    prev_committee: &CommitteeConfig,
    expected_target_epoch: u64,
) -> Result<(), ProofError> {
    if proof.from_epoch != prev_committee.epoch_id
        || proof.target_epoch != expected_target_epoch
        || expected_target_epoch != prev_committee.epoch_id.saturating_add(1)
    {
        return Err(ProofError::EpochMismatch {
            expected: prev_committee.epoch_id.saturating_add(1),
            got: proof.target_epoch,
        });
    }

    // Reject equivalent identities (two distinct validator IDs sharing one public key).
    let mut seen_pks = BTreeSet::new();
    for pk in proof.eligible_candidates.values() {
        if !seen_pks.insert(*pk) {
            return Err(ProofError::DuplicatePublicKey);
        }
    }

    let mut disqualified = BTreeSet::new();
    for ev in &proof.disqualifications {
        ev.verify(&prev_committee.members)?;
        disqualified.insert(ev.offender_id.clone());
    }

    let filtered: BTreeMap<String, PublicKeyBytes> = proof
        .eligible_candidates
        .iter()
        .filter(|(id, _)| !disqualified.contains(*id))
        .map(|(id, pk)| (id.clone(), *pk))
        .collect();
    let recomputed_root = crate::election::eligible_set_root(proof.from_epoch, &filtered)?;
    if recomputed_root != proof.result.eligible_set_root {
        return Err(ProofError::EligibleRootMismatch);
    }

    let recomputed_seed = derive_epoch_seed(
        proof.from_epoch,
        &recomputed_root,
        &proof.prev_epoch_seed,
        &prev_committee.members,
        &proof.seed_commits,
        &proof.seed_reveals,
    )?;
    if recomputed_seed != proof.seed_outcome || recomputed_seed.final_seed != proof.result.final_seed
    {
        return Err(ProofError::SeedMismatch);
    }

    let recomputed_result = elect_committee(
        prev_committee,
        &proof.eligible_candidates,
        &disqualified,
        &recomputed_seed.final_seed,
    )?;
    if recomputed_result.replaced_seats > prev_committee.max_churn {
        return Err(ProofError::ChurnExceeded {
            replaced: recomputed_result.replaced_seats,
            max_churn: prev_committee.max_churn,
        });
    }
    if recomputed_result.committee_hash != proof.result.committee_hash
        || recomputed_result.elected_committee != proof.result.elected_committee
    {
        return Err(ProofError::CommitteeHashMismatch);
    }
    if recomputed_result.replaced_seats != proof.result.replaced_seats {
        return Err(ProofError::ResultMetadataMismatch);
    }

    Ok(())
}
