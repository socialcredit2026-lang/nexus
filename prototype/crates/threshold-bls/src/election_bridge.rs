//! NEXUS v0.23 — Threshold BLS12-381 Beacon → Deterministic Committee Election Bridge.
//!
//! Connects the verified BLS12-381 beacon (`v0.20`–`v0.22`) directly to `admission::elect_committee`
//! using an explicit, domain-separated seed derivation function:
//!
//! ```text
//! S_e = H(NEXUS:BEACON_OUTPUT:v1 || canonical(BeaconContext) || sigma_e)
//! ```
//!
//! Guarantees that the outgoing committee can authorize the transition,
//! while the incoming committee is determined strictly by:
//!   1. sealed admission cutoff (`eligible_set_root`),
//!   2. unique BLS12-381 beacon signature (`verify_bls_certificate` pairing check),
//!   3. domain-separated seed derivation (`S_e`), and
//!   4. deterministic churn-bounded `elect_committee(E_e, S_e)`.

use crate::{verify_bls_certificate, BeaconContext, BlsError, BlsSignatureCertificate};
use admission::{elect_committee, eligible_set_root, CommitteeConfig, ElectionResult};
use bls12_381::G1Projective;
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, Digest, PublicKeyBytes};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const BEACON_ELECTION_SEED_DOMAIN: &str = "NEXUS:BEACON_OUTPUT:v1";

/// Explicit domain-separated derivation binding `S_e` to BOTH `BeaconContext` and `sigma_e`.
pub fn derive_election_seed_from_bls(
    context: &BeaconContext,
    sig_bytes: &[u8],
) -> Result<Digest, BlsError> {
    if sig_bytes.len() != 96 {
        return Err(BlsError::InvalidPoint);
    }
    let ctx_bytes = context.canonical_bytes()?;
    let payload = encode_canonical(&(ctx_bytes, sig_bytes.to_vec()))
        .map_err(|e| BlsError::Encoding(e.to_string()))?;
    Ok(domain_hash(BEACON_ELECTION_SEED_DOMAIN, &payload))
}

/// Complete, independently verifiable election proof powered by Threshold BLS12-381.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsElectionProof {
    pub prev_epoch: u64,
    pub target_epoch: u64,
    pub eligible_candidates: BTreeMap<String, PublicKeyBytes>,
    pub eligible_set_root: Digest,
    pub beacon_cert: BlsSignatureCertificate,
    pub derived_seed: Digest,
    pub election_result: ElectionResult,
}

/// Construct a `BlsElectionProof` from a finalized `BlsSignatureCertificate`.
pub fn build_bls_election_proof(
    prev_committee: &CommitteeConfig,
    eligible: &BTreeMap<String, PublicKeyBytes>,
    disqualified: &BTreeSet<String>,
    beacon_cert: BlsSignatureCertificate,
) -> Result<BlsElectionProof, BlsError> {
    let filtered: BTreeMap<String, PublicKeyBytes> = eligible
        .iter()
        .filter(|(id, _)| !disqualified.contains(*id))
        .map(|(id, pk)| (id.clone(), *pk))
        .collect();
    let e_root = eligible_set_root(prev_committee.epoch_id, &filtered)
        .map_err(|e| BlsError::Encoding(e.to_string()))?;
    if beacon_cert.context.message_hash != e_root {
        return Err(BlsError::BindingMismatch);
    }
    let seed = derive_election_seed_from_bls(&beacon_cert.context, &beacon_cert.signature_bytes)?;
    let election_result = elect_committee(prev_committee, eligible, disqualified, &seed)
        .map_err(|e| BlsError::Encoding(e.to_string()))?;
    Ok(BlsElectionProof {
        prev_epoch: prev_committee.epoch_id,
        target_epoch: prev_committee.epoch_id.saturating_add(1),
        eligible_candidates: eligible.clone(),
        eligible_set_root: e_root,
        beacon_cert,
        derived_seed: seed,
        election_result,
    })
}

/// Independently verify a `BlsElectionProof` offline (zero trust in leader or combiner!).
#[allow(clippy::too_many_arguments)]
pub fn verify_bls_election_proof(
    proof: &BlsElectionProof,
    prev_committee: &CommitteeConfig,
    expected_target_epoch: u64,
    expected_group_pk: &G1Projective,
    expected_committee_hash: &Digest,
    expected_dkg_session_id: &Digest,
    expected_threshold: usize,
    disqualified: &BTreeSet<String>,
) -> Result<(), BlsError> {
    if proof.prev_epoch != prev_committee.epoch_id
        || proof.target_epoch != expected_target_epoch
        || expected_target_epoch != prev_committee.epoch_id.saturating_add(1)
    {
        return Err(BlsError::BindingMismatch);
    }

    // Reject duplicate public keys across distinct candidate IDs.
    let mut seen_pks = BTreeSet::new();
    for pk in proof.eligible_candidates.values() {
        if !seen_pks.insert(*pk) {
            return Err(BlsError::BindingMismatch);
        }
    }

    // 1. Recompute sealed admission cutoff root `E_e`.
    let filtered: BTreeMap<String, PublicKeyBytes> = proof
        .eligible_candidates
        .iter()
        .filter(|(id, _)| !disqualified.contains(*id))
        .map(|(id, pk)| (id.clone(), *pk))
        .collect();
    let recomputed_root = eligible_set_root(proof.prev_epoch, &filtered)
        .map_err(|e| BlsError::Encoding(e.to_string()))?;
    if recomputed_root != proof.eligible_set_root
        || proof.beacon_cert.context.message_hash != recomputed_root
    {
        return Err(BlsError::BindingMismatch);
    }

    // 2. Verify BLS12-381 beacon certificate via real bilinear pairing.
    verify_bls_certificate(
        &proof.beacon_cert,
        expected_group_pk,
        proof.prev_epoch,
        expected_committee_hash,
        expected_dkg_session_id,
        expected_threshold,
    )?;

    // 3. Independently derive S_e = H(NEXUS:BEACON_OUTPUT:v1 || BeaconContext || sigma_e).
    let recomputed_seed = derive_election_seed_from_bls(
        &proof.beacon_cert.context,
        &proof.beacon_cert.signature_bytes,
    )?;
    if recomputed_seed != proof.derived_seed {
        return Err(BlsError::BindingMismatch);
    }

    // 4. Deterministically recompute committee election and verify exact match.
    let recomputed_result =
        elect_committee(prev_committee, &proof.eligible_candidates, disqualified, &recomputed_seed)
            .map_err(|e| BlsError::Encoding(e.to_string()))?;
    if recomputed_result != proof.election_result {
        return Err(BlsError::BindingMismatch);
    }
    Ok(())
}

/// Strict variant of [`verify_bls_election_proof`] that enforces an externally
/// trusted `expected_eligible_set_root` from finalized consensus state (fixes SEC-05).
#[allow(clippy::too_many_arguments)]
pub fn verify_bls_election_proof_with_root(
    proof: &BlsElectionProof,
    prev_committee: &CommitteeConfig,
    expected_target_epoch: u64,
    expected_eligible_set_root: &Digest,
    expected_group_pk: &G1Projective,
    expected_committee_hash: &Digest,
    expected_dkg_session_id: &Digest,
    expected_threshold: usize,
    disqualified: &BTreeSet<String>,
) -> Result<(), BlsError> {
    if proof.eligible_set_root != *expected_eligible_set_root
        || proof.beacon_cert.context.message_hash != *expected_eligible_set_root
    {
        return Err(BlsError::BindingMismatch);
    }
    verify_bls_election_proof(
        proof,
        prev_committee,
        expected_target_epoch,
        expected_group_pk,
        expected_committee_hash,
        expected_dkg_session_id,
        expected_threshold,
        disqualified,
    )
}
