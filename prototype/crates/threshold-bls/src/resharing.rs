//! NEXUS v0.22 — Proactive Resharing & `BlsShareRotationCertificate`.
//!
//! Rotates individual BLS12-381 shares using zero-constant-term degree-`(t-1)`
//! Feldman polynomials (`Delta_i(0) = 0`) so that:
//!   - `PK_old == PK_new` (group public key preserved)
//!   - `PK_{j,old} != PK_{j,new}` for EVERY validator `j` (all individual shares rotated)
//!   - Old shares are STRICTLY rejected once the new generation activates
//!   - Activation is atomic and idempotent (first verified rotation wins)

use crate::{encode_g1, eval_commitment_g1, eval_poly_scalar, BlsError, GroupPublicKeys};
use bls12_381::{G1Projective, Scalar};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const BLS_GROUP_PK_DOMAIN: &str = "NEXUS:BLS_GROUP_PK:v1";
pub const BLS_ROTATION_CERT_DOMAIN: &str = "NEXUS:BLS_SHARE_ROTATION:v1";
pub const BLS_COMMITMENTS_ROOT_DOMAIN: &str = "NEXUS:BLS_RESHARE_COMMITS:v1";
pub const BLS_QUAL_HASH_DOMAIN: &str = "NEXUS:BLS_RESHARE_QUAL:v1";

pub fn group_pk_hash(pk: &G1Projective) -> Digest {
    domain_hash(BLS_GROUP_PK_DOMAIN, &encode_g1(pk))
}

pub fn reshare_commitments_root(commits: &[(u64, Vec<[u8; 48]>)]) -> Result<Digest, BlsError> {
    let mut sorted: Vec<(u64, Vec<Vec<u8>>)> = commits
        .iter()
        .map(|(idx, cs)| (*idx, cs.iter().map(|c| c.to_vec()).collect()))
        .collect();
    sorted.sort_by_key(|(idx, _)| *idx);
    let bytes = encode_canonical(&sorted).map_err(|e| BlsError::Encoding(e.to_string()))?;
    Ok(domain_hash(BLS_COMMITMENTS_ROOT_DOMAIN, &bytes))
}

pub fn reshare_qual_hash(qual: &BTreeSet<u64>) -> Result<Digest, BlsError> {
    let bytes = encode_canonical(qual).map_err(|e| BlsError::Encoding(e.to_string()))?;
    Ok(domain_hash(BLS_QUAL_HASH_DOMAIN, &bytes))
}

/// Complete, canonical payload signed by a quorum of the authorized committee
/// to authorize rotating BLS12-381 shares from `old_share_generation` to
/// `new_share_generation = old_share_generation + 1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsShareRotationPayload {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub old_dkg_session_id: Digest,
    pub new_dkg_session_id: Digest,
    pub old_group_pk_hash: Digest,
    pub new_group_pk_hash: Digest,
    pub old_share_generation: u64,
    pub new_share_generation: u64,
    pub new_commitments_root: Digest,
    pub new_qual_hash: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsShareRotationVote {
    pub validator_id: String,
    pub payload: BlsShareRotationPayload,
    pub signature: Vec<u8>,
}

impl BlsShareRotationVote {
    pub fn sign(
        validator_id: impl Into<String>,
        payload: BlsShareRotationPayload,
        sk: &SigningKey,
    ) -> Result<Self, BlsError> {
        let bytes = encode_canonical(&payload).map_err(|e| BlsError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, BLS_ROTATION_CERT_DOMAIN, &bytes).to_vec();
        Ok(Self {
            validator_id: validator_id.into(),
            payload,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsShareRotationCertificate {
    pub payload: BlsShareRotationPayload,
    pub quorum_threshold: usize,
    pub votes: Vec<BlsShareRotationVote>,
}

/// Verify a `BlsShareRotationCertificate` independently against the trusted committee keys.
pub fn verify_share_rotation_certificate(
    cert: &BlsShareRotationCertificate,
    expected_epoch: u64,
    expected_committee_hash: &Digest,
    expected_old_session_id: &Digest,
    expected_old_generation: u64,
    expected_group_pk: &G1Projective,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), BlsError> {
    let p = &cert.payload;
    if p.epoch_id != expected_epoch
        || p.committee_hash != *expected_committee_hash
        || p.old_dkg_session_id != *expected_old_session_id
        || p.old_dkg_session_id == p.new_dkg_session_id
        || p.old_share_generation != expected_old_generation
        || p.new_share_generation != expected_old_generation.saturating_add(1)
    {
        return Err(BlsError::BindingMismatch);
    }
    let exp_pk_hash = group_pk_hash(expected_group_pk);
    if p.old_group_pk_hash != exp_pk_hash || p.new_group_pk_hash != exp_pk_hash {
        return Err(BlsError::BindingMismatch);
    }

    let bytes = encode_canonical(p).map_err(|e| BlsError::Encoding(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for v in &cert.votes {
        if v.payload != *p {
            return Err(BlsError::BindingMismatch);
        }
        if !seen.insert(v.validator_id.clone()) {
            return Err(BlsError::DuplicateShareIndex(0));
        }
        let Some(pk) = committee_keys.get(&v.validator_id) else {
            return Err(BlsError::InvalidSignature);
        };
        let sig: SignatureBytes = v
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| BlsError::InvalidSignature)?;
        verify_domain(pk, BLS_ROTATION_CERT_DOMAIN, &bytes, &sig)
            .map_err(|_| BlsError::InvalidSignature)?;
    }
    if seen.len() < cert.quorum_threshold {
        return Err(BlsError::InsufficientThreshold {
            got: seen.len(),
            needed: cert.quorum_threshold,
        });
    }
    Ok(())
}

/// Deal a zero-constant-term resharing polynomial (`coeffs[0] == 0`) for proactive refresh.
pub fn deal_zero_constant_reshare(
    dealer_index: u64,
    random_tail: &[Scalar],
    n: usize,
) -> (Vec<G1Projective>, BTreeMap<u64, Scalar>) {
    let mut coeffs = Vec::with_capacity(1 + random_tail.len());
    coeffs.push(Scalar::from(0u64));
    coeffs.extend_from_slice(random_tail);
    let commits: Vec<G1Projective> = coeffs
        .iter()
        .map(|c| G1Projective::generator() * c)
        .collect();
    let mut deltas = BTreeMap::new();
    for j in 1..=(n as u64) {
        deltas.insert(j, eval_poly_scalar(&coeffs, Scalar::from(j)));
    }
    let _ = dealer_index;
    (commits, deltas)
}

/// Apply verified zero-constant-term resharing commitments to a `GroupPublicKeys`:
///   - Enforces `C_{i,0} == identity` (preserves `PK_old == PK_new`)
///   - Enforces `PK_{j,new} != PK_{j,old}` for every validator `j`
/// Returns the new generation's `GroupPublicKeys` and the canonical `commitments_root`.
pub fn apply_resharing_commitments(
    old_group: &GroupPublicKeys,
    all_indices: &[u64],
    dealer_commits: &[(u64, Vec<G1Projective>)],
) -> Result<(GroupPublicKeys, Digest), BlsError> {
    let mut combined_delta = vec![G1Projective::identity(); old_group.threshold];
    let mut compressed_commits = Vec::with_capacity(dealer_commits.len());
    let mut seen_dealers = BTreeSet::new();
    for (idx, cvec) in dealer_commits {
        // SEC-03 fix: reject duplicate dealer_index and unknown dealers outside QUAL.
        if !old_group.qual_indices.contains(idx) {
            return Err(BlsError::UnknownShareIndex(*idx));
        }
        if !seen_dealers.insert(*idx) {
            return Err(BlsError::DuplicateShareIndex(*idx));
        }
        if cvec.len() != old_group.threshold {
            return Err(BlsError::InvalidCommitmentDegree {
                got: cvec.len(),
                expected: old_group.threshold,
            });
        }
        // Must have zero constant term so PK_old == PK_new!
        if cvec[0] != G1Projective::identity() {
            return Err(BlsError::BindingMismatch);
        }
        for (k, ck) in cvec.iter().enumerate() {
            combined_delta[k] += ck;
        }
        compressed_commits.push((*idx, cvec.iter().map(encode_g1).collect()));
    }
    // SEC-03 fix: require at least `threshold` distinct qualified dealers for resharing.
    if seen_dealers.len() < old_group.threshold {
        return Err(BlsError::InsufficientThreshold {
            got: seen_dealers.len(),
            needed: old_group.threshold,
        });
    }

    let mut new_pk_shares = BTreeMap::new();
    for &j in all_indices {
        let delta_j = eval_commitment_g1(&combined_delta, Scalar::from(j));
        let new_pk_j = old_group.pk_shares[&j] + delta_j;
        if new_pk_j == old_group.pk_shares[&j] {
            return Err(BlsError::BindingMismatch);
        }
        new_pk_shares.insert(j, new_pk_j);
    }

    let new_group = GroupPublicKeys {
        epoch_id: old_group.epoch_id,
        committee_hash: old_group.committee_hash,
        threshold: old_group.threshold,
        qual_indices: old_group.qual_indices.clone(),
        group_pk: old_group.group_pk, // mathematically preserved since delta[0] == identity
        pk_shares: new_pk_shares,
    };
    let root = reshare_commitments_root(&compressed_commits)?;
    Ok((new_group, root))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationOutcome {
    Rotated,
    AlreadyApplied,
}

/// Atomic state wrapper representing one validator's active share generation.
#[derive(Debug, Clone)]
pub struct VersionedBlsState {
    pub share_generation: u64,
    pub dkg_session_id: Digest,
    pub group: GroupPublicKeys,
    pub secret_share: Scalar,
    pub applied_cert: Option<BlsShareRotationCertificate>,
}

impl VersionedBlsState {
    /// Atomically activate a verified resharing rotation.
    /// Guarantees either old generation or new generation is active, NEVER a mixed state.
    pub fn apply_rotation_atomic(
        &mut self,
        cert: &BlsShareRotationCertificate,
        new_group: GroupPublicKeys,
        new_secret_share: Scalar,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<RotationOutcome, BlsError> {
        // Idempotent replay check against already-applied certificate.
        if let Some(ref applied) = self.applied_cert {
            if applied.payload == cert.payload {
                return Ok(RotationOutcome::AlreadyApplied);
            }
        }
        verify_share_rotation_certificate(
            cert,
            self.group.epoch_id,
            &self.group.committee_hash,
            &self.dkg_session_id,
            self.share_generation,
            &self.group.group_pk,
            committee_keys,
        )?;
        // Verify PK_old == PK_new and PK_{j,new} != PK_{j,old} independently!
        if new_group.group_pk != self.group.group_pk {
            return Err(BlsError::BindingMismatch);
        }
        for (j, old_pk) in &self.group.pk_shares {
            if new_group.pk_shares.get(j) == Some(old_pk) {
                return Err(BlsError::BindingMismatch);
            }
        }
        // Atomic swap with best-effort volatile erasure of old share (SEC-07 mitigation).
        let old_share_ptr: *mut Scalar = &mut self.secret_share;
        unsafe {
            core::ptr::write_volatile(old_share_ptr, Scalar::from(0u64));
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.share_generation = cert.payload.new_share_generation;
        self.dkg_session_id = cert.payload.new_dkg_session_id;
        self.group = new_group;
        self.secret_share = new_secret_share;
        self.applied_cert = Some(cert.clone());
        Ok(RotationOutcome::Rotated)
    }

    /// Strict variant of [`Self::apply_rotation_atomic`] that additionally verifies
    /// `new_secret_share * G1 == new_group.pk_shares[&my_index]` before overwriting
    /// and zeroizing the old share (fixes SEC-07).
    pub fn apply_rotation_atomic_checked(
        &mut self,
        my_index: u64,
        cert: &BlsShareRotationCertificate,
        new_group: GroupPublicKeys,
        new_secret_share: Scalar,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<RotationOutcome, BlsError> {
        let Some(expected_pk_j) = new_group.pk_shares.get(&my_index) else {
            return Err(BlsError::UnknownShareIndex(my_index));
        };
        if G1Projective::generator() * new_secret_share != *expected_pk_j {
            return Err(BlsError::InvalidFeldmanShare {
                share_index: my_index,
            });
        }
        self.apply_rotation_atomic(cert, new_group, new_secret_share, committee_keys)
    }
}
