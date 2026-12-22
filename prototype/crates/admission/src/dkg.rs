//! NEXUS v0.17 — Executable Dealerless DKG & Epoch-Bound Beacon Protocol.
//!
//! Zero central dealer: each participant `i` samples its own private degree-`(t-1)`
//! polynomial `f_i(x)` over `F_p` (`p = 2^127 - 1`), publishes domain-separated
//! share commitments (Round 1), distributes shares `s_{i->j} = f_i(j)` (Round 2),
//! verifies incoming shares independently and raises signed `DkgComplaint`s on
//! bad shares (Round 3), finalizes `QUAL`, and aggregates `S_j = sum_{i in QUAL} f_i(j)`.
//!
//! Strict fail-closed policy:
//!   If fewer than `t` valid epoch-bound beacon shares arrive, `combine_epoch_beacon`
//!   returns `Err(DkgError::InsufficientThreshold)` — **NO participant-controlled fallback**.
//!
//! Production target: replace `F_{2^127-1}` hash commitments with Feldman/Pedersen
//! curve commitments over BLS12-381 threshold BLS over QUIC.

use crate::beacon::{fp_add, lagrange_interpolate_zero, poly_eval, FIELD_PRIME};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const DKG_PROTOCOL_DOMAIN: &str = "NEXUS:DKG_BEACON:v1";
pub const DKG_SHARE_COMMIT_DOMAIN: &str = "NEXUS:DKG_SHARE_COMMIT:v1";
pub const DKG_ROUND1_DOMAIN: &str = "NEXUS:DKG_ROUND1:v1";
pub const DKG_COMPLAINT_DOMAIN: &str = "NEXUS:DKG_COMPLAINT:v1";
pub const DKG_BEACON_SHARE_DOMAIN: &str = "NEXUS:DKG_BEACON_SHARE:v1";
pub const DKG_BEACON_OUT_DOMAIN: &str = "NEXUS:DKG_BEACON_OUT:v1";
pub const DKG_COMMITMENTS_ROOT_DOMAIN: &str = "NEXUS:DKG_COMMITMENTS_ROOT:v1";
pub const DKG_COMPLAINTS_ROOT_DOMAIN: &str = "NEXUS:DKG_COMPLAINTS_ROOT:v1";
pub const DKG_QUAL_HASH_DOMAIN: &str = "NEXUS:DKG_QUAL_HASH:v1";
pub const DKG_QUAL_CERT_DOMAIN: &str = "NEXUS:DKG_QUAL_CERT:v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DkgError {
    #[error("insufficient threshold: got {got}, need {needed} (NO fallback permitted)")]
    InsufficientThreshold { got: usize, needed: usize },
    #[error("epoch or committee_hash binding mismatch")]
    BindingMismatch,
    #[error("unknown participant: {0}")]
    UnknownParticipant(String),
    #[error("duplicate message from participant: {0}")]
    DuplicateMessage(String),
    #[error("invalid signature from participant: {0}")]
    InvalidSignature(String),
    #[error("share commitment mismatch from {accused} for recipient index {share_index}")]
    ShareCommitmentMismatch {
        accused: String,
        share_index: u64,
    },
    #[error("quorum not reached for DKG QUAL certificate: got {got}, need {needed}")]
    InsufficientQualQuorum { got: usize, needed: usize },
    #[error("encoding error: {0}")]
    Encoding(String),
}

/// Canonical epoch-bound beacon message (Round output signing target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconMessage {
    pub protocol_domain: String,
    pub epoch_id: u64,
    pub committee_hash: Digest,
    /// Optional finalized `dkg_session_id` separating DKG key setup from beacon rounds.
    #[serde(default)]
    pub dkg_session_id: Option<Digest>,
    pub beacon_round: u64,
}

impl BeaconMessage {
    pub fn new(epoch_id: u64, committee_hash: Digest, beacon_round: u64) -> Self {
        Self {
            protocol_domain: DKG_PROTOCOL_DOMAIN.to_string(),
            epoch_id,
            committee_hash,
            dkg_session_id: None,
            beacon_round,
        }
    }

    pub fn for_session(
        epoch_id: u64,
        committee_hash: Digest,
        dkg_session_id: Digest,
        beacon_round: u64,
    ) -> Self {
        Self {
            protocol_domain: DKG_PROTOCOL_DOMAIN.to_string(),
            epoch_id,
            committee_hash,
            dkg_session_id: Some(dkg_session_id),
            beacon_round,
        }
    }
}

/// Per-share domain-separated commitment binding `(epoch, committee_hash, dealer, to_index, value)`.
pub fn commit_dkg_share(
    epoch_id: u64,
    committee_hash: &Digest,
    dealer_id: &str,
    share_index: u64,
    share_value: u128,
) -> Result<Digest, DkgError> {
    let bytes = encode_canonical(&(epoch_id, committee_hash, dealer_id, share_index, share_value))
        .map_err(|e| DkgError::Encoding(e.to_string()))?;
    Ok(domain_hash(DKG_SHARE_COMMIT_DOMAIN, &bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgCommitmentPayload {
    pub protocol_domain: String,
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub participant_id: String,
    pub share_commitments: BTreeMap<u64, Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgCommitment {
    pub payload: DkgCommitmentPayload,
    pub signature: Vec<u8>,
}

impl DkgCommitment {
    pub fn verify(
        &self,
        expected_epoch: u64,
        expected_committee_hash: &Digest,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), DkgError> {
        let p = &self.payload;
        if p.protocol_domain != DKG_PROTOCOL_DOMAIN
            || p.epoch_id != expected_epoch
            || &p.committee_hash != expected_committee_hash
        {
            return Err(DkgError::BindingMismatch);
        }
        let Some(pk) = committee_keys.get(&p.participant_id) else {
            return Err(DkgError::UnknownParticipant(p.participant_id.clone()));
        };
        let bytes = encode_canonical(p).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| DkgError::InvalidSignature(p.participant_id.clone()))?;
        verify_domain(pk, DKG_ROUND1_DOMAIN, &bytes, &sig)
            .map_err(|_| DkgError::InvalidSignature(p.participant_id.clone()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgShare {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dealer_id: String,
    pub share_index: u64,
    pub share_value: u128,
}

impl DkgShare {
    pub fn verify_against(&self, commit: &DkgCommitment) -> Result<(), DkgError> {
        if self.epoch_id != commit.payload.epoch_id
            || self.committee_hash != commit.payload.committee_hash
            || self.dealer_id != commit.payload.participant_id
        {
            return Err(DkgError::BindingMismatch);
        }
        let Some(expected) = commit.payload.share_commitments.get(&self.share_index) else {
            return Err(DkgError::ShareCommitmentMismatch {
                accused: self.dealer_id.clone(),
                share_index: self.share_index,
            });
        };
        let recomputed = commit_dkg_share(
            self.epoch_id,
            &self.committee_hash,
            &self.dealer_id,
            self.share_index,
            self.share_value,
        )?;
        if recomputed != *expected {
            return Err(DkgError::ShareCommitmentMismatch {
                accused: self.dealer_id.clone(),
                share_index: self.share_index,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgComplaintPayload {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub complainant_id: String,
    pub accused_id: String,
    pub share_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgComplaint {
    pub payload: DkgComplaintPayload,
    pub signature: Vec<u8>,
}

impl DkgComplaint {
    pub fn sign(
        epoch_id: u64,
        committee_hash: Digest,
        complainant_id: impl Into<String>,
        accused_id: impl Into<String>,
        share_index: u64,
        sk: &SigningKey,
    ) -> Result<Self, DkgError> {
        let payload = DkgComplaintPayload {
            epoch_id,
            committee_hash,
            complainant_id: complainant_id.into(),
            accused_id: accused_id.into(),
            share_index,
        };
        let bytes = encode_canonical(&payload).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, DKG_COMPLAINT_DOMAIN, &bytes).to_vec();
        Ok(Self { payload, signature })
    }

    pub fn verify(
        &self,
        expected_epoch: u64,
        expected_committee_hash: &Digest,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), DkgError> {
        let p = &self.payload;
        if p.epoch_id != expected_epoch || &p.committee_hash != expected_committee_hash {
            return Err(DkgError::BindingMismatch);
        }
        let Some(pk) = committee_keys.get(&p.complainant_id) else {
            return Err(DkgError::UnknownParticipant(p.complainant_id.clone()));
        };
        let bytes = encode_canonical(p).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| DkgError::InvalidSignature(p.complainant_id.clone()))?;
        verify_domain(pk, DKG_COMPLAINT_DOMAIN, &bytes, &sig)
            .map_err(|_| DkgError::InvalidSignature(p.complainant_id.clone()))
    }
}

/// Produce one participant's Round-1 commitment and Round-2 shares from its private polynomial.
pub fn dkg_deal_participant(
    epoch_id: u64,
    committee_hash: Digest,
    participant_id: &str,
    sk: &SigningKey,
    poly_coeffs: &[u128],
    n: usize,
) -> Result<(DkgCommitment, Vec<DkgShare>), DkgError> {
    let mut share_commitments = BTreeMap::new();
    let mut shares = Vec::with_capacity(n);
    for idx in 1..=(n as u64) {
        let val = poly_eval(poly_coeffs, idx as u128);
        let c = commit_dkg_share(epoch_id, &committee_hash, participant_id, idx, val)?;
        share_commitments.insert(idx, c);
        shares.push(DkgShare {
            epoch_id,
            committee_hash,
            dealer_id: participant_id.to_string(),
            share_index: idx,
            share_value: val,
        });
    }
    let payload = DkgCommitmentPayload {
        protocol_domain: DKG_PROTOCOL_DOMAIN.to_string(),
        epoch_id,
        committee_hash,
        participant_id: participant_id.to_string(),
        share_commitments,
    };
    let bytes = encode_canonical(&payload).map_err(|e| DkgError::Encoding(e.to_string()))?;
    let signature = sign_domain(sk, DKG_ROUND1_DOMAIN, &bytes).to_vec();
    Ok((DkgCommitment { payload, signature }, shares))
}

/// Aggregate a participant's long-lived epoch share `S_j = sum_{i in QUAL} f_i(j) mod p`.
pub fn dkg_aggregate_share(qual: &BTreeSet<String>, incoming: &[DkgShare]) -> u128 {
    let mut acc = 0u128;
    for s in incoming {
        if qual.contains(&s.dealer_id) {
            acc = fp_add(acc, s.share_value % FIELD_PRIME);
        }
    }
    acc
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochBeaconSharePayload {
    pub message: BeaconMessage,
    pub participant_id: String,
    pub share_index: u64,
    pub share_value: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochBeaconShare {
    pub payload: EpochBeaconSharePayload,
    pub signature: Vec<u8>,
}

impl EpochBeaconShare {
    pub fn sign(
        message: BeaconMessage,
        participant_id: impl Into<String>,
        share_index: u64,
        share_value: u128,
        sk: &SigningKey,
    ) -> Result<Self, DkgError> {
        let payload = EpochBeaconSharePayload {
            message,
            participant_id: participant_id.into(),
            share_index,
            share_value,
        };
        let bytes = encode_canonical(&payload).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, DKG_BEACON_SHARE_DOMAIN, &bytes).to_vec();
        Ok(Self { payload, signature })
    }
}

/// Combine `>= threshold` verified, epoch-bound beacon shares into ONE unique output.
///
/// **NO FALLBACK:** if fewer than `threshold` valid shares are present, returns
/// `Err(DkgError::InsufficientThreshold)` so the election halts cleanly instead
/// of reintroducing withholding bias.
pub fn combine_epoch_beacon(
    expected_msg: &BeaconMessage,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    qual: &BTreeSet<String>,
    threshold: usize,
    shares: &[EpochBeaconShare],
) -> Result<(Digest, u128), DkgError> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_idx = BTreeSet::new();
    let mut points: Vec<(u128, u128)> = Vec::new();

    for share in shares {
        let p = &share.payload;
        if &p.message != expected_msg {
            return Err(DkgError::BindingMismatch);
        }
        if !qual.contains(&p.participant_id) {
            return Err(DkgError::UnknownParticipant(p.participant_id.clone()));
        }
        if !seen_ids.insert(p.participant_id.clone()) {
            return Err(DkgError::DuplicateMessage(p.participant_id.clone()));
        }
        if p.share_index == 0 || !seen_idx.insert(p.share_index) {
            return Err(DkgError::InvalidSignature("invalid share_index".into()));
        }
        let Some(pk) = committee_keys.get(&p.participant_id) else {
            return Err(DkgError::UnknownParticipant(p.participant_id.clone()));
        };
        let bytes = encode_canonical(p).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = share
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| DkgError::InvalidSignature(p.participant_id.clone()))?;
        verify_domain(pk, DKG_BEACON_SHARE_DOMAIN, &bytes, &sig)
            .map_err(|_| DkgError::InvalidSignature(p.participant_id.clone()))?;
        points.push((p.share_index as u128, p.share_value % FIELD_PRIME));
    }

    if points.len() < threshold {
        return Err(DkgError::InsufficientThreshold {
            got: points.len(),
            needed: threshold,
        });
    }

    points.sort_by_key(|&(x, _)| x);
    let combined_secret = lagrange_interpolate_zero(&points[..threshold]);
    let out_bytes = encode_canonical(&(expected_msg, combined_secret))
        .map_err(|e| DkgError::Encoding(e.to_string()))?;
    Ok((domain_hash(DKG_BEACON_OUT_DOMAIN, &out_bytes), combined_secret))
}

// ---------------------------------------------------------------------------
// NEXUS v0.18 — Order-Independent Session Agreement (`QUAL_i == QUAL_j`)
// ---------------------------------------------------------------------------

/// Order-independent canonical root over verified Round-1 commitments.
pub fn compute_commitments_root(commits: &[DkgCommitment]) -> Result<Digest, DkgError> {
    let mut sorted: BTreeMap<&str, &BTreeMap<u64, Digest>> = BTreeMap::new();
    for c in commits {
        sorted.insert(c.payload.participant_id.as_str(), &c.payload.share_commitments);
    }
    let bytes = encode_canonical(&sorted).map_err(|e| DkgError::Encoding(e.to_string()))?;
    Ok(domain_hash(DKG_COMMITMENTS_ROOT_DOMAIN, &bytes))
}

/// Order-independent canonical root over verified Round-3 complaints.
pub fn compute_complaints_root(complaints: &[DkgComplaint]) -> Result<Digest, DkgError> {
    let mut set: BTreeSet<(String, String, u64)> = BTreeSet::new();
    for c in complaints {
        set.insert((
            c.payload.complainant_id.clone(),
            c.payload.accused_id.clone(),
            c.payload.share_index,
        ));
    }
    let bytes = encode_canonical(&set).map_err(|e| DkgError::Encoding(e.to_string()))?;
    Ok(domain_hash(DKG_COMPLAINTS_ROOT_DOMAIN, &bytes))
}

/// Canonical digest binding the exact sorted `QUAL` membership.
pub fn compute_qual_hash(qual: &BTreeSet<String>) -> Result<Digest, DkgError> {
    let bytes = encode_canonical(qual).map_err(|e| DkgError::Encoding(e.to_string()))?;
    Ok(domain_hash(DKG_QUAL_HASH_DOMAIN, &bytes))
}

/// Finalized, order-independent DKG session result (strictly distinct from beacon rounds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgSessionResult {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dkg_session_id: Digest,
    pub commitments_root: Digest,
    pub complaints_root: Digest,
    pub qual_set: BTreeSet<String>,
    pub qual_hash: Digest,
}

/// Deterministically resolve verified commitments & complaints into an
/// order-independent `DkgSessionResult`. Fails closed if `|QUAL| < threshold`.
pub fn derive_dkg_qual_result(
    epoch_id: u64,
    committee_hash: Digest,
    dkg_session_id: Digest,
    threshold: usize,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    commits: &[DkgCommitment],
    complaints: &[DkgComplaint],
) -> Result<DkgSessionResult, DkgError> {
    let mut committed: BTreeMap<String, &DkgCommitment> = BTreeMap::new();
    for c in commits {
        c.verify(epoch_id, &committee_hash, committee_keys)?;
        if committed
            .insert(c.payload.participant_id.clone(), c)
            .is_some()
        {
            return Err(DkgError::DuplicateMessage(c.payload.participant_id.clone()));
        }
    }

    let mut verified_complaints: Vec<DkgComplaint> = Vec::new();
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for comp in complaints {
        comp.verify(epoch_id, &committee_hash, committee_keys)?;
        excluded.insert(comp.payload.accused_id.clone());
        verified_complaints.push(comp.clone());
    }

    let qual_set: BTreeSet<String> = committed
        .keys()
        .filter(|id| !excluded.contains(*id))
        .cloned()
        .collect();
    if qual_set.len() < threshold {
        return Err(DkgError::InsufficientThreshold {
            got: qual_set.len(),
            needed: threshold,
        });
    }

    let dedup_commits: Vec<DkgCommitment> = committed.values().map(|c| (*c).clone()).collect();
    let commitments_root = compute_commitments_root(&dedup_commits)?;
    let complaints_root = compute_complaints_root(&verified_complaints)?;
    let qual_hash = compute_qual_hash(&qual_set)?;

    Ok(DkgSessionResult {
        epoch_id,
        committee_hash,
        dkg_session_id,
        commitments_root,
        complaints_root,
        qual_set,
        qual_hash,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgQualVote {
    pub validator_id: String,
    pub result: DkgSessionResult,
    pub signature: Vec<u8>,
}

impl DkgQualVote {
    pub fn sign(
        validator_id: impl Into<String>,
        result: DkgSessionResult,
        sk: &SigningKey,
    ) -> Result<Self, DkgError> {
        let bytes = encode_canonical(&result).map_err(|e| DkgError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, DKG_QUAL_CERT_DOMAIN, &bytes).to_vec();
        Ok(Self {
            validator_id: validator_id.into(),
            result,
            signature,
        })
    }
}

/// Quorum-signed certificate guaranteeing `QUAL_i == QUAL_j` across all honest nodes
/// completing the same DKG session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgQualCertificate {
    pub result: DkgSessionResult,
    pub quorum_threshold: usize,
    pub votes: Vec<DkgQualVote>,
}

pub fn verify_dkg_qual_certificate(
    cert: &DkgQualCertificate,
    expected_epoch: u64,
    expected_committee_hash: &Digest,
    expected_session_id: &Digest,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), DkgError> {
    let r = &cert.result;
    if r.epoch_id != expected_epoch
        || &r.committee_hash != expected_committee_hash
        || &r.dkg_session_id != expected_session_id
    {
        return Err(DkgError::BindingMismatch);
    }
    if compute_qual_hash(&r.qual_set)? != r.qual_hash {
        return Err(DkgError::BindingMismatch);
    }
    let bytes = encode_canonical(r).map_err(|e| DkgError::Encoding(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for v in &cert.votes {
        if v.result != *r {
            return Err(DkgError::BindingMismatch);
        }
        if !seen.insert(v.validator_id.clone()) {
            return Err(DkgError::DuplicateMessage(v.validator_id.clone()));
        }
        let Some(pk) = committee_keys.get(&v.validator_id) else {
            return Err(DkgError::UnknownParticipant(v.validator_id.clone()));
        };
        let sig: SignatureBytes = v
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| DkgError::InvalidSignature(v.validator_id.clone()))?;
        verify_domain(pk, DKG_QUAL_CERT_DOMAIN, &bytes, &sig)
            .map_err(|_| DkgError::InvalidSignature(v.validator_id.clone()))?;
    }
    if seen.len() < cert.quorum_threshold {
        return Err(DkgError::InsufficientQualQuorum {
            got: seen.len(),
            needed: cert.quorum_threshold,
        });
    }
    Ok(())
}

/// Strictly decoupled beacon round evaluation: consumes a finalized `DkgQualCertificate`
/// and enforces `dkg_session_id`, `epoch_id`, `committee_hash`, and `QUAL` membership.
pub fn combine_beacon_for_certified_session(
    cert: &DkgQualCertificate,
    expected_msg: &BeaconMessage,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    shares: &[EpochBeaconShare],
) -> Result<(Digest, u128), DkgError> {
    if expected_msg.dkg_session_id != Some(cert.result.dkg_session_id) {
        return Err(DkgError::BindingMismatch);
    }
    verify_dkg_qual_certificate(
        cert,
        expected_msg.epoch_id,
        &expected_msg.committee_hash,
        &cert.result.dkg_session_id,
        committee_keys,
    )?;
    combine_epoch_beacon(
        expected_msg,
        committee_keys,
        &cert.result.qual_set,
        cert.quorum_threshold,
        shares,
    )
}
