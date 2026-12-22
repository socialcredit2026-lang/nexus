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
    #[error("encoding error: {0}")]
    Encoding(String),
}

/// Canonical epoch-bound beacon message (Round output signing target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconMessage {
    pub protocol_domain: String,
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub beacon_round: u64,
}

impl BeaconMessage {
    pub fn new(epoch_id: u64, committee_hash: Digest, beacon_round: u64) -> Self {
        Self {
            protocol_domain: DKG_PROTOCOL_DOMAIN.to_string(),
            epoch_id,
            committee_hash,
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
