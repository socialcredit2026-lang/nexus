//! Mechanism-neutral `AdmissionVerifier` trait and Phase A distributed governance adapter.
//!
//! IMPORTANT: Phase A (`GovernanceQuorumVerifier`) explicitly shifts Sybil resistance
//! onto multi-party governance honesty. It MUST remain strictly separated from
//! consensus election authority and replaceable in Phase B without changing consensus.

use crate::candidate::CandidateRegistration;
use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const GOV_APPROVAL_DOMAIN: &str = "NEXUS:GOV_ADMIT:v1";

#[derive(Debug, Error)]
pub enum AdmissionError {
    #[error("candidate verification failed: {0}")]
    InvalidCandidate(String),
    #[error("insufficient governance approvals: got {got}, need {needed}")]
    InsufficientApprovals { got: usize, needed: usize },
    #[error("unknown governance signer: {0}")]
    UnknownGovernanceSigner(String),
    #[error("duplicate governance approval from: {0}")]
    DuplicateGovernanceApproval(String),
    #[error("governance approval signature invalid for: {0}")]
    InvalidApprovalSignature(String),
    #[error("governance approval payload mismatch")]
    PayloadMismatch,
    #[error("invalid governance threshold {threshold} for {size} signers")]
    InvalidThreshold { threshold: usize, size: usize },
    #[error("encoding error: {0}")]
    Encoding(String),
}

/// Abstract, replaceable verifier deciding whether a candidate is eligible for `target_epoch`.
pub trait AdmissionVerifier {
    type Proof;

    fn verify_admission(
        &self,
        candidate: &CandidateRegistration,
        target_epoch: u64,
        proof: &Self::Proof,
    ) -> Result<(), AdmissionError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceApprovalPayload {
    pub target_epoch: u64,
    pub candidate_id: String,
    pub candidate_public_key: PublicKeyBytes,
    pub candidate_proof_hash: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceApproval {
    pub signer_id: String,
    pub payload: GovernanceApprovalPayload,
    pub signature: Vec<u8>,
}

impl GovernanceApproval {
    pub fn sign(
        signer_id: impl Into<String>,
        payload: GovernanceApprovalPayload,
        sk: &SigningKey,
    ) -> Result<Self, AdmissionError> {
        let bytes =
            encode_canonical(&payload).map_err(|e| AdmissionError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(sk, GOV_APPROVAL_DOMAIN, &bytes);
        Ok(Self {
            signer_id: signer_id.into(),
            payload,
            signature: sig.to_vec(),
        })
    }
}

/// Phase A adapter: multi-party distributed governance quorum (`threshold > 1`).
/// No single governance signer can admit a candidate unilaterally.
#[derive(Debug, Clone)]
pub struct GovernanceQuorumVerifier {
    pub signers: BTreeMap<String, PublicKeyBytes>,
    pub threshold: usize,
}

impl GovernanceQuorumVerifier {
    pub fn new(
        signers: BTreeMap<String, PublicKeyBytes>,
        threshold: usize,
    ) -> Result<Self, AdmissionError> {
        if threshold < 2 || threshold > signers.len() {
            return Err(AdmissionError::InvalidThreshold {
                threshold,
                size: signers.len(),
            });
        }
        Ok(Self { signers, threshold })
    }
}

impl AdmissionVerifier for GovernanceQuorumVerifier {
    type Proof = Vec<GovernanceApproval>;

    fn verify_admission(
        &self,
        candidate: &CandidateRegistration,
        target_epoch: u64,
        approvals: &Self::Proof,
    ) -> Result<(), AdmissionError> {
        candidate
            .verify(target_epoch)
            .map_err(|e| AdmissionError::InvalidCandidate(e.to_string()))?;

        let expected = GovernanceApprovalPayload {
            target_epoch,
            candidate_id: candidate.payload.validator_id.clone(),
            candidate_public_key: candidate.payload.public_key,
            candidate_proof_hash: candidate.payload.admission_proof_hash,
        };
        let bytes =
            encode_canonical(&expected).map_err(|e| AdmissionError::Encoding(e.to_string()))?;

        let mut seen = BTreeSet::new();
        for approval in approvals {
            let Some(expected_pk) = self.signers.get(&approval.signer_id) else {
                return Err(AdmissionError::UnknownGovernanceSigner(
                    approval.signer_id.clone(),
                ));
            };
            if !seen.insert(approval.signer_id.clone()) {
                return Err(AdmissionError::DuplicateGovernanceApproval(
                    approval.signer_id.clone(),
                ));
            }
            if approval.payload != expected {
                return Err(AdmissionError::PayloadMismatch);
            }
            let sig_bytes: SignatureBytes = approval
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| AdmissionError::InvalidApprovalSignature(approval.signer_id.clone()))?;
            verify_domain(expected_pk, GOV_APPROVAL_DOMAIN, &bytes, &sig_bytes)
                .map_err(|_| AdmissionError::InvalidApprovalSignature(approval.signer_id.clone()))?;
        }

        if seen.len() < self.threshold {
            return Err(AdmissionError::InsufficientApprovals {
                got: seen.len(),
                needed: self.threshold,
            });
        }
        Ok(())
    }
}
