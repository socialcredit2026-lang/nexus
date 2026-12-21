//! Signed, domain-separated candidate registration declarations.

use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CANDIDATE_DOMAIN: &str = "NEXUS:CANDIDATE:v1";

#[derive(Debug, Error)]
pub enum CandidateError {
    #[error("invalid candidate signature for {0}")]
    InvalidSignature(String),
    #[error("candidate public key mismatch for {0}")]
    KeyMismatch(String),
    #[error("candidate effective_epoch {effective} must be >= registration_epoch {reg} + 1")]
    InvalidEffectiveEpoch { reg: u64, effective: u64 },
    #[error("encoding error: {0}")]
    Encoding(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatePayload {
    pub validator_id: String,
    pub public_key: PublicKeyBytes,
    pub registration_epoch: u64,
    pub effective_epoch: u64,
    /// Mechanism-specific proof commitment (opaque to consensus core).
    pub admission_proof_hash: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateRegistration {
    pub payload: CandidatePayload,
    pub signature: Vec<u8>,
}

impl CandidateRegistration {
    pub fn sign(payload: CandidatePayload, sk: &SigningKey) -> Result<Self, CandidateError> {
        let bytes =
            encode_canonical(&payload).map_err(|e| CandidateError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(sk, CANDIDATE_DOMAIN, &bytes);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }

    pub fn verify(&self, expected_epoch: u64) -> Result<(), CandidateError> {
        if self.payload.effective_epoch < self.payload.registration_epoch.saturating_add(1) {
            return Err(CandidateError::InvalidEffectiveEpoch {
                reg: self.payload.registration_epoch,
                effective: self.payload.effective_epoch,
            });
        }
        if self.payload.effective_epoch != expected_epoch {
            return Err(CandidateError::InvalidEffectiveEpoch {
                reg: self.payload.registration_epoch,
                effective: self.payload.effective_epoch,
            });
        }
        let bytes = encode_canonical(&self.payload)
            .map_err(|e| CandidateError::Encoding(e.to_string()))?;
        let sig_bytes: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CandidateError::InvalidSignature(self.payload.validator_id.clone()))?;
        verify_domain(&self.payload.public_key, CANDIDATE_DOMAIN, &bytes, &sig_bytes)
            .map_err(|_| CandidateError::InvalidSignature(self.payload.validator_id.clone()))
    }
}
