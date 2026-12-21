//! Signed event envelope and canonical hashing (Whitepaper IT Sec. 2.1 / EN Sec. 12).

use canonical_encoding::{encode_canonical, EncodingError};
use crypto::{domain_hash, sign_domain, verify_domain, CryptoError, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 1;
pub const EVENT_DOMAIN: &str = "NEXUS:EVENT:v1";
pub const PAYLOAD_DOMAIN: &str = "NEXUS:PAYLOAD:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOp {
    pub recipient: String,
    pub asset: String,
    /// Amount in minor units (e.g. cents: 500 == 5.00 TEST-USD) to keep execution deterministic.
    pub amount_minor: u64,
    pub category: String,
}

impl TransferOp {
    /// Deterministic domain-separated commitment over the canonical operation payload.
    pub fn commitment(&self) -> Result<Digest, EncodingError> {
        let bytes = encode_canonical(self)?;
        Ok(domain_hash(PAYLOAD_DOMAIN, &bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBody {
    pub protocol_version: u16,
    pub object_id: String,
    pub actor_public_key: PublicKeyBytes,
    pub operation: TransferOp,
    pub expected_state_version: u64,
    pub previous_state_commitment: Digest,
    pub causal_references: Vec<Digest>,
    pub payload_commitment: Digest,
    pub policy_id: String,
    pub policy_commitment: Digest,
    pub nonce: u64,
    /// Non-authoritative metadata hint provided by sender.
    pub timestamp_hint_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEvent {
    pub event_id: Digest,
    pub body: EventBody,
    pub signature: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum EventError {
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("event_id does not match canonical hash of body")]
    EventIdMismatch,
    #[error("payload_commitment does not match canonical hash of operation payload")]
    PayloadCommitmentMismatch,
    #[error("signature length must be 64 bytes")]
    InvalidSignatureLength,
    #[error("unsupported protocol version: {0}")]
    UnsupportedProtocolVersion(u16),
}

impl EventBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodingError> {
        encode_canonical(self)
    }

    pub fn compute_event_id(&self) -> Result<Digest, EncodingError> {
        let bytes = self.canonical_bytes()?;
        Ok(domain_hash(EVENT_DOMAIN, &bytes))
    }

    pub fn sign(self, signing_key: &SigningKey) -> Result<SignedEvent, EventError> {
        let bytes = self.canonical_bytes()?;
        let event_id = domain_hash(EVENT_DOMAIN, &bytes);
        let sig: SignatureBytes = sign_domain(signing_key, EVENT_DOMAIN, &bytes);
        Ok(SignedEvent {
            event_id,
            body: self,
            signature: sig.to_vec(),
        })
    }
}

impl SignedEvent {
    pub fn verify_structure_and_signature(&self) -> Result<(), EventError> {
        if self.body.protocol_version != PROTOCOL_VERSION {
            return Err(EventError::UnsupportedProtocolVersion(
                self.body.protocol_version,
            ));
        }
        let expected_payload = self.body.operation.commitment()?;
        if self.body.payload_commitment != expected_payload {
            return Err(EventError::PayloadCommitmentMismatch);
        }
        let bytes = self.body.canonical_bytes()?;
        let expected_id = domain_hash(EVENT_DOMAIN, &bytes);
        if self.event_id != expected_id {
            return Err(EventError::EventIdMismatch);
        }
        let sig_bytes: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| EventError::InvalidSignatureLength)?;
        verify_domain(&self.body.actor_public_key, EVENT_DOMAIN, &bytes, &sig_bytes)?;
        Ok(())
    }
}
