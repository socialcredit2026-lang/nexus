//! Domain-separated, epoch-bound, Ed25519-authenticated network envelopes.

use crate::error::NetworkError;
use crate::identity::{PeerId, PeerIdentity};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use serde::{Deserialize, Serialize};

pub const NET_PROTOCOL_VERSION: u16 = 1;
pub const NET_ENVELOPE_DOMAIN: &str = "NEXUS:NET_ENVELOPE:v1";
pub const NET_PAYLOAD_DOMAIN: &str = "NEXUS:NET_PAYLOAD:v1";
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024; // 256 KiB hard cap

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkMessageKind {
    Proposal,
    Vote,
    Timeout,
    QuorumCertificate,
    TimeoutCertificate,
    EpochTransition,
    VerifiedEpochTransition,
    SeedCommit,
    SeedReveal,
    EpochTransitionProposal,
    EpochTransitionVote,
    EpochTransitionCommit,
    EpochSyncRequest,
    EpochSyncResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEnvelopePayload {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub sender_peer_id: PeerId,
    pub sender_public_key: PublicKeyBytes,
    pub nonce: u64,
    pub timestamp_hint_unix: u64,
    pub kind: NetworkMessageKind,
    pub payload_bytes: Vec<u8>,
    pub payload_hash: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub payload: NetworkEnvelopePayload,
    pub signature: Vec<u8>,
}

impl SignedEnvelope {
    pub fn sign(
        peer: &PeerIdentity,
        epoch_id: u64,
        nonce: u64,
        timestamp_hint_unix: u64,
        kind: NetworkMessageKind,
        payload_bytes: Vec<u8>,
    ) -> Result<Self, NetworkError> {
        if payload_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                len: payload_bytes.len(),
                max: MAX_PAYLOAD_BYTES,
            });
        }
        let payload_hash = domain_hash(NET_PAYLOAD_DOMAIN, &payload_bytes);
        let payload = NetworkEnvelopePayload {
            protocol_version: NET_PROTOCOL_VERSION,
            epoch_id,
            sender_peer_id: peer.peer_id,
            sender_public_key: peer.public_key,
            nonce,
            timestamp_hint_unix,
            kind,
            payload_bytes,
            payload_hash,
        };
        let bytes =
            encode_canonical(&payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let signature = sign_domain(peer.signing_key(), NET_ENVELOPE_DOMAIN, &bytes).to_vec();
        Ok(Self { payload, signature })
    }

    /// Deterministic envelope digest used by deduplication and replay caches.
    pub fn digest(&self) -> Result<Digest, NetworkError> {
        let bytes =
            encode_canonical(&self.payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        Ok(domain_hash(NET_ENVELOPE_DOMAIN, &bytes))
    }

    /// Verify protocol version, epoch binding, payload size & hash, sender PeerId↔PK
    /// correspondence, and Ed25519 signature under domain separation.
    pub fn verify(&self, expected_epoch: u64) -> Result<(), NetworkError> {
        if self.payload.protocol_version != NET_PROTOCOL_VERSION {
            return Err(NetworkError::ProtocolVersionMismatch {
                got: self.payload.protocol_version,
                expected: NET_PROTOCOL_VERSION,
            });
        }
        if self.payload.epoch_id != expected_epoch {
            return Err(NetworkError::EpochMismatch {
                got: self.payload.epoch_id,
                expected: expected_epoch,
            });
        }
        if self.payload.payload_bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(NetworkError::PayloadTooLarge {
                len: self.payload.payload_bytes.len(),
                max: MAX_PAYLOAD_BYTES,
            });
        }
        if PeerId::from_public_key(&self.payload.sender_public_key) != self.payload.sender_peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }
        let recomputed_hash = domain_hash(NET_PAYLOAD_DOMAIN, &self.payload.payload_bytes);
        if recomputed_hash != self.payload.payload_hash {
            return Err(NetworkError::PayloadHashMismatch);
        }
        let bytes =
            encode_canonical(&self.payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidSignature)?;
        verify_domain(
            &self.payload.sender_public_key,
            NET_ENVELOPE_DOMAIN,
            &bytes,
            &sig,
        )
        .map_err(|_| NetworkError::InvalidSignature)
    }
}
