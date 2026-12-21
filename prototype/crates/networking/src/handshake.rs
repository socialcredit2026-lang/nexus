//! Mutual Ed25519 challenge–response peer authentication handshake bound to
//! OS-CSPRNG nonces and the FULL handshake transcript.
//!
//! Strictly separates transport authentication from consensus voting: a peer must
//! prove possession of its transport key over the complete session transcript AND
//! present a valid `ValidatorLink` bound to `epoch_id` and authorized validators.

use crate::envelope::NET_PROTOCOL_VERSION;
use crate::error::NetworkError;
use crate::identity::{PeerId, PeerIdentity, ValidatorLink};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HANDSHAKE_DOMAIN: &str = "NEXUS:NET_HANDSHAKE:v1";
pub const HANDSHAKE_TRANSCRIPT_DOMAIN: &str = "NEXUS:NET_HANDSHAKE_TRANSCRIPT:v1";
pub const HANDSHAKE_LINK_DOMAIN: &str = "NEXUS:NET_HANDSHAKE_LINK:v1";
pub const DEFAULT_NEGOTIATED_PARAMS: &str = "cbor-canon-v1|ed25519|blake3";

/// Generate a fresh 32-byte challenge nonce using the operating system CSPRNG.
pub fn generate_challenge_nonce() -> Result<Digest, NetworkError> {
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| NetworkError::HandshakeFailed(format!("CSPRNG error: {e}")))?;
    Ok(nonce)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeRole {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeHello {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub challenge_nonce: Digest,
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub validator_link: ValidatorLink,
}

/// Complete canonical transcript signed by both peers under their distinct roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeTranscript {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub client_peer_id: PeerId,
    pub server_peer_id: PeerId,
    pub client_validator_link_hash: Digest,
    pub server_validator_link_hash: Digest,
    pub client_nonce: Digest,
    pub server_nonce: Digest,
    pub negotiated_params: String,
    pub signer_role: HandshakeRole,
}

impl HandshakeTranscript {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        epoch_id: u64,
        client_hello: &HandshakeHello,
        server_hello: &HandshakeHello,
        negotiated_params: &str,
        signer_role: HandshakeRole,
    ) -> Result<Self, NetworkError> {
        if client_hello.challenge_nonce == server_hello.challenge_nonce {
            return Err(NetworkError::ChallengeReused);
        }
        let client_link_bytes = encode_canonical(&client_hello.validator_link)
            .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let server_link_bytes = encode_canonical(&server_hello.validator_link)
            .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        Ok(Self {
            protocol_version: NET_PROTOCOL_VERSION,
            epoch_id,
            client_peer_id: client_hello.peer_id,
            server_peer_id: server_hello.peer_id,
            client_validator_link_hash: domain_hash(HANDSHAKE_LINK_DOMAIN, &client_link_bytes),
            server_validator_link_hash: domain_hash(HANDSHAKE_LINK_DOMAIN, &server_link_bytes),
            client_nonce: client_hello.challenge_nonce,
            server_nonce: server_hello.challenge_nonce,
            negotiated_params: negotiated_params.to_string(),
            signer_role,
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, NetworkError> {
        encode_canonical(self).map_err(|e| NetworkError::Encoding(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeAuth {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub echoed_nonce: Digest,
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub validator_link: ValidatorLink,
    pub signer_role: HandshakeRole,
    pub signature: Vec<u8>,
}

impl HandshakeHello {
    pub fn new(
        peer: &PeerIdentity,
        validator_link: ValidatorLink,
        epoch_id: u64,
        challenge_nonce: Digest,
    ) -> Self {
        Self {
            protocol_version: NET_PROTOCOL_VERSION,
            epoch_id,
            challenge_nonce,
            peer_id: peer.peer_id,
            peer_public_key: peer.public_key,
            validator_link,
        }
    }

    pub fn verify(
        &self,
        expected_epoch: u64,
        authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), NetworkError> {
        if self.protocol_version != NET_PROTOCOL_VERSION {
            return Err(NetworkError::ProtocolVersionMismatch {
                got: self.protocol_version,
                expected: NET_PROTOCOL_VERSION,
            });
        }
        if self.epoch_id != expected_epoch {
            return Err(NetworkError::EpochMismatch {
                got: self.epoch_id,
                expected: expected_epoch,
            });
        }
        if PeerId::from_public_key(&self.peer_public_key) != self.peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }
        self.validator_link.verify(expected_epoch)?;
        if self.validator_link.payload.peer_id != self.peer_id
            || self.validator_link.payload.peer_public_key != self.peer_public_key
        {
            return Err(NetworkError::PeerIdMismatch);
        }
        let Some(expected_val_pk) =
            authorized_validators.get(&self.validator_link.payload.validator_id)
        else {
            return Err(NetworkError::UnauthorizedValidator);
        };
        if *expected_val_pk != self.validator_link.payload.validator_public_key {
            return Err(NetworkError::UnauthorizedValidator);
        }
        Ok(())
    }
}

impl HandshakeAuth {
    pub fn sign_transcript(
        peer: &PeerIdentity,
        validator_link: ValidatorLink,
        transcript: &HandshakeTranscript,
        echoed_nonce: Digest,
    ) -> Result<Self, NetworkError> {
        let sign_bytes = transcript.canonical_bytes()?;
        let signature =
            sign_domain(peer.signing_key(), HANDSHAKE_TRANSCRIPT_DOMAIN, &sign_bytes).to_vec();
        Ok(Self {
            protocol_version: transcript.protocol_version,
            epoch_id: transcript.epoch_id,
            echoed_nonce,
            peer_id: peer.peer_id,
            peer_public_key: peer.public_key,
            validator_link,
            signer_role: transcript.signer_role,
            signature,
        })
    }

    pub fn verify_transcript(
        &self,
        expected_transcript: &HandshakeTranscript,
        expected_epoch: u64,
        expected_nonce: &Digest,
        authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), NetworkError> {
        if self.protocol_version != NET_PROTOCOL_VERSION {
            return Err(NetworkError::ProtocolVersionMismatch {
                got: self.protocol_version,
                expected: NET_PROTOCOL_VERSION,
            });
        }
        if self.epoch_id != expected_epoch {
            return Err(NetworkError::EpochMismatch {
                got: self.epoch_id,
                expected: expected_epoch,
            });
        }
        if self.signer_role != expected_transcript.signer_role {
            return Err(NetworkError::RoleMismatch);
        }
        if self.echoed_nonce != *expected_nonce {
            return Err(NetworkError::HandshakeFailed("nonce mismatch".into()));
        }
        if PeerId::from_public_key(&self.peer_public_key) != self.peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }
        self.validator_link.verify(expected_epoch)?;
        if self.validator_link.payload.peer_id != self.peer_id
            || self.validator_link.payload.peer_public_key != self.peer_public_key
        {
            return Err(NetworkError::PeerIdMismatch);
        }
        let Some(expected_val_pk) =
            authorized_validators.get(&self.validator_link.payload.validator_id)
        else {
            return Err(NetworkError::UnauthorizedValidator);
        };
        if *expected_val_pk != self.validator_link.payload.validator_public_key {
            return Err(NetworkError::UnauthorizedValidator);
        }
        let sign_bytes = expected_transcript.canonical_bytes()?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidSignature)?;
        verify_domain(
            &self.peer_public_key,
            HANDSHAKE_TRANSCRIPT_DOMAIN,
            &sign_bytes,
            &sig,
        )
        .map_err(|_| NetworkError::InvalidSignature)
    }
}
