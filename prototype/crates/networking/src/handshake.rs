//! Mutual Ed25519 challenge–response peer authentication handshake.
//!
//! Strictly separates transport authentication from consensus voting: a peer must
//! prove possession of its transport key AND present a valid `ValidatorLink` bound
//! to the expected `epoch_id` and authorized validator committee.

use crate::envelope::NET_PROTOCOL_VERSION;
use crate::error::NetworkError;
use crate::identity::{PeerId, PeerIdentity, ValidatorLink};
use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HANDSHAKE_DOMAIN: &str = "NEXUS:NET_HANDSHAKE:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeHello {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub challenge_nonce: Digest,
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub validator_link: ValidatorLink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeAuth {
    pub protocol_version: u16,
    pub epoch_id: u64,
    pub echoed_nonce: Digest,
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub validator_link: ValidatorLink,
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
    pub fn sign_response(
        peer: &PeerIdentity,
        validator_link: ValidatorLink,
        epoch_id: u64,
        echoed_nonce: Digest,
    ) -> Result<Self, NetworkError> {
        let sign_bytes =
            encode_canonical(&(NET_PROTOCOL_VERSION, epoch_id, echoed_nonce, peer.peer_id))
                .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let signature = sign_domain(peer.signing_key(), HANDSHAKE_DOMAIN, &sign_bytes).to_vec();
        Ok(Self {
            protocol_version: NET_PROTOCOL_VERSION,
            epoch_id,
            echoed_nonce,
            peer_id: peer.peer_id,
            peer_public_key: peer.public_key,
            validator_link,
            signature,
        })
    }

    pub fn verify(
        &self,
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
        let sign_bytes = encode_canonical(&(
            NET_PROTOCOL_VERSION,
            self.epoch_id,
            self.echoed_nonce,
            self.peer_id,
        ))
        .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidSignature)?;
        verify_domain(&self.peer_public_key, HANDSHAKE_DOMAIN, &sign_bytes, &sig)
            .map_err(|_| NetworkError::InvalidSignature)
    }
}
