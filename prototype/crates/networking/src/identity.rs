//! Transport peer identity (`PeerId`) explicitly separated from consensus validator keys.
//!
//! Separating the Ed25519 transport key from the validator consensus key allows
//! rotating transport keys without changing consensus validator identity.

use crate::error::NetworkError;
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};

pub const PEER_ID_DOMAIN: &str = "NEXUS:PEER_ID:v1";
pub const VALIDATOR_LINK_DOMAIN: &str = "NEXUS:PEER_VALIDATOR_LINK:v1";

/// Deterministic peer identifier derived from the transport Ed25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub Digest);

impl PeerId {
    pub fn from_public_key(public_key: &PublicKeyBytes) -> Self {
        Self(domain_hash(PEER_ID_DOMAIN, public_key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Local transport identity owning an Ed25519 keypair independent of consensus keys.
pub struct PeerIdentity {
    signing_key: SigningKey,
    pub public_key: PublicKeyBytes,
    pub peer_id: PeerId,
}

impl PeerIdentity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (signing_key, public_key) = crypto::keypair_from_seed(seed);
        let peer_id = PeerId::from_public_key(&public_key);
        Self {
            signing_key,
            public_key,
            peer_id,
        }
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

/// Explicit signed binding linking a validator's consensus identity to a rotatable
/// transport `PeerId` / `peer_public_key` for a specific `epoch_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorLinkPayload {
    pub validator_id: String,
    pub validator_public_key: PublicKeyBytes,
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub epoch_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorLink {
    pub payload: ValidatorLinkPayload,
    pub validator_signature: Vec<u8>,
    pub peer_signature: Vec<u8>,
}

impl ValidatorLink {
    /// Produce a mutually authenticated link signed by BOTH the consensus validator key
    /// AND the transport peer key (prevents hijacking either identity).
    pub fn create(
        validator_id: impl Into<String>,
        validator_sk: &SigningKey,
        validator_pk: PublicKeyBytes,
        peer: &PeerIdentity,
        epoch_id: u64,
    ) -> Result<Self, NetworkError> {
        let payload = ValidatorLinkPayload {
            validator_id: validator_id.into(),
            validator_public_key: validator_pk,
            peer_id: peer.peer_id,
            peer_public_key: peer.public_key,
            epoch_id,
        };
        let bytes = encode_canonical(&payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let validator_signature =
            sign_domain(validator_sk, VALIDATOR_LINK_DOMAIN, &bytes).to_vec();
        let peer_signature =
            sign_domain(peer.signing_key(), VALIDATOR_LINK_DOMAIN, &bytes).to_vec();
        Ok(Self {
            payload,
            validator_signature,
            peer_signature,
        })
    }

    pub fn verify(&self, expected_epoch: u64) -> Result<(), NetworkError> {
        if self.payload.epoch_id != expected_epoch {
            return Err(NetworkError::EpochMismatch {
                got: self.payload.epoch_id,
                expected: expected_epoch,
            });
        }
        if PeerId::from_public_key(&self.payload.peer_public_key) != self.payload.peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }
        let bytes =
            encode_canonical(&self.payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;

        let val_sig: SignatureBytes = self
            .validator_signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidValidatorLink)?;
        verify_domain(
            &self.payload.validator_public_key,
            VALIDATOR_LINK_DOMAIN,
            &bytes,
            &val_sig,
        )
        .map_err(|_| NetworkError::InvalidValidatorLink)?;

        let peer_sig: SignatureBytes = self
            .peer_signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidValidatorLink)?;
        verify_domain(
            &self.payload.peer_public_key,
            VALIDATOR_LINK_DOMAIN,
            &bytes,
            &peer_sig,
        )
        .map_err(|_| NetworkError::InvalidValidatorLink)?;

        Ok(())
    }
}
