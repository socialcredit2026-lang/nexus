//! Cryptographic primitives for NEXUS Core v0.1:
//! - BLAKE3 hashing with mandatory domain separation
//! - Ed25519 signing and verification (RFC 8032)

pub use ed25519_dalek::SigningKey;
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use thiserror::Error;

pub type Digest = [u8; 32];
pub type PublicKeyBytes = [u8; 32];
pub type SignatureBytes = [u8; 64];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Ed25519 public key bytes")]
    InvalidPublicKey,
    #[error("invalid Ed25519 signature bytes")]
    InvalidSignature,
    #[error("signature verification failed")]
    VerificationFailed,
}

/// Domain-separated BLAKE3 hash: `H(domain_separator || 0x00 || data)`.
pub fn domain_hash(domain: &str, data: &[u8]) -> Digest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Derive a deterministic Ed25519 keypair from a 32-byte seed.
///
/// NOTE: Only use fixed seeds in tests and local demos.
pub fn keypair_from_seed(seed: [u8; 32]) -> (SigningKey, PublicKeyBytes) {
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    (sk, pk)
}

/// Sign a domain-separated digest of `message`.
pub fn sign_domain(signing_key: &SigningKey, domain: &str, message: &[u8]) -> SignatureBytes {
    let digest = domain_hash(domain, message);
    let sig: Signature = signing_key.sign(&digest);
    sig.to_bytes()
}

/// Verify a signature over a domain-separated digest of `message`.
pub fn verify_domain(
    public_key: &PublicKeyBytes,
    domain: &str,
    message: &[u8],
    signature: &SignatureBytes,
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    let digest = domain_hash(domain, message);
    vk.verify(&digest, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn short_hex(bytes: &[u8]) -> String {
    let full = hex::encode(bytes);
    if full.len() > 16 {
        format!("{}…{}", &full[..8], &full[full.len() - 6..])
    } else {
        full
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_separation_prevents_cross_protocol_replay() {
        let (sk, pk) = keypair_from_seed([7u8; 32]);
        let payload = b"transfer:500:TEST-USD";
        let sig = sign_domain(&sk, "NEXUS:EVENT:v1", payload);

        assert!(verify_domain(&pk, "NEXUS:EVENT:v1", payload, &sig).is_ok());
        assert!(verify_domain(&pk, "NEXUS:VOTE:v1", payload, &sig).is_err());
    }
}
