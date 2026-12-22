//! NEXUS v0.32.1 — Locally Signed Per-Host Evidence Bundle Verification.
//!
//! Ensures the evidence verifier NEVER acts as a new centralized trust point:
//!   - Each host signs its own evidence bundle with its local Ed25519 validator key.
//!   - Any tampering or substitution of `operator_entity`, `admin_domain`,
//!     `session_id`, or `log_hashes` fails signature verification.
//!   - Four valid bundles sharing the same `operator_entity_pubkey` or
//!     `admin_domain` are NOT treated as independent operators.

use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const EVIDENCE_BUNDLE_DOMAIN: &str = "NEXUS:V0321_EVIDENCE_BUNDLE:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EvidenceBundlePayload {
    host_id: String,
    validator_id: String,
    operator_entity_pubkey: PublicKeyBytes,
    provider: String,
    asn: u32,
    region: String,
    admin_domain: String,
    timestamp_unix: u64,
    software_version: String,
    effective_config_sha256: Digest,
    session_id: String,
    log_hashes: BTreeMap<String, Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedEvidenceBundle {
    payload: EvidenceBundlePayload,
    validator_pubkey: PublicKeyBytes,
    signature: Vec<u8>,
}

impl SignedEvidenceBundle {
    fn sign_local(payload: EvidenceBundlePayload, sk: &SigningKey) -> Self {
        let bytes = encode_canonical(&payload).unwrap();
        let sig = sign_domain(sk, EVIDENCE_BUNDLE_DOMAIN, &bytes);
        Self {
            payload,
            validator_pubkey: sk.verifying_key().to_bytes(),
            signature: sig.to_vec(),
        }
    }

    fn verify(&self, expected_pk: &PublicKeyBytes, expected_session: &str) -> bool {
        if &self.validator_pubkey != expected_pk || self.payload.session_id != expected_session {
            return false;
        }
        let Ok(bytes) = encode_canonical(&self.payload) else {
            return false;
        };
        let Ok(sig) = SignatureBytes::try_from(self.signature.as_slice()) else {
            return false;
        };
        verify_domain(expected_pk, EVIDENCE_BUNDLE_DOMAIN, &bytes, &sig).is_ok()
    }
}

#[test]
fn signed_evidence_bundles_reject_substitution_and_shared_admin_domain() {
    let session = "nexus-v033-external-001";
    let make_bundle = |seed: u8, vid: &str, op_seed: u8, domain: &str, prov: &str, asn: u32| {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let op_pk = SigningKey::from_bytes(&[op_seed; 32]).verifying_key().to_bytes();
        let mut logs = BTreeMap::new();
        logs.insert("quic-handshake.log".into(), [seed; 32]);
        let payload = EvidenceBundlePayload {
            host_id: format!("host-{vid}"),
            validator_id: vid.into(),
            operator_entity_pubkey: op_pk,
            provider: prov.into(),
            asn,
            region: "eu-central".into(),
            admin_domain: domain.into(),
            timestamp_unix: 1_797_975_000,
            software_version: "nexus-v0.32.1".into(),
            effective_config_sha256: [0xaa; 32],
            session_id: session.into(),
            log_hashes: logs,
        };
        (sk.verifying_key().to_bytes(), SignedEvidenceBundle::sign_local(payload, &sk))
    };

    let (pk1, b1) = make_bundle(1, "V1", 101, "op-a.example", "PROV_A", 64501);
    let (pk2, b2) = make_bundle(2, "V2", 102, "op-b.example", "PROV_B", 64502);
    let (pk3, b3) = make_bundle(3, "V3", 103, "op-c.example", "PROV_C", 64503);
    let (pk4, b4_same_op) = make_bundle(4, "V4", 101, "op-a.example", "PROV_A", 64501);

    assert!(b1.verify(&pk1, session));
    assert!(b2.verify(&pk2, session));
    assert!(b3.verify(&pk3, session));
    assert!(b4_same_op.verify(&pk4, session));

    // Verifier cannot substitute another host's bundle or mutate any field without failing.
    assert!(!b1.verify(&pk2, session));
    let mut tampered = b1.clone();
    tampered.payload.admin_domain = "spoofed.example".into();
    assert!(!tampered.verify(&pk1, session));
    let mut wrong_session = b1.clone();
    wrong_session.payload.session_id = "stale-session".into();
    assert!(!wrong_session.verify(&pk1, session));

    // Even when all 4 signatures are valid, shared operator_entity_pubkey / admin_domain
    // reduces effective independent operators below 4!
    let unique_ops: BTreeSet<PublicKeyBytes> = [&b1, &b2, &b3, &b4_same_op]
        .iter()
        .map(|b| b.payload.operator_entity_pubkey)
        .collect();
    assert_eq!(unique_ops.len(), 3, "shared operator collapses to 3 unique entities");
}
