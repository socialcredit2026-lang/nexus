//! NEXUS v0.32.2 — Hardened Per-Host Evidence Bundle Verification (pre-v0.33).
//!
//! Enforces:
//!   1. Canonical encoding + domain separation + `schema_version` + `network_id`.
//!   2. Full binding over ALL fields (`operator_entity`, `provider`, `asn`, `region`,
//!      `admin_domain`, `results`, `git_commit`, `log_hashes`, etc.).
//!   3. Anti-replay via `session_id`, `auditor_challenge`, and unique `nonce`.
//!   4. Independent trust-chain registry (self-declared keys rejected).
//!   5. Cross-host consistency of `timestamp_unix` window, `git_commit`, and session.

use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const EVIDENCE_BUNDLE_DOMAIN: &str = "NEXUS:V0322_EVIDENCE_BUNDLE:v1";
const SCHEMA_VERSION: &str = "nexus-v0.32.2-signed-evidence-bundle/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EvidenceBundlePayload {
    schema_version: String,
    network_id: String,
    host_id: String,
    validator_id: String,
    operator_entity: String,
    operator_entity_pubkey: PublicKeyBytes,
    provider: String,
    asn: u32,
    region: String,
    admin_domain: String,
    timestamp_unix: u64,
    software_version: String,
    git_commit: String,
    effective_config_sha256: Digest,
    results: BTreeMap<String, String>,
    session_id: String,
    auditor_challenge: Digest,
    nonce: u64,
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

    fn verify(
        &self,
        trusted_validators: &BTreeMap<String, PublicKeyBytes>,
        trusted_operators: &BTreeMap<String, PublicKeyBytes>,
        expected_network: &str,
        expected_commit: &str,
        expected_session: &str,
        expected_challenge: &Digest,
        seen_nonces: &mut BTreeSet<(String, u64)>,
    ) -> bool {
        let p = &self.payload;
        if p.schema_version != SCHEMA_VERSION
            || p.network_id != expected_network
            || p.git_commit != expected_commit
            || p.session_id != expected_session
            || &p.auditor_challenge != expected_challenge
        {
            return false;
        }
        // Independent trust chain check: BOTH validator and operator keys must be registered.
        let Some(reg_vpk) = trusted_validators.get(&p.validator_id) else {
            return false;
        };
        if &self.validator_pubkey != reg_vpk {
            return false;
        }
        let Some(reg_opk) = trusted_operators.get(&p.operator_entity) else {
            return false;
        };
        if &p.operator_entity_pubkey != reg_opk {
            return false;
        }
        // Anti-replay nonce check.
        if !seen_nonces.insert((p.validator_id.clone(), p.nonce)) {
            return false;
        }
        let Ok(bytes) = encode_canonical(p) else {
            return false;
        };
        let Ok(sig) = SignatureBytes::try_from(self.signature.as_slice()) else {
            return false;
        };
        verify_domain(reg_vpk, EVIDENCE_BUNDLE_DOMAIN, &bytes, &sig).is_ok()
    }
}

fn verify_cross_host_timestamps(bundles: &[SignedEvidenceBundle], max_skew_secs: u64) -> bool {
    let Some(min_ts) = bundles.iter().map(|b| b.payload.timestamp_unix).min() else {
        return false;
    };
    let max_ts = bundles.iter().map(|b| b.payload.timestamp_unix).max().unwrap();
    max_ts.saturating_sub(min_ts) <= max_skew_secs
}

#[test]
fn v032_2_hardened_bundle_checks() {
    let net = "nexus-testnet-1";
    let commit = "383a911";
    let session = "nexus-v033-ext-001";
    let challenge = [0x42u8; 32];

    let mut trusted_v = BTreeMap::new();
    let mut trusted_o = BTreeMap::new();
    let mut bundles = Vec::new();

    for (i, (vid, op, dom, prov, asn, ts)) in [
        ("V1", "OP_A", "op-a.example", "PROV_A", 64501u32, 1_797_975_000u64),
        ("V2", "OP_B", "op-b.example", "PROV_B", 64502, 1_797_975_010),
        ("V3", "OP_C", "op-c.example", "PROV_C", 64503, 1_797_975_020),
        ("V4", "OP_D", "op-d.example", "PROV_D", 64504, 1_797_975_030),
    ]
    .into_iter()
    .enumerate()
    {
        let vsk = SigningKey::from_bytes(&[(i + 1) as u8; 32]);
        let opk = SigningKey::from_bytes(&[(i + 101) as u8; 32]).verifying_key().to_bytes();
        trusted_v.insert(vid.to_string(), vsk.verifying_key().to_bytes());
        trusted_o.insert(op.to_string(), opk);

        let mut results = BTreeMap::new();
        results.insert("quic_mtls13".into(), "PASS".into());
        let mut logs = BTreeMap::new();
        logs.insert("quic-handshake.log".into(), [(i + 1) as u8; 32]);

        let payload = EvidenceBundlePayload {
            schema_version: SCHEMA_VERSION.into(),
            network_id: net.into(),
            host_id: format!("host-{vid}"),
            validator_id: vid.into(),
            operator_entity: op.into(),
            operator_entity_pubkey: opk,
            provider: prov.into(),
            asn,
            region: "eu-central".into(),
            admin_domain: dom.into(),
            timestamp_unix: ts,
            software_version: "nexus-v0.32.2".into(),
            git_commit: commit.into(),
            effective_config_sha256: [0xaa; 32],
            results,
            session_id: session.into(),
            auditor_challenge: challenge,
            nonce: (i + 1) as u64,
            log_hashes: logs,
        };
        bundles.push(SignedEvidenceBundle::sign_local(payload, &vsk));
    }

    // Valid bundle verification + cross-host timestamp coherence.
    let mut seen = BTreeSet::new();
    for b in &bundles {
        assert!(b.verify(&trusted_v, &trusted_o, net, commit, session, &challenge, &mut seen));
    }
    assert!(verify_cross_host_timestamps(&bundles, 60));

    // Anti-replay: re-submitting bundle 0 fails.
    assert!(!bundles[0].verify(&trusted_v, &trusted_o, net, commit, session, &challenge, &mut seen));

    // Challenge / commit / network mismatch rejected.
    let mut seen2 = BTreeSet::new();
    assert!(!bundles[0].verify(&trusted_v, &trusted_o, "other-net", commit, session, &challenge, &mut seen2));
    assert!(!bundles[0].verify(&trusted_v, &trusted_o, net, "deadbeef", session, &challenge, &mut seen2));
    assert!(!bundles[0].verify(&trusted_v, &trusted_o, net, commit, session, &[0x99; 32], &mut seen2));

    // Full-binding tampering checks (`results`, `asn`, `operator_entity`).
    let mut t1 = bundles[0].clone();
    t1.payload.nonce = 99;
    t1.payload.results.insert("quic_mtls13".into(), "FAIL".into());
    assert!(!t1.verify(&trusted_v, &trusted_o, net, commit, session, &challenge, &mut seen2));

    let mut t2 = bundles[0].clone();
    t2.payload.nonce = 100;
    t2.payload.asn = 99999;
    assert!(!t2.verify(&trusted_v, &trusted_o, net, commit, session, &challenge, &mut seen2));

    // Trust-chain check: unregistered operator key rejected.
    let mut empty_ops = BTreeMap::new();
    let _ = empty_ops.insert("OTHER".to_string(), [0u8; 32]);
    let mut seen3 = BTreeSet::new();
    assert!(!bundles[0].verify(&trusted_v, &empty_ops, net, commit, session, &challenge, &mut seen3));

    // Timestamp skew check catches out-of-window host.
    let mut skewed = bundles.clone();
    skewed[3].payload.timestamp_unix += 600;
    assert!(!verify_cross_host_timestamps(&skewed, 60));
}
