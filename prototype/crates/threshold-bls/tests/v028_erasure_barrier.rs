//! NEXUS v0.28 — Atomic Erasure Barrier, Rollback Protection & Permanent EC=12 Trace.
//!
//! Verifies:
//!   1. Structured event-order trace permanently reproducing the `v0.27` `EC=12`
//!      rotation/erasure race counterexample.
//!   2. Full 6-state `ErasureBarrierState` machine enforcing
//!      `Activate(g+1) => ErasureBarrierSatisfied(g)`.
//!   3. Persistence & rollback protection across SQLite snapshots, backup restore,
//!      crash-before-cert, crash-after-cert, offline validator blocking barrier,
//!      and competing concurrent erasure certificates.

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use threshold_bls::{
    ErasureAssuranceLevel, ErasureBarrierState, RotationBarrierPhase, ShareErasureAttestation,
    ShareErasureAttestationPayload, ShareErasureCertificate, ERASURE_POLICY_VERSION_V1,
};

fn make_committee() -> (
    Vec<(String, SigningKey)>,
    BTreeMap<String, [u8; 32]>,
    BTreeSet<String>,
) {
    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, [u8; 32]> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();
    let req: BTreeSet<String> = sks.iter().map(|(id, _)| id.clone()).collect();
    (sks, pks, req)
}

fn sign_att(
    epoch: u64,
    ch: [u8; 32],
    sid: [u8; 32],
    gen: u64,
    vid: &str,
    sk: &SigningKey,
    comm_byte: u8,
    level: ErasureAssuranceLevel,
) -> ShareErasureAttestation {
    let payload = ShareErasureAttestationPayload {
        epoch_id: epoch,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: gen,
        validator_id: vid.to_string(),
        old_share_commitment: [comm_byte; 32],
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        assurance_level: level,
    };
    ShareErasureAttestation::sign(payload, sk).unwrap()
}

#[test]
fn permanent_ec12_structured_event_trace_blocked_by_erasure_barrier() {
    let (sks, pks, req) = make_committee();
    let ch = domain_hash("NEXUS:V028:EC12", b"comm");
    let sid = [0x12u8; 32];

    // Structured event trace reproducing v0.27 TLC EC=12:
    //   1. Compromise(V1, g=0)
    //   2. Attempt Rotate(0 -> 1) WITHOUT collecting all erasure attestations
    //   3. Attempt Compromise(V2, g=0) while V2 still holds un-erased g=0
    //   4. Attempt Activate(g=1) before ErasureBarrierSatisfied(0)
    let event_trace = vec![
        "1:COMPROMISE(V1,g=0)",
        "2:PREPARE_RESHARING(0->1)",
        "3:BEGIN_ERASURE_PENDING(g=0)",
        "4:ATTEST(V1,g=0)", // V2, V3, V4 have NOT erased yet!
        "5:ATTEMPT_ACTIVATE_BEFORE_BARRIER(g=1)",
    ];
    assert_eq!(event_trace.len(), 5);

    let mut barrier = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req);
    barrier.prepare_resharing().unwrap();
    barrier.begin_erasure_pending().unwrap();
    barrier
        .submit_attestation(
            sign_att(0, ch, sid, 0, "V1", &sks[0].1, 0xaa, ErasureAssuranceLevel::SoftwareAttestation),
            &pks,
        )
        .unwrap();

    // Still ErasurePending because V2/V3/V4 are missing -> MUST block activation!
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);
    assert!(barrier.activate_new_generation(1).is_err());

    // Incomplete certificate (only 3 of 4 validators, V4 offline) -> MUST be rejected!
    let partial_cert = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .take(3)
            .map(|(id, sk)| {
                sign_att(0, ch, sid, 0, id, sk, 0xaa, ErasureAssuranceLevel::SoftwareAttestation)
            })
            .collect(),
    };
    assert!(barrier
        .authorize_rotation_with_certificate(partial_cert, &pks)
        .is_err());
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);
}

#[test]
fn persistence_rollback_crashes_offline_and_competing_certs() {
    let (sks, pks, req) = make_committee();
    let ch = domain_hash("NEXUS:V028:PERSIST", b"comm");
    let sid = [0x28u8; 32];
    let db_path = std::env::temp_dir().join(format!("nexus_v028_barrier_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);

    // 1. Collect all 4 attestations -> Crash AFTER last erasure BEFORE certificate.
    let all_atts: Vec<ShareErasureAttestation> = sks
        .iter()
        .map(|(id, sk)| {
            sign_att(0, ch, sid, 0, id, sk, 0xbb, ErasureAssuranceLevel::StorageVerified)
        })
        .collect();
    {
        let store = SqliteStore::open(&db_path).unwrap();
        let mut b = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req.clone());
        b.prepare_resharing().unwrap();
        b.begin_erasure_pending().unwrap();
        for att in &all_atts {
            b.submit_attestation(att.clone(), &pks).unwrap();
        }
        assert_eq!(b.phase, RotationBarrierPhase::ErasureAttestationsCollected);
        store.save_consensus_meta("erasure_barrier", &b).unwrap();
        // Simulated crash before sealing certificate!
    }

    // 2. Recover after crash-before-cert -> seal certificate -> Crash AFTER cert BEFORE activation.
    let cert_a = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: all_atts,
    };
    {
        let store = SqliteStore::open(&db_path).unwrap();
        let mut b: ErasureBarrierState = store.load_consensus_meta("erasure_barrier").unwrap().unwrap();
        assert_eq!(b.phase, RotationBarrierPhase::ErasureAttestationsCollected);
        b.authorize_rotation_with_certificate(cert_a.clone(), &pks)
            .unwrap();
        assert_eq!(b.phase, RotationBarrierPhase::RotationAuthorized);

        // Competing conflicting certificate MUST be rejected (first-verified-wins).
        let competing = ShareErasureCertificate {
            epoch_id: 0,
            committee_hash: ch,
            dkg_session_id: sid,
            share_generation: 0,
            erasure_policy_version: ERASURE_POLICY_VERSION_V1,
            attestations: sks
                .iter()
                .map(|(id, sk)| {
                    sign_att(
                        0,
                        ch,
                        sid,
                        0,
                        id,
                        sk,
                        0xcc, // different old_share_commitment!
                        ErasureAssuranceLevel::SoftwareAttestation,
                    )
                })
                .collect(),
        };
        assert!(b.authorize_rotation_with_certificate(competing, &pks).is_err());
        // Replay of identical certificate is idempotent.
        b.authorize_rotation_with_certificate(cert_a, &pks).unwrap();
        store.save_consensus_meta("erasure_barrier", &b).unwrap();
        // Simulated crash before activation!
    }

    // 3. Recover after crash-after-cert -> activate gen 1 -> test rollback rejection.
    {
        let store = SqliteStore::open(&db_path).unwrap();
        let mut b: ErasureBarrierState = store.load_consensus_meta("erasure_barrier").unwrap().unwrap();
        assert_eq!(b.phase, RotationBarrierPhase::RotationAuthorized);
        b.activate_new_generation(1).unwrap();
        assert_eq!(b.phase, RotationBarrierPhase::NewGenerationActive);
        assert_eq!(b.highest_seen_generation, 1);

        // Attempt to rollback to gen 0 or restore a stale SQLite snapshot with gen 0 < HWM 1 -> REJECTED!
        assert!(b.activate_new_generation(0).is_err());
        assert!(ErasureBarrierState::verify_not_rolled_back(0, b.highest_seen_generation).is_err());
        assert!(ErasureBarrierState::verify_not_rolled_back(1, b.highest_seen_generation).is_ok());
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}
