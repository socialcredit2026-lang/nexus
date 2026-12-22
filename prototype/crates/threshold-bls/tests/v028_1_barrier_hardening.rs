//! NEXUS v0.28.1 — Four Erasure-Barrier Hardening Checks.
//!
//! 1. Independent external HWM anchor (shows same-disk DB rollback bypass vs anchor rejection).
//! 2. `required_validators` bound strictly to authenticated committee (no shrinking).
//! 3. First-verified-wins: an invalid cert arriving first MUST NOT occupy the lock
//!    or block the subsequent valid certificate.
//! 4. Explicit minimum `ErasureAssuranceLevel` (policy requiring HSM/Storage rejects
//!    `SoftwareAttestation` and `FormalModelAssumption`).

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use threshold_bls::{
    derive_required_validators_from_committee, ErasureAssuranceLevel, ErasureBarrierState,
    ExternalHighWaterMark, RotationBarrierPhase, ShareErasureAttestation,
    ShareErasureAttestationPayload, ShareErasureCertificate, ERASURE_POLICY_VERSION_V1,
};

struct IndependentAnchor {
    hwm: u64,
}

impl ExternalHighWaterMark for IndependentAnchor {
    fn current_hwm_generation(&self) -> u64 {
        self.hwm
    }
}

fn make_committee() -> (Vec<(String, SigningKey)>, BTreeMap<String, [u8; 32]>) {
    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, [u8; 32]> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();
    (sks, pks)
}

fn sign_att(
    epoch: u64,
    ch: [u8; 32],
    sid: [u8; 32],
    gen: u64,
    vid: &str,
    sk: &SigningKey,
    level: ErasureAssuranceLevel,
) -> ShareErasureAttestation {
    let payload = ShareErasureAttestationPayload {
        epoch_id: epoch,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: gen,
        validator_id: vid.to_string(),
        old_share_commitment: [0xaa; 32],
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        assurance_level: level,
    };
    ShareErasureAttestation::sign(payload, sk).unwrap()
}

#[test]
fn check1_independent_external_hwm_anchor_beats_snapshot_rollback() {
    let db_path = std::env::temp_dir().join(format!("nexus_v0281_hwm_{}.db", std::process::id()));
    let snap_path = std::env::temp_dir().join(format!("nexus_v0281_snap_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&snap_path);

    // Take snapshot at gen = 0 (both data AND embedded DB HWM are 0!).
    {
        let store = SqliteStore::open(&db_path).unwrap();
        store.save_consensus_meta("gen", &0u64).unwrap();
        store.save_consensus_meta("embedded_hwm", &0u64).unwrap();
    }
    std::fs::copy(&db_path, &snap_path).unwrap();

    // Advance live system and independent external anchor to gen = 2.
    {
        let store = SqliteStore::open(&db_path).unwrap();
        store.save_consensus_meta("gen", &2u64).unwrap();
        store.save_consensus_meta("embedded_hwm", &2u64).unwrap();
    }
    let external_anchor = IndependentAnchor { hwm: 2 };

    // Roll back DB file to old snapshot (both gen and embedded_hwm revert to 0!).
    std::fs::copy(&snap_path, &db_path).unwrap();
    let restored = SqliteStore::open(&db_path).unwrap();
    let rest_gen: u64 = restored.load_consensus_meta("gen").unwrap().unwrap();
    let rest_embedded_hwm: u64 = restored.load_consensus_meta("embedded_hwm").unwrap().unwrap();

    // Embedded DB HWM is fooled because it rolled back with the snapshot!
    assert!(ErasureBarrierState::verify_not_rolled_back(rest_gen, rest_embedded_hwm).is_ok());

    // Independent external anchor catches the rollback and FAILS CLOSED!
    assert!(ErasureBarrierState::verify_against_external_anchor(rest_gen, &external_anchor).is_err());

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&snap_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

#[test]
fn check2_check3_check4_committee_binding_lock_and_min_assurance() {
    let (sks, pks) = make_committee();
    let ch = domain_hash("NEXUS:V0281:COMM", b"c0");
    let sid = [0x81u8; 32];

    // Check 2: Shrunk `required_validators` (missing V4) MUST be rejected!
    let shrunk: BTreeSet<String> = ["V1", "V2", "V3"].into_iter().map(String::from).collect();
    let mut shrunk_barrier =
        ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, shrunk);
    shrunk_barrier.prepare_resharing().unwrap();
    shrunk_barrier.begin_erasure_pending().unwrap();
    assert!(shrunk_barrier.verify_required_validators_binding(&pks).is_err());

    let cert_sw = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, ErasureAssuranceLevel::SoftwareAttestation))
            .collect(),
    };
    assert!(shrunk_barrier
        .authorize_rotation_with_min_assurance(
            cert_sw.clone(),
            &pks,
            ErasureAssuranceLevel::SoftwareAttestation,
        )
        .is_err());

    // Canonical full committee binding passes check 2.
    let full_req = derive_required_validators_from_committee(&pks);
    let mut barrier =
        ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, full_req);
    barrier.prepare_resharing().unwrap();
    barrier.begin_erasure_pending().unwrap();
    assert!(barrier.verify_required_validators_binding(&pks).is_ok());

    // Check 4: Policy requiring HsmOrHardwareVerified MUST reject SoftwareAttestation
    // AND FormalModelAssumption MUST NEVER satisfy runtime policies!
    assert!(!ErasureAssuranceLevel::SoftwareAttestation
        .meets_minimum(ErasureAssuranceLevel::HsmOrHardwareVerified));
    assert!(!ErasureAssuranceLevel::FormalModelAssumption
        .meets_minimum(ErasureAssuranceLevel::SoftwareAttestation));
    assert!(barrier
        .authorize_rotation_with_min_assurance(
            cert_sw,
            &pks,
            ErasureAssuranceLevel::HsmOrHardwareVerified,
        )
        .is_err());
    // Check 3: Rejected invalid/insufficient cert MUST NOT occupy `committed_cert`!
    assert!(barrier.committed_cert.is_none());
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);

    // Check 3 (invalid signature arriving first): MUST NOT occupy lock!
    let mut bad_sig_cert = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, ErasureAssuranceLevel::HsmOrHardwareVerified))
            .collect(),
    };
    bad_sig_cert.attestations[0].signature[0] ^= 0xff;
    assert!(barrier
        .authorize_rotation_with_min_assurance(
            bad_sig_cert,
            &pks,
            ErasureAssuranceLevel::HsmOrHardwareVerified,
        )
        .is_err());
    assert!(barrier.committed_cert.is_none());

    // Valid HSM-verified certificate arriving AFTER rejected certs succeeds cleanly!
    let valid_hsm_cert = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, ErasureAssuranceLevel::HsmOrHardwareVerified))
            .collect(),
    };
    barrier
        .authorize_rotation_with_min_assurance(
            valid_hsm_cert,
            &pks,
            ErasureAssuranceLevel::HsmOrHardwareVerified,
        )
        .unwrap();
    assert_eq!(barrier.phase, RotationBarrierPhase::RotationAuthorized);
    assert!(barrier.committed_cert.is_some());
}
