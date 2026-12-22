//! NEXUS v0.29 — Full Operational Cycle with Atomic Erasure Barrier.
//!
//! Demonstrates that the components built across `v0.20`–`v0.28.1` enforce
//! safety, anti-rollback, crash consistency, and cryptographic separation
//! end-to-end without introducing new centralized trust points:
//!   1. Distributed rollback (old SQLite snapshot + updated external HWM -> node blocked)
//!   2. Race between competing erasure certificates -> single authorized transition
//!   3. Crash consistency at every single phase transition -> no unsafe intermediate state
//!   4. Offline validator -> incomplete erasure quorum blocks activation
//!   5. Beacon integration -> old shares & certs cannot contribute to new generation
//!   6. Post-rotation backup restore -> old share produces a cryptographically REJECTED
//!      partial BLS signature (verifiable pairing failure, not just an API error)

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, combine_context_certificate,
    deal_zero_constant_reshare, derive_required_validators_from_committee,
    feldman_deal_participant, group_pk_hash, reshare_qual_hash, scalar_from_seed,
    sign_context_partial, verify_bls_certificate_for_committee, verify_context_partial,
    BeaconContext, BlsError, BlsShareRotationCertificate, BlsShareRotationPayload,
    BlsShareRotationVote, ErasureAssuranceLevel, ErasureBarrierState, ExternalHighWaterMark,
    GroupPublicKeys, RotationBarrierPhase, ShareErasureAttestation, ShareErasureAttestationPayload,
    ShareErasureCertificate, VersionedBlsState, ERASURE_POLICY_VERSION_V1,
};

struct QuorumHwmAnchor {
    hwm: u64,
}
impl ExternalHighWaterMark for QuorumHwmAnchor {
    fn current_hwm_generation(&self) -> u64 {
        self.hwm
    }
}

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
    let req = derive_required_validators_from_committee(&pks);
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
) -> ShareErasureAttestation {
    let payload = ShareErasureAttestationPayload {
        epoch_id: epoch,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: gen,
        validator_id: vid.to_string(),
        old_share_commitment: [comm_byte; 32],
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        assurance_level: ErasureAssuranceLevel::StorageVerified,
    };
    ShareErasureAttestation::sign(payload, sk).unwrap()
}

fn setup_two_generations(
    ch: [u8; 32],
) -> (
    GroupPublicKeys,
    BTreeMap<u64, Scalar>,
    GroupPublicKeys,
    BTreeMap<u64, Scalar>,
    [u8; 32],
) {
    let indices = [1u64, 2, 3, 4];
    let threshold = 3usize;
    let mut commits = Vec::new();
    let mut s0: BTreeMap<u64, Scalar> = indices.iter().map(|&j| (j, Scalar::from(0u64))).collect();
    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..threshold)
            .map(|k| scalar_from_seed(&[29u8; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, shares) = feldman_deal_participant(0, ch, dealer, &coeffs, 4);
        for (&j, s) in &shares {
            *s0.get_mut(&j).unwrap() += s;
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let g0 = aggregate_group_public_keys(0, ch, threshold, &indices, &commits, &qual).unwrap();

    let mut s1 = s0.clone();
    let mut dealer_commits = Vec::new();
    for &dealer in &indices {
        let tail = vec![
            scalar_from_seed(&[92u8; 32], &[dealer as u8, 1]),
            scalar_from_seed(&[92u8; 32], &[dealer as u8, 2]),
        ];
        let (c, deltas) = deal_zero_constant_reshare(dealer, &tail, 4);
        for (&j, d) in &deltas {
            *s1.get_mut(&j).unwrap() += d;
        }
        dealer_commits.push((dealer, c));
    }
    let (g1, commits_root) = apply_resharing_commitments(&g0, &indices, &dealer_commits).unwrap();
    assert_eq!(g0.group_pk, g1.group_pk);
    (g0, s0, g1, s1, commits_root)
}

#[test]
fn test1_distributed_rollback_blocked_by_external_hwm() {
    let db_v3 = std::env::temp_dir().join(format!("nexus_v029_v3_{}.db", std::process::id()));
    let snap_v3 = std::env::temp_dir().join(format!("nexus_v029_v3_snap_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_v3);
    let _ = std::fs::remove_file(&snap_v3);

    // V3 snapshot at gen = 0.
    {
        let store = SqliteStore::open(&db_v3).unwrap();
        store.save_consensus_meta("active_gen", &0u64).unwrap();
    }
    std::fs::copy(&db_v3, &snap_v3).unwrap();

    // Cluster rotates to gen = 1; external quorum anchor records HWM = 1.
    {
        let store = SqliteStore::open(&db_v3).unwrap();
        store.save_consensus_meta("active_gen", &1u64).unwrap();
    }
    let quorum_anchor = QuorumHwmAnchor { hwm: 1 };

    // V3 rolls back to its gen = 0 snapshot -> MUST be blocked on boot!
    std::fs::copy(&snap_v3, &db_v3).unwrap();
    let reopened = SqliteStore::open(&db_v3).unwrap();
    let v3_gen: u64 = reopened.load_consensus_meta("active_gen").unwrap().unwrap();
    assert_eq!(
        ErasureBarrierState::verify_against_external_anchor(v3_gen, &quorum_anchor).unwrap_err(),
        BlsError::BindingMismatch
    );

    let _ = std::fs::remove_file(&db_v3);
    let _ = std::fs::remove_file(&snap_v3);
    let _ = std::fs::remove_file(format!("{}-wal", db_v3.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_v3.display()));
}

#[test]
fn test2_and_test4_competing_certs_race_and_offline_validator() {
    let (sks, pks, req) = make_committee();
    let ch = domain_hash("NEXUS:V029:RACE", b"c0");
    let sid = [0x29u8; 32];

    let mut barrier = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req);
    barrier.prepare_resharing().unwrap();
    barrier.begin_erasure_pending().unwrap();

    // Test 4: V4 offline -> only 3/4 attestations collected -> activation MUST remain blocked!
    for (id, sk) in sks.iter().take(3) {
        barrier
            .submit_attestation(sign_att(0, ch, sid, 0, id, sk, 0x11), &pks)
            .unwrap();
    }
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);
    assert!(barrier.activate_new_generation(1).is_err());

    // V4 reconnects and submits attestation -> barrier completes!
    barrier
        .submit_attestation(sign_att(0, ch, sid, 0, &sks[3].0, &sks[3].1, 0x11), &pks)
        .unwrap();
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasureAttestationsCollected);

    // Test 2: Two valid but conflicting certificates race (0x11 vs 0x22).
    let cert_a = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, 0x11))
            .collect(),
    };
    let cert_b = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, 0x22))
            .collect(),
    };

    barrier
        .authorize_rotation_with_min_assurance(
            cert_a.clone(),
            &pks,
            ErasureAssuranceLevel::StorageVerified,
        )
        .unwrap();
    // Conflicting cert_b MUST be rejected (single authorized transition).
    assert!(barrier
        .authorize_rotation_with_min_assurance(
            cert_b,
            &pks,
            ErasureAssuranceLevel::StorageVerified,
        )
        .is_err());
    // Idempotent replay of cert_a succeeds.
    barrier
        .authorize_rotation_with_min_assurance(
            cert_a,
            &pks,
            ErasureAssuranceLevel::StorageVerified,
        )
        .unwrap();
    barrier.activate_new_generation(1).unwrap();
    assert_eq!(barrier.phase, RotationBarrierPhase::NewGenerationActive);
}

#[test]
fn test3_crash_consistency_every_phase_transition() {
    let (sks, pks, req) = make_committee();
    let ch = domain_hash("NEXUS:V029:CRASH", b"c0");
    let sid = [0x30u8; 32];
    let db = std::env::temp_dir().join(format!("nexus_v029_crash_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db);

    let persist_and_reopen = |b: &ErasureBarrierState| -> ErasureBarrierState {
        let store = SqliteStore::open(&db).unwrap();
        store.save_consensus_meta("b", b).unwrap();
        drop(store);
        let reopened = SqliteStore::open(&db).unwrap();
        reopened.load_consensus_meta("b").unwrap().unwrap()
    };

    let b = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req);
    let mut b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::OldGenerationActive);
    assert!(b.activate_new_generation(1).is_err());

    b.prepare_resharing().unwrap();
    let mut b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::ResharingPrepared);
    assert!(b.activate_new_generation(1).is_err());

    b.begin_erasure_pending().unwrap();
    let mut b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::ErasurePending);
    assert!(b.activate_new_generation(1).is_err());

    for (id, sk) in &sks {
        b.submit_attestation(sign_att(0, ch, sid, 0, id, sk, 0x33), &pks)
            .unwrap();
    }
    let mut b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::ErasureAttestationsCollected);
    assert!(b.activate_new_generation(1).is_err());

    let cert = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: sks
            .iter()
            .map(|(id, sk)| sign_att(0, ch, sid, 0, id, sk, 0x33))
            .collect(),
    };
    b.authorize_rotation_with_min_assurance(cert, &pks, ErasureAssuranceLevel::StorageVerified)
        .unwrap();
    let mut b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::RotationAuthorized);

    b.activate_new_generation(1).unwrap();
    let b = persist_and_reopen(&b);
    assert_eq!(b.phase, RotationBarrierPhase::NewGenerationActive);
    assert_eq!(b.highest_seen_generation, 1);

    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(format!("{}-wal", db.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db.display()));
}

#[test]
fn test5_and_test6_beacon_integration_and_post_rotation_backup_restore() {
    let (sks, pks, _) = make_committee();
    let ch = domain_hash("NEXUS:V029:BEACON", b"c0");
    let qual: BTreeSet<u64> = [1u64, 2, 3, 4].into_iter().collect();
    let (g0, s0, g1, s1, commits_root) = setup_two_generations(ch);
    let old_sid = [0xa0u8; 32];
    let new_sid = [0xb1u8; 32];
    let gpk_h = group_pk_hash(&g0.group_pk);

    // Build and atomically apply rotation certificate on V2.
    let payload = BlsShareRotationPayload {
        epoch_id: 0,
        committee_hash: ch,
        old_dkg_session_id: old_sid,
        new_dkg_session_id: new_sid,
        old_group_pk_hash: gpk_h,
        new_group_pk_hash: gpk_h,
        old_share_generation: 0,
        new_share_generation: 1,
        new_commitments_root: commits_root,
        new_qual_hash: reshare_qual_hash(&qual).unwrap(),
    };
    let votes: Vec<BlsShareRotationVote> = sks
        .iter()
        .take(3)
        .map(|(id, sk)| BlsShareRotationVote::sign(id.clone(), payload.clone(), sk).unwrap())
        .collect();
    let rot_cert = BlsShareRotationCertificate {
        payload,
        quorum_threshold: 3,
        votes,
    };
    let mut v2 = VersionedBlsState {
        share_generation: 0,
        dkg_session_id: old_sid,
        group: g0.clone(),
        secret_share: s0[&2],
        applied_cert: None,
    };
    v2.apply_rotation_atomic_checked(2, &rot_cert, g1.clone(), s1[&2], &pks)
        .unwrap();

    // Test 5a: Old gen=0 certificate MUST be rejected by active gen=1 verifier.
    let old_ctx = BeaconContext::new(0, ch, old_sid, 1, [0x44u8; 32]);
    let mut old_partials = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&old_ctx, s0[&idx]).unwrap();
        let pt = verify_context_partial(&g0.pk_shares[&idx], &old_ctx, &sig).unwrap();
        old_partials.insert(idx, pt);
    }
    let old_cert = combine_context_certificate(&g0, &old_ctx, &old_partials).unwrap();
    assert_eq!(
        verify_bls_certificate_for_committee(&old_cert, &g1.group_pk, 0, &ch, &new_sid, 3, &qual)
            .unwrap_err(),
        BlsError::BindingMismatch
    );

    // Test 6: V2 is restored from a pre-rotation backup holding old share `s0[&2]`,
    // and tries to sign a gen=1 BeaconContext -> VERIFIABLE CRYPTOGRAPHIC REJECTION
    // via bilinear pairing check against PK_{2,g1}!
    let new_ctx = BeaconContext::new(0, ch, new_sid, 2, [0x77u8; 32]);
    let restored_old_sig = sign_context_partial(&new_ctx, s0[&2]).unwrap();
    assert_eq!(
        verify_context_partial(&g1.pk_shares[&2], &new_ctx, &restored_old_sig).unwrap_err(),
        BlsError::InvalidSignature,
        "restored backup share MUST fail cryptographic pairing check against gen=1 PK_2"
    );

    // Honest gen=1 shares (V1, V3, V4) still produce a valid, verifiable gen=1 certificate.
    let mut new_partials = BTreeMap::new();
    for idx in [1u64, 3, 4] {
        let sig = sign_context_partial(&new_ctx, s1[&idx]).unwrap();
        let pt = verify_context_partial(&g1.pk_shares[&idx], &new_ctx, &sig).unwrap();
        new_partials.insert(idx, pt);
    }
    let new_cert = combine_context_certificate(&g1, &new_ctx, &new_partials).unwrap();
    verify_bls_certificate_for_committee(&new_cert, &g1.group_pk, 0, &ch, &new_sid, 3, &qual)
        .unwrap();
}
