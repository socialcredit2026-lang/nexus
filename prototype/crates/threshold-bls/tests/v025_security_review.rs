//! NEXUS v0.26 — Security Review Remediation Regression Suite.
//!
//! Confirms that every defect empirically demonstrated in `v0.25` (`SEC-01`–`SEC-07`)
//! now **fails closed** (and that positive controls remain intact).

use admission::{eligible_set_root, CommitteeConfig};
use crypto::{domain_hash, SigningKey};
use networking::{decode_frame, PeerIdentity, PeerRegistry, ValidatorLink, MAX_FRAME_BYTES};
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, build_bls_election_proof,
    combine_context_certificate, deal_zero_constant_reshare, decode_g1, decode_g2,
    feldman_deal_participant, group_pk_hash, reshare_qual_hash, scalar_from_seed,
    sign_context_partial, verify_bls_certificate, verify_bls_certificate_for_committee,
    verify_bls_election_proof_with_root, verify_context_partial, BeaconContext, BlsError,
    BlsShareRotationCertificate, BlsShareRotationPayload, BlsShareRotationVote, GroupPublicKeys,
    VersionedBlsState,
};

fn setup_dkg(
    epoch_id: u64,
    committee_hash: [u8; 32],
    seed_byte: u8,
) -> (GroupPublicKeys, BTreeMap<u64, Scalar>, Vec<threshold_bls::FeldmanCommitment>) {
    let indices = [1u64, 2, 3, 4];
    let threshold = 3usize;
    let mut commits = Vec::new();
    let mut shares_by_member: BTreeMap<u64, Scalar> =
        indices.iter().map(|&j| (j, Scalar::from(0u64))).collect();

    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..threshold)
            .map(|k| scalar_from_seed(&[seed_byte; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, shares) = feldman_deal_participant(epoch_id, committee_hash, dealer, &coeffs, 4);
        for (&j, s) in &shares {
            *shares_by_member.get_mut(&j).unwrap() += s;
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let group =
        aggregate_group_public_keys(epoch_id, committee_hash, threshold, &indices, &commits, &qual)
            .expect("valid Feldman DKG");
    (group, shares_by_member, commits)
}

#[test]
fn sec01_to_sec04_crypto_and_attribution_fail_closed() {
    let committee_hash = domain_hash("NEXUS:V026:COMM", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let (honest_group, shares, commits) = setup_dkg(0, committee_hash, 11);

    // SEC-01 FIX: duplicate dealer_index MUST be rejected.
    let mut dup_commits = commits.clone();
    dup_commits.push(commits[0].clone());
    assert_eq!(
        aggregate_group_public_keys(0, committee_hash, 3, &indices, &dup_commits, &qual)
            .unwrap_err(),
        BlsError::DuplicateShareIndex(1)
    );

    // SEC-02 FIX: missing commitments for QUAL members MUST be rejected.
    let partial_commits = vec![commits[0].clone()];
    assert!(matches!(
        aggregate_group_public_keys(0, committee_hash, 3, &indices, &partial_commits, &qual),
        Err(BlsError::UnknownShareIndex(_))
    ));

    // SEC-03 FIX: single dealer resharing AND duplicate dealer MUST be rejected.
    let tail = vec![
        scalar_from_seed(&[22u8; 32], b"t1"),
        scalar_from_seed(&[22u8; 32], b"t2"),
    ];
    let (one_commit, _) = deal_zero_constant_reshare(1, &tail, 4);
    assert_eq!(
        apply_resharing_commitments(&honest_group, &indices, &[(1, one_commit.clone())])
            .unwrap_err(),
        BlsError::InsufficientThreshold { got: 1, needed: 3 }
    );
    assert_eq!(
        apply_resharing_commitments(
            &honest_group,
            &indices,
            &[(1, one_commit.clone()), (1, one_commit.clone())]
        )
        .unwrap_err(),
        BlsError::DuplicateShareIndex(1)
    );
    assert_eq!(
        apply_resharing_commitments(&honest_group, &indices, &[(99, one_commit)]).unwrap_err(),
        BlsError::UnknownShareIndex(99)
    );

    // SEC-04 FIX: out-of-committee signer_indices rejected by verify_bls_certificate_for_committee,
    // and index 0 rejected by verify_bls_certificate.
    let session_id = domain_hash("NEXUS:V026:SESS", b"s0");
    let ctx = BeaconContext::new(0, committee_hash, session_id, 1, [0x42u8; 32]);
    let mut partials = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares[&idx]).unwrap();
        let pt = verify_context_partial(&honest_group.pk_shares[&idx], &ctx, &sig).unwrap();
        partials.insert(idx, pt);
    }
    let mut cert = combine_context_certificate(&honest_group, &ctx, &partials).unwrap();
    cert.signer_indices = vec![999, 1000, 1001];
    assert_eq!(
        verify_bls_certificate_for_committee(
            &cert,
            &honest_group.group_pk,
            0,
            &committee_hash,
            &session_id,
            3,
            &qual,
        )
        .unwrap_err(),
        BlsError::UnknownShareIndex(999)
    );
    cert.signer_indices = vec![0, 1, 2];
    assert_eq!(
        verify_bls_certificate(&cert, &honest_group.group_pk, 0, &committee_hash, &session_id, 3)
            .unwrap_err(),
        BlsError::UnknownShareIndex(0)
    );

    // Positive controls: identity points rejected.
    let mut g1_inf = [0u8; 48];
    g1_inf[0] = 0xc0;
    assert!(decode_g1(&g1_inf).is_err());
    let mut g2_inf = [0u8; 96];
    g2_inf[0] = 0xc0;
    assert!(decode_g2(&g2_inf).is_err());
}

#[test]
fn sec07_checked_rotation_rejects_mismatched_share_and_zeroizes_old() {
    let committee_hash = domain_hash("NEXUS:V026:SEC07", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let (group_g0, shares_g0, _) = setup_dkg(0, committee_hash, 31);

    let mut dealer_commits = Vec::new();
    let mut shares_g1 = shares_g0.clone();
    for &dealer in &indices {
        let tail = vec![
            scalar_from_seed(&[41u8; 32], &[dealer as u8, 1]),
            scalar_from_seed(&[41u8; 32], &[dealer as u8, 2]),
        ];
        let (c, deltas) = deal_zero_constant_reshare(dealer, &tail, 4);
        for (&j, d) in &deltas {
            *shares_g1.get_mut(&j).unwrap() += d;
        }
        dealer_commits.push((dealer, c));
    }
    let (group_g1, commits_root) =
        apply_resharing_commitments(&group_g0, &indices, &dealer_commits).unwrap();

    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, _> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();

    let old_sid = [0x10u8; 32];
    let new_sid = [0x20u8; 32];
    let gpk_h = group_pk_hash(&group_g0.group_pk);
    let payload = BlsShareRotationPayload {
        epoch_id: 0,
        committee_hash,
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
    let cert = BlsShareRotationCertificate {
        payload,
        quorum_threshold: 3,
        votes,
    };

    let mut v1 = VersionedBlsState {
        share_generation: 0,
        dkg_session_id: old_sid,
        group: group_g0,
        secret_share: shares_g0[&1],
        applied_cert: None,
    };

    // Wrong share (V2's share handed to V1) MUST fail closed!
    assert_eq!(
        v1.apply_rotation_atomic_checked(1, &cert, group_g1.clone(), shares_g1[&2], &pks)
            .unwrap_err(),
        BlsError::InvalidFeldmanShare { share_index: 1 }
    );
    assert_eq!(v1.share_generation, 0, "state must remain unchanged on error");

    // Matching share succeeds and atomically advances generation.
    v1.apply_rotation_atomic_checked(1, &cert, group_g1, shares_g1[&1], &pks)
        .unwrap();
    assert_eq!(v1.share_generation, 1);
    assert_eq!(v1.secret_share, shares_g1[&1]);
}

#[test]
fn sec05_election_proof_with_external_root_fails_closed() {
    let prev_keys: BTreeMap<String, _> = (1..=4)
        .map(|i| {
            let sk = SigningKey::from_bytes(&[i as u8; 32]);
            (format!("V{i}"), sk.verifying_key().to_bytes())
        })
        .collect();
    let prev_committee = CommitteeConfig::new(0, prev_keys.clone(), 1).unwrap();
    let committee_hash = domain_hash("NEXUS:V026:E", b"c0");
    let session_id = [0x99u8; 32];
    let (group, shares, _) = setup_dkg(0, committee_hash, 55);

    let disq = BTreeSet::new();
    let honest_root = eligible_set_root(0, &prev_keys).unwrap();

    let mut manipulated_eligible = prev_keys.clone();
    manipulated_eligible.remove("V4");
    manipulated_eligible.insert(
        "SYBIL_A".into(),
        SigningKey::from_bytes(&[91u8; 32]).verifying_key().to_bytes(),
    );
    let manip_root = eligible_set_root(0, &manipulated_eligible).unwrap();

    let ctx = BeaconContext::new(0, committee_hash, session_id, 1, manip_root);
    let mut partials = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares[&idx]).unwrap();
        let pt = verify_context_partial(&group.pk_shares[&idx], &ctx, &sig).unwrap();
        partials.insert(idx, pt);
    }
    let beacon_cert = combine_context_certificate(&group, &ctx, &partials).unwrap();
    let proof =
        build_bls_election_proof(&prev_committee, &manipulated_eligible, &disq, beacon_cert)
            .unwrap();

    // SEC-05 FIX: enforcing external honest cutoff root MUST reject the manipulated proof!
    assert_eq!(
        verify_bls_election_proof_with_root(
            &proof,
            &prev_committee,
            1,
            &honest_root,
            &group.group_pk,
            &committee_hash,
            &session_id,
            3,
            &disq,
        )
        .unwrap_err(),
        BlsError::BindingMismatch
    );
}

#[test]
fn sec06_operator_aware_eclipse_health_and_framing() {
    let sk1 = SigningKey::from_bytes(&[10u8; 32]);
    let sk2 = SigningKey::from_bytes(&[11u8; 32]);
    let sk3 = SigningKey::from_bytes(&[12u8; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let pk3 = sk3.verifying_key().to_bytes();

    let mut auth = BTreeMap::new();
    auth.insert("OP_A_NODE_1".into(), pk1);
    auth.insert("OP_A_NODE_2".into(), pk2);
    auth.insert("OP_B_NODE_1".into(), pk3);

    let mut reg = PeerRegistry::new(0, auth, 8);
    let p1 = PeerIdentity::from_seed([20u8; 32]);
    let p2 = PeerIdentity::from_seed([21u8; 32]);
    let p3 = PeerIdentity::from_seed([22u8; 32]);
    reg.register_authenticated(&ValidatorLink::create("OP_A_NODE_1", &sk1, pk1, &p1, 0).unwrap())
        .unwrap();
    reg.register_authenticated(&ValidatorLink::create("OP_A_NODE_2", &sk2, pk2, &p2, 0).unwrap())
        .unwrap();

    // SEC-06 FIX: without operator metadata, eclipse_health_operators MUST fail closed.
    assert!(!reg.eclipse_health_operators(2));

    // Same operator controlling 2 keys MUST fail closed!
    reg.set_validator_operator("OP_A_NODE_1", "OP_A");
    reg.set_validator_operator("OP_A_NODE_2", "OP_A");
    assert!(!reg.eclipse_health_operators(2));

    // Adding a genuinely distinct operator satisfies min_independent_operators = 2.
    reg.register_authenticated(&ValidatorLink::create("OP_B_NODE_1", &sk3, pk3, &p3, 0).unwrap())
        .unwrap();
    reg.set_validator_operator("OP_B_NODE_1", "OP_B");
    assert!(reg.eclipse_health_operators(2));

    // Positive framing DoS controls remain intact.
    assert!(decode_frame(&[]).is_err());
    assert!(decode_frame(&[0, 0, 0, 10, 1, 2]).is_err());
    let oversized_len = (MAX_FRAME_BYTES as u32) + 1;
    assert!(decode_frame(&oversized_len.to_be_bytes()).is_err());
}

#[test]
fn area6_storage_security_corruption_fail_closed() {
    let dir = std::env::temp_dir().join(format!("nexus_v026_storage_{}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    {
        let store = SqliteStore::open(&dir).expect("open sqlite store");
        store
            .save_consensus_meta("v026_probe", &"ok".to_string())
            .expect("write meta");
    }
    std::fs::write(&dir, b"not a valid sqlite database header!!!").unwrap();
    let reopen = SqliteStore::open(&dir);
    let failed_closed = match reopen {
        Err(_) => true,
        Ok(s) => s.load_consensus_meta::<String>("v026_probe").is_err(),
    };
    let _ = std::fs::remove_file(&dir);
    let _ = std::fs::remove_file(dir.with_extension("db-wal"));
    let _ = std::fs::remove_file(dir.with_extension("db-shm"));
    assert!(failed_closed, "corrupted SQLite file must fail closed");
}
