//! NEXUS v0.25 — Independent Security Review (Empirical Vulnerability Hunting Suite).
//!
//! ZERO new protocol features are introduced in v0.25.
//! These tests actively probe the frozen `v0.24` (`248e357`) implementation across
//! all six review areas and **empirically demonstrate**:
//!   - real defects / missing checks (`SEC-01`..`SEC-06`) that SHOULD be remediated
//!     in future hardening milestones, AND
//!   - cryptographic / framing / storage defenses that currently hold.

use admission::{elect_committee, eligible_set_root, CommitteeConfig};
use crypto::{domain_hash, SigningKey};
use networking::{decode_frame, PeerIdentity, PeerRegistry, ValidatorLink, MAX_FRAME_BYTES};
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, build_bls_election_proof,
    combine_context_certificate, deal_zero_constant_reshare, decode_g1, decode_g2,
    feldman_deal_participant, scalar_from_seed, sign_context_partial, verify_bls_certificate,
    verify_bls_election_proof, verify_context_partial, BeaconContext, GroupPublicKeys,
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
fn area1_crypto_review_probes_and_real_defects() {
    let committee_hash = domain_hash("NEXUS:V025:COMM", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let (honest_group, shares, commits) = setup_dkg(0, committee_hash, 11);

    // SEC-01 (DEMONSTRATED): `aggregate_group_public_keys` does NOT reject duplicate dealer_index!
    let mut dup_commits = commits.clone();
    dup_commits.push(commits[0].clone()); // dealer 1 duplicated
    let dup_group =
        aggregate_group_public_keys(0, committee_hash, 3, &indices, &dup_commits, &qual)
            .expect("SEC-01: duplicate dealer_index silently accepted");
    assert_ne!(
        dup_group.group_pk, honest_group.group_pk,
        "SEC-01: duplicated dealer silently corrupted group_pk"
    );

    // SEC-02 (DEMONSTRATED): `aggregate_group_public_keys` does NOT verify that every index in `qual`
    // has a corresponding commitment present in `commits`!
    let partial_commits = vec![commits[0].clone()]; // only 1 of 4 commitments supplied
    let missing_commit_group =
        aggregate_group_public_keys(0, committee_hash, 3, &indices, &partial_commits, &qual)
            .expect("SEC-02: missing commitments for QUAL members silently accepted");
    assert_ne!(
        missing_commit_group.group_pk, honest_group.group_pk,
        "SEC-02: group_pk derived from incomplete QUAL commitments"
    );

    // SEC-03 (DEMONSTRATED): `apply_resharing_commitments` allows duplicate dealer_index
    // AND allows a single dealer (len == 1 < threshold) to perform resharing alone!
    let tail = vec![
        scalar_from_seed(&[22u8; 32], b"t1"),
        scalar_from_seed(&[22u8; 32], b"t2"),
    ];
    let (one_commit, _deltas) = deal_zero_constant_reshare(1, &tail, 4);
    let (single_dealer_group, _) =
        apply_resharing_commitments(&honest_group, &indices, &[(1, one_commit.clone())])
            .expect("SEC-03a: single dealer reshare silently accepted");
    assert_eq!(single_dealer_group.group_pk, honest_group.group_pk);
    assert_ne!(single_dealer_group.pk_shares[&1], honest_group.pk_shares[&1]);

    let (dup_reshare_group, _) = apply_resharing_commitments(
        &honest_group,
        &indices,
        &[(1, one_commit.clone()), (1, one_commit)],
    )
    .expect("SEC-03b: duplicate dealer in resharing silently accepted");
    assert_ne!(
        dup_reshare_group.pk_shares[&1], single_dealer_group.pk_shares[&1],
        "SEC-03b: duplicated reshare dealer doubled the delta"
    );

    // SEC-04 (DEMONSTRATED): `verify_bls_certificate` checks cardinality & uniqueness of
    // `signer_indices` but does NOT validate that indices belong to the active committee.
    let session_id = domain_hash("NEXUS:V025:SESS", b"s0");
    let ctx = BeaconContext::new(0, committee_hash, session_id, 1, [0x42u8; 32]);
    let mut partials = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares[&idx]).unwrap();
        let pt = verify_context_partial(&honest_group.pk_shares[&idx], &ctx, &sig).unwrap();
        partials.insert(idx, pt);
    }
    let mut cert = combine_context_certificate(&honest_group, &ctx, &partials).unwrap();
    cert.signer_indices = vec![999, 1000, 1001]; // fabricated out-of-committee attribution
    verify_bls_certificate(&cert, &honest_group.group_pk, 0, &committee_hash, &session_id, 3)
        .expect("SEC-04: fabricated out-of-committee signer_indices silently accepted");

    // POSITIVE CONTROLS: identity points rejected by decode_g1 / decode_g2.
    let mut g1_inf = [0u8; 48];
    g1_inf[0] = 0xc0;
    assert!(decode_g1(&g1_inf).is_err(), "G1 identity must be rejected");
    let mut g2_inf = [0u8; 96];
    g2_inf[0] = 0xc0;
    assert!(decode_g2(&g2_inf).is_err(), "G2 identity must be rejected");
}

#[test]
fn area2_mobile_adversary_erasure_vs_retained_shares() {
    let committee_hash = domain_hash("NEXUS:V025:MOB", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let (group_g0, shares_g0, _) = setup_dkg(0, committee_hash, 31);

    // Perform a valid proactive resharing from gen=0 -> gen=1 (PK_old == PK_new).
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
    let (group_g1, _) =
        apply_resharing_commitments(&group_g0, &indices, &dealer_commits).unwrap();
    assert_eq!(group_g0.group_pk, group_g1.group_pk);

    let ctx = BeaconContext::new(0, committee_hash, [0x11u8; 32], 1, [0x77u8; 32]);

    // Case A (With strict share erasure): compromising V1 in gen=0 and V2 in gen=1
    // yields incompatible shares; combining them CANNOT pass pairing verification against PK_new.
    let s1_old = sign_context_partial(&ctx, shares_g0[&1]).unwrap();
    assert!(
        verify_context_partial(&group_g1.pk_shares[&1], &ctx, &s1_old).is_err(),
        "old share from gen=0 must be rejected against gen=1 PK_j"
    );

    // Case B (Without erasure of old shares — mobile adversary key recovery DEMONSTRATED):
    // Because PK_old == PK_new, if nodes retain old shares on disk/RAM without zeroization,
    // an adversary compromising 1 validator per epoch across 3 epochs (V1@t0, V2@t1, V3@t2)
    // accumulates 3 valid gen=0 shares and forges a valid certificate under the CURRENT group_pk!
    let mut stolen_g0 = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares_g0[&idx]).unwrap();
        let pt = verify_context_partial(&group_g0.pk_shares[&idx], &ctx, &sig).unwrap();
        stolen_g0.insert(idx, pt);
    }
    let forged_under_current_pk =
        combine_context_certificate(&group_g0, &ctx, &stolen_g0).unwrap();
    verify_bls_certificate(
        &forged_under_current_pk,
        &group_g1.group_pk, // CURRENT group public key!
        0,
        &committee_hash,
        &[0x11u8; 32],
        3,
    )
    .expect("mobile adversary without erasure forges valid signature under current group_pk");
}

#[test]
fn area3_long_range_and_election_root_binding() {
    let prev_keys: BTreeMap<String, _> = (1..=4)
        .map(|i| {
            let sk = SigningKey::from_bytes(&[i as u8; 32]);
            (format!("V{i}"), sk.verifying_key().to_bytes())
        })
        .collect();
    let prev_committee = CommitteeConfig::new(0, prev_keys.clone(), 1).unwrap();
    let committee_hash = domain_hash("NEXUS:V025:E", b"c0");
    let session_id = [0x99u8; 32];
    let (group, shares, _) = setup_dkg(0, committee_hash, 55);

    // Manipulated candidate set containing 2 Sybils substituted for honest candidates.
    let mut manipulated_eligible = prev_keys.clone();
    manipulated_eligible.remove("V4");
    manipulated_eligible.insert(
        "SYBIL_A".into(),
        SigningKey::from_bytes(&[91u8; 32]).verifying_key().to_bytes(),
    );
    let disq = BTreeSet::new();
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

    // SEC-05 (DEMONSTRATED): `verify_bls_election_proof` lacks an external trusted
    // `expected_eligible_set_root` parameter — it recomputes the root from `proof.eligible_candidates`
    // itself, so a self-consistent manipulated set passes if BLS signed its root.
    verify_bls_election_proof(
        &proof,
        &prev_committee,
        1,
        &group.group_pk,
        &committee_hash,
        &session_id,
        3,
        &disq,
    )
    .expect("SEC-05: self-referential eligible_set_root accepted without external cutoff root");

    // Verify deterministic election differs from the honest set root.
    let honest_root = eligible_set_root(0, &prev_keys).unwrap();
    assert_ne!(honest_root, manip_root);
    let _ = elect_committee(&prev_committee, &prev_keys, &disq, &[0u8; 32]).unwrap();
}

#[test]
fn area4_and_area5_concentration_eclipse_and_framing() {
    // Area 4: HHI illusion without real-world operator ownership data.
    // 4 distinct cryptographic keys look maximally decentralized: 4 * (0.25)^2 = 0.25.
    let key_shares = [0.25_f64, 0.25, 0.25, 0.25];
    let hhi_keys: f64 = key_shares.iter().map(|s| s * s).sum();
    assert!((hhi_keys - 0.25).abs() < 1e-9);

    // If 1 real-world operator controls 3 of 4 keys (enough to hit quorum t=3!),
    // effective operator HHI jumps to 0.75^2 + 0.25^2 = 0.625.
    let op_shares = [0.75_f64, 0.25];
    let hhi_operators: f64 = op_shares.iter().map(|s| s * s).sum();
    assert!((hhi_operators - 0.625).abs() < 1e-9);
    assert!(hhi_operators > 2.0 * hhi_keys);

    // Area 5 — SEC-06 (DEMONSTRATED): `PeerRegistry::eclipse_health(f + 1)` returns `true`
    // even when both authenticated validator IDs are operated by the SAME entity/ASN.
    let sk1 = SigningKey::from_bytes(&[10u8; 32]);
    let sk2 = SigningKey::from_bytes(&[11u8; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let mut auth = BTreeMap::new();
    auth.insert("OP_A_NODE_1".into(), pk1);
    auth.insert("OP_A_NODE_2".into(), pk2);

    let mut reg = PeerRegistry::new(0, auth, 8);
    let p1 = PeerIdentity::from_seed([20u8; 32]);
    let p2 = PeerIdentity::from_seed([21u8; 32]);
    let l1 = ValidatorLink::create("OP_A_NODE_1", &sk1, pk1, &p1, 0).unwrap();
    let l2 = ValidatorLink::create("OP_A_NODE_2", &sk2, pk2, &p2, 0).unwrap();
    reg.register_authenticated(&l1).unwrap();
    reg.register_authenticated(&l2).unwrap();

    assert!(
        reg.eclipse_health(2),
        "SEC-06: eclipse_health(f+1) cannot detect single-operator ownership of distinct keys"
    );

    // Positive framing DoS controls: empty, truncated, and oversized frames are rejected.
    assert!(decode_frame(&[]).is_err());
    assert!(decode_frame(&[0, 0, 0, 10, 1, 2]).is_err());
    let oversized_len = (MAX_FRAME_BYTES as u32) + 1;
    assert!(decode_frame(&oversized_len.to_be_bytes()).is_err());
}

#[test]
fn area6_storage_security_corruption_fail_closed() {
    let dir = std::env::temp_dir().join(format!(
        "nexus_v025_storage_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&dir);

    {
        let store = SqliteStore::open(&dir).expect("open sqlite store");
        store
            .save_consensus_meta("v025_probe", &"ok".to_string())
            .expect("write meta");
    }

    // Controlled file truncation/corruption must fail closed on reopen/read.
    std::fs::write(&dir, b"not a valid sqlite database header!!!").unwrap();
    let reopen = SqliteStore::open(&dir);
    let failed_closed = match reopen {
        Err(_) => true,
        Ok(s) => s.load_consensus_meta::<String>("v025_probe").is_err(),
    };
    let _ = std::fs::remove_file(&dir);
    let _ = std::fs::remove_file(dir.with_extension("db-wal"));
    let _ = std::fs::remove_file(dir.with_extension("db-shm"));
    assert!(failed_closed, "corrupted SQLite file must fail closed");
}
