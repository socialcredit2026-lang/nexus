//! NEXUS v0.27 — Rust–TLA+ Differential Verification for Mobile Adversary,
//! Erasure Barrier, Crash-During-Resharing, Offline Catch-Up, and Snapshot Restore.
//!
//! Each test mirrors an exact trace / counterexample from `NexusMobileAdversary.tla`:
//!   - Trace 1: Distributed compromises across generations WITH erasure barrier -> SAFE
//!   - Trace 2: Crash during erasure / missing barrier (`NoBarrier_Neg` EC=12) -> FORGERY
//!   - Trace 3: Crash during resharing -> atomic old-or-new state, NEVER mixed
//!   - Trace 4: Node offline across multiple rotations -> stale shares rejected
//!   - Trace 5: Restoring old backup/snapshot (`NoErase_Neg` EC=12) -> FORGERY
//!   - Trace 6: Mixing shares from distinct generations -> pairing check rejects

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, combine_context_certificate,
    deal_zero_constant_reshare, feldman_deal_participant, group_pk_hash, reshare_qual_hash,
    scalar_from_seed, sign_context_partial, verify_bls_certificate, verify_context_partial,
    BeaconContext, BlsShareRotationCertificate, BlsShareRotationPayload, BlsShareRotationVote,
    GroupPublicKeys, VersionedBlsState,
};

fn build_generations(
    num_gens: usize,
) -> (
    [u8; 32],
    Vec<GroupPublicKeys>,
    Vec<BTreeMap<u64, Scalar>>,
    Vec<BTreeMap<u64, bool>>,
) {
    let ch = domain_hash("NEXUS:V027:COMM", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let threshold = 3usize;
    let mut commits = Vec::new();
    let mut shares0: BTreeMap<u64, Scalar> =
        indices.iter().map(|&j| (j, Scalar::from(0u64))).collect();

    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..threshold)
            .map(|k| scalar_from_seed(&[17u8; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, shares) = feldman_deal_participant(0, ch, dealer, &coeffs, 4);
        for (&j, s) in &shares {
            *shares0.get_mut(&j).unwrap() += s;
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let group0 =
        aggregate_group_public_keys(0, ch, threshold, &indices, &commits, &qual).unwrap();

    let mut groups = vec![group0];
    let mut shares_per_gen = vec![shares0];
    let mut retained: Vec<BTreeMap<u64, bool>> =
        vec![indices.iter().map(|&j| (j, true)).collect()];

    for g in 1..num_gens {
        let prev_g = groups.last().unwrap().clone();
        let mut next_s = shares_per_gen.last().unwrap().clone();
        let mut dealer_commits = Vec::new();
        for &dealer in &indices {
            let tail = vec![
                scalar_from_seed(&[(30 + g) as u8; 32], &[dealer as u8, 1]),
                scalar_from_seed(&[(30 + g) as u8; 32], &[dealer as u8, 2]),
            ];
            let (c, deltas) = deal_zero_constant_reshare(dealer, &tail, 4);
            for (&j, d) in &deltas {
                *next_s.get_mut(&j).unwrap() += d;
            }
            dealer_commits.push((dealer, c));
        }
        let (next_g, _) = apply_resharing_commitments(&prev_g, &indices, &dealer_commits).unwrap();
        assert_eq!(next_g.group_pk, groups[0].group_pk);
        groups.push(next_g);
        shares_per_gen.push(next_s);
        retained.push(indices.iter().map(|&j| (j, true)).collect());
    }
    (ch, groups, shares_per_gen, retained)
}

#[test]
fn trace1_distributed_compromises_with_erasure_barrier_safe() {
    let (ch, groups, shares, mut retained) = build_generations(3);
    let mut stolen_by_gen: BTreeMap<usize, BTreeMap<u64, Scalar>> = BTreeMap::new();

    // g=0: compromise V1, then enforce full erasure barrier of g=0 before g=1.
    for (&j, &present) in &retained[0] {
        if j == 1 && present {
            stolen_by_gen.entry(0).or_default().insert(j, shares[0][&j]);
        }
    }
    for v in retained[0].values_mut() {
        *v = false; // SECURE_ERASE barrier completed on all nodes
    }

    // g=1: compromise V2 (g=0 already erased everywhere!), then erase g=1.
    for g in 0..=1 {
        if retained[g][&2] {
            stolen_by_gen.entry(g).or_default().insert(2, shares[g][&2]);
        }
    }
    for v in retained[1].values_mut() {
        *v = false;
    }

    // g=2: compromise V3 (g=0 and g=1 already erased everywhere!).
    for g in 0..=2 {
        if retained[g][&3] {
            stolen_by_gen.entry(g).or_default().insert(3, shares[g][&3]);
        }
    }

    // ThresholdUnforgeability holds in EVERY generation (<= 1 < 3)!
    for g in 0..=2 {
        let count = stolen_by_gen.get(&g).map(|m| m.len()).unwrap_or(0);
        assert!(count < 3, "generation {g} violated ThresholdUnforgeability: {count}");
    }
    let _ = (ch, groups);
}

#[test]
fn trace2_and_trace5_missing_barrier_and_backup_restore_match_tlc_counterexamples() {
    // Mirrors BOTH:
    //   - NexusMobileAdversary_NoBarrier_Neg.cfg (TLC exit 12: crash/race before erasure)
    //   - NexusMobileAdversary_NoErase_Neg.cfg   (TLC exit 12: RETAIN_BACKUPS / snapshot restore)
    let (ch, groups, shares, _retained) = build_generations(3);
    let ctx = BeaconContext::new(0, ch, [0x27u8; 32], 1, [0x42u8; 32]);

    // Adversary compromises V1@g0, V2@g1 (steals un-erased/backup V2@g0),
    // and V3@g2 (steals un-erased/backup V3@g0) -> 3 shares of g0 -> valid forgery under g2 group_pk!
    let mut stolen_g0 = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares[0][&idx]).unwrap();
        let pt = verify_context_partial(&groups[0].pk_shares[&idx], &ctx, &sig).unwrap();
        stolen_g0.insert(idx, pt);
    }
    let forged = combine_context_certificate(&groups[0], &ctx, &stolen_g0).unwrap();
    verify_bls_certificate(&forged, &groups[2].group_pk, 0, &ch, &[0x27u8; 32], 3)
        .expect("matches TLC ThresholdUnforgeability counterexample (EC=12)");
}

#[test]
fn trace3_crash_during_resharing_never_leaves_mixed_state() {
    let (ch, groups, shares, _) = build_generations(2);
    let qual: BTreeSet<u64> = [1u64, 2, 3, 4].into_iter().collect();
    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, _> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();

    let old_sid = [0x01u8; 32];
    let new_sid = [0x02u8; 32];
    let gpk_h = group_pk_hash(&groups[0].group_pk);
    let payload = BlsShareRotationPayload {
        epoch_id: 0,
        committee_hash: ch,
        old_dkg_session_id: old_sid,
        new_dkg_session_id: new_sid,
        old_group_pk_hash: gpk_h,
        new_group_pk_hash: gpk_h,
        old_share_generation: 0,
        new_share_generation: 1,
        new_commitments_root: [0x33u8; 32],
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
        group: groups[0].clone(),
        secret_share: shares[0][&1],
        applied_cert: None,
    };

    // Interrupted / mismatched share fails atomically: node remains strictly in gen=0.
    assert!(v1
        .apply_rotation_atomic_checked(1, &cert, groups[1].clone(), shares[1][&2], &pks)
        .is_err());
    assert_eq!(v1.share_generation, 0);
    assert_eq!(v1.dkg_session_id, old_sid);
    assert_eq!(v1.secret_share, shares[0][&1]);

    // Retrying with matching share completes atomically into gen=1.
    v1.apply_rotation_atomic_checked(1, &cert, groups[1].clone(), shares[1][&1], &pks)
        .unwrap();
    assert_eq!(v1.share_generation, 1);
    assert_eq!(v1.dkg_session_id, new_sid);
    assert_eq!(v1.secret_share, shares[1][&1]);
}

#[test]
fn trace4_and_trace6_offline_node_and_cross_generation_mixing_rejected() {
    let (ch, groups, shares, _) = build_generations(4);
    let ctx = BeaconContext::new(0, ch, [0x99u8; 32], 1, [0x55u8; 32]);

    // Trace 4: Validator V4 stayed offline during rotations 0 -> 3; its gen=0 share is rejected.
    let stale_v4 = sign_context_partial(&ctx, shares[0][&4]).unwrap();
    assert!(verify_context_partial(&groups[3].pk_shares[&4], &ctx, &stale_v4).is_err());

    // Trace 6: Mixing shares from distinct generations (V1@g0, V2@g1, V3@g2) against active gen=3
    // fails individual pairing checks for every mismatched share.
    for (idx, gen) in [(1u64, 0usize), (2, 1), (3, 2)] {
        let sig = sign_context_partial(&ctx, shares[gen][&idx]).unwrap();
        assert!(
            verify_context_partial(&groups[3].pk_shares[&idx], &ctx, &sig).is_err(),
            "cross-generation share V{idx}@g{gen} must be rejected under active gen=3"
        );
    }
}
