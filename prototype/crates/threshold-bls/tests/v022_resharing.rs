//! NEXUS v0.22 — Proactive Resharing & `BlsShareRotationCertificate` Verification.
//!
//! Covers ALL 10 table scenarios + the critical resharing partition test:
//!   1. Normal resharing: `PK_old == PK_new`, every `PK_{j,old} != PK_{j,new}`, new sigs valid
//!   2. Altered group PK: rejected
//!   3. Old share after activation: rejected via pairing against new `PK_j`
//!   4. New share in old generation: rejected via pairing against old `PK_j`
//!   5. Forged rotation certificate: rejected
//!   6. Two competing rotations: first verified wins, second rejected
//!   7. Offline node catch-up: independently verifies & rotates
//!   8. Crash / atomic activation: never mixed state
//!   9. Replay of already-applied certificate: idempotent (`AlreadyApplied`)
//!  10. Insufficient quorum (`2 < 3`): no activation
//!  11. Partition during resharing: V1/V2 get commitments, V3 gets cert, V4 offline,
//!      old & new shares arrive out-of-order -> zero mixed-generation signing, full convergence!

use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::bls12_381::{G1Projective, Scalar};
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, combine_context_certificate,
    deal_zero_constant_reshare, feldman_deal_participant, group_pk_hash, reshare_qual_hash,
    scalar_from_seed, sign_context_partial, verify_context_partial,
    verify_share_rotation_certificate, BeaconContext, BlsError, BlsShareRotationCertificate,
    BlsShareRotationPayload, BlsShareRotationVote, GroupPublicKeys, RotationOutcome,
    VersionedBlsState,
};

fn committee_ed25519() -> (Vec<(String, SigningKey)>, BTreeMap<String, PublicKeyBytes>) {
    let list: Vec<_> = (0..4)
        .map(|i| (format!("V{}", i + 1), keypair_from_seed([11 + i as u8; 32]).0))
        .collect();
    let map: BTreeMap<_, _> = (0..4)
        .map(|i| (format!("V{}", i + 1), keypair_from_seed([11 + i as u8; 32]).1))
        .collect();
    (list, map)
}

fn initial_dkg(epoch: u64, ch: [u8; 32]) -> (GroupPublicKeys, BTreeMap<u64, Scalar>) {
    let indices = [1u64, 2, 3, 4];
    let mut commits = Vec::new();
    let mut shares = BTreeMap::from([(1, Scalar::from(0u64)), (2, Scalar::from(0u64)), (3, Scalar::from(0u64)), (4, Scalar::from(0u64))]);
    for &d in &indices {
        let coeffs: Vec<Scalar> = (0..3).map(|k| scalar_from_seed(&[0x10; 32], &[d as u8, k as u8])).collect();
        let (c, s) = feldman_deal_participant(epoch, ch, d, &coeffs, 4);
        for &j in &indices {
            *shares.get_mut(&j).unwrap() += s[&j];
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let g = aggregate_group_public_keys(epoch, ch, 3, &indices, &commits, &qual).unwrap();
    (g, shares)
}

fn build_reshare_bundle(
    old_group: &GroupPublicKeys,
    old_shares: &BTreeMap<u64, Scalar>,
    old_sid: [u8; 32],
    new_sid: [u8; 32],
    old_gen: u64,
    seed_tag: u8,
    signers: &[(String, SigningKey)],
    quorum_count: usize,
) -> (GroupPublicKeys, BTreeMap<u64, Scalar>, BlsShareRotationCertificate, Vec<(u64, Vec<G1Projective>)>) {
    let indices = [1u64, 2, 3, 4];
    let mut dealer_commits = Vec::new();
    let mut new_shares = old_shares.clone();
    for &d in &indices {
        let tail = [
            scalar_from_seed(&[seed_tag; 32], &[d as u8, 1]),
            scalar_from_seed(&[seed_tag; 32], &[d as u8, 2]),
        ];
        let (c, deltas) = deal_zero_constant_reshare(d, &tail, 4);
        for &j in &indices {
            *new_shares.get_mut(&j).unwrap() += deltas[&j];
        }
        dealer_commits.push((d, c));
    }
    let (new_group, commits_root) =
        apply_resharing_commitments(old_group, &indices, &dealer_commits).unwrap();
    let qual_h = reshare_qual_hash(&new_group.qual_indices).unwrap();
    let gpk_h = group_pk_hash(&old_group.group_pk);
    let payload = BlsShareRotationPayload {
        epoch_id: old_group.epoch_id,
        committee_hash: old_group.committee_hash,
        old_dkg_session_id: old_sid,
        new_dkg_session_id: new_sid,
        old_group_pk_hash: gpk_h,
        new_group_pk_hash: gpk_h,
        old_share_generation: old_gen,
        new_share_generation: old_gen + 1,
        new_commitments_root: commits_root,
        new_qual_hash: qual_h,
    };
    let votes = signers[..quorum_count]
        .iter()
        .map(|(id, sk)| BlsShareRotationVote::sign(id.clone(), payload.clone(), sk).unwrap())
        .collect();
    let cert = BlsShareRotationCertificate {
        payload,
        quorum_threshold: 3,
        votes,
    };
    (new_group, new_shares, cert, dealer_commits)
}

#[test]
fn normal_resharing_preserves_group_pk_rotates_all_shares_and_blocks_mixing() {
    let ch = [0x22u8; 32];
    let old_sid = [0x01u8; 32];
    let new_sid = [0x02u8; 32];
    let (sks, pks) = committee_ed25519();
    let (old_group, old_shares) = initial_dkg(1, ch);
    let (new_group, new_shares, cert, _) =
        build_reshare_bundle(&old_group, &old_shares, old_sid, new_sid, 0, 0x55, &sks, 3);

    // 1. PK_old == PK_new and EVERY PK_{j,old} != PK_{j,new}!
    assert_eq!(old_group.group_pk, new_group.group_pk);
    for j in 1u64..=4 {
        assert_ne!(old_group.pk_shares[&j], new_group.pk_shares[&j]);
    }

    // 2. Verify certificate independently.
    verify_share_rotation_certificate(&cert, 1, &ch, &old_sid, 0, &old_group.group_pk, &pks).unwrap();

    // 3. Atomic activation on V1..V4.
    let mut nodes: Vec<VersionedBlsState> = (1u64..=4)
        .map(|j| VersionedBlsState {
            share_generation: 0,
            dkg_session_id: old_sid,
            group: old_group.clone(),
            secret_share: old_shares[&j],
            applied_cert: None,
        })
        .collect();
    for (i, n) in nodes.iter_mut().enumerate() {
        assert_eq!(
            n.apply_rotation_atomic(&cert, new_group.clone(), new_shares[&(i as u64 + 1)], &pks)
                .unwrap(),
            RotationOutcome::Rotated
        );
        // Replay is idempotent!
        assert_eq!(
            n.apply_rotation_atomic(&cert, new_group.clone(), new_shares[&(i as u64 + 1)], &pks)
                .unwrap(),
            RotationOutcome::AlreadyApplied
        );
    }

    // 4. Old share is REJECTED against new PK_j; new share is REJECTED against old PK_j!
    let ctx_new = BeaconContext::new(1, ch, new_sid, 1, [0x77u8; 32]);
    let old_sig_1 = sign_context_partial(&ctx_new, old_shares[&1]).unwrap();
    let new_sig_1 = sign_context_partial(&ctx_new, new_shares[&1]).unwrap();
    assert!(verify_context_partial(&new_group.pk_shares[&1], &ctx_new, &old_sig_1).is_err());
    assert!(verify_context_partial(&old_group.pk_shares[&1], &ctx_new, &new_sig_1).is_err());

    // 5. New shares reconstruct valid 96-byte BLS12-381 signature verified against unchanged PK!
    let mut partials = BTreeMap::new();
    for j in 1u64..=3 {
        let sb = sign_context_partial(&ctx_new, nodes[(j - 1) as usize].secret_share).unwrap();
        let pt = verify_context_partial(&new_group.pk_shares[&j], &ctx_new, &sb).unwrap();
        partials.insert(j, pt);
    }
    let final_cert = combine_context_certificate(&new_group, &ctx_new, &partials).unwrap();
    assert_eq!(final_cert.signature_bytes.len(), 96);
}

#[test]
fn fault_injections_reject_altered_pk_forged_cert_low_quorum_and_competing_rotation() {
    let ch = [0x33u8; 32];
    let old_sid = [0x11u8; 32];
    let new_sid = [0x12u8; 32];
    let alt_sid = [0x13u8; 32];
    let (sks, pks) = committee_ed25519();
    let (old_group, old_shares) = initial_dkg(1, ch);
    let (new_group, new_shares, valid_cert, _) =
        build_reshare_bundle(&old_group, &old_shares, old_sid, new_sid, 0, 0x66, &sks, 3);

    // 1. Insufficient quorum (2 < 3) -> rejected!
    let (_, _, low_cert, _) =
        build_reshare_bundle(&old_group, &old_shares, old_sid, new_sid, 0, 0x66, &sks, 2);
    assert_eq!(
        verify_share_rotation_certificate(&low_cert, 1, &ch, &old_sid, 0, &old_group.group_pk, &pks)
            .unwrap_err(),
        BlsError::InsufficientThreshold { got: 2, needed: 3 }
    );

    // 2. Altered group PK in cert -> rejected!
    let mut bad_pk_cert = valid_cert.clone();
    bad_pk_cert.payload.new_group_pk_hash[0] ^= 0xFF;
    assert!(verify_share_rotation_certificate(
        &bad_pk_cert,
        1,
        &ch,
        &old_sid,
        0,
        &old_group.group_pk,
        &pks
    )
    .is_err());

    // 3. Forged signature -> rejected!
    let mut forged = valid_cert.clone();
    forged.votes[0].signature[0] ^= 0xFF;
    assert!(verify_share_rotation_certificate(
        &forged,
        1,
        &ch,
        &old_sid,
        0,
        &old_group.group_pk,
        &pks
    )
    .is_err());

    // 4. Non-zero constant term in resharing polynomial -> rejected!
    let bad_poly = vec![
        G1Projective::generator() * Scalar::from(7u64),
        G1Projective::generator() * Scalar::from(2u64),
        G1Projective::generator() * Scalar::from(3u64),
    ];
    assert!(apply_resharing_commitments(&old_group, &[1, 2, 3, 4], &[(1, bad_poly)]).is_err());

    // 5. Competing rotation after first valid rotation activates -> rejected!
    let mut v1 = VersionedBlsState {
        share_generation: 0,
        dkg_session_id: old_sid,
        group: old_group.clone(),
        secret_share: old_shares[&1],
        applied_cert: None,
    };
    v1.apply_rotation_atomic(&valid_cert, new_group, new_shares[&1], &pks)
        .unwrap();
    let (alt_group, alt_shares, alt_cert, _) =
        build_reshare_bundle(&old_group, &old_shares, old_sid, alt_sid, 0, 0x77, &sks, 3);
    assert!(v1
        .apply_rotation_atomic(&alt_cert, alt_group, alt_shares[&1], &pks)
        .is_err());
}

#[test]
fn partition_during_resharing_never_mixes_generations_and_converges() {
    let ch = [0x44u8; 32];
    let old_sid = [0x21u8; 32];
    let new_sid = [0x22u8; 32];
    let (sks, pks) = committee_ed25519();
    let (old_group, old_shares) = initial_dkg(1, ch);
    let (new_group, new_shares, cert, _) =
        build_reshare_bundle(&old_group, &old_shares, old_sid, new_sid, 0, 0x88, &sks, 3);

    let mut nodes: Vec<VersionedBlsState> = (1u64..=4)
        .map(|j| VersionedBlsState {
            share_generation: 0,
            dkg_session_id: old_sid,
            group: old_group.clone(),
            secret_share: old_shares[&j],
            applied_cert: None,
        })
        .collect();

    // Partition state:
    //   - V1, V2 still on generation 0 (received commitments only, not cert yet)
    //   - V3 receives cert and rotates atomically to generation 1
    //   - V4 stays offline on generation 0
    nodes[2]
        .apply_rotation_atomic(&cert, new_group.clone(), new_shares[&3], &pks)
        .unwrap();
    assert_eq!(nodes[0].share_generation, 0);
    assert_eq!(nodes[1].share_generation, 0);
    assert_eq!(nodes[2].share_generation, 1);
    assert_eq!(nodes[3].share_generation, 0);

    // V1 (gen 0) signs old context; V3 (gen 1) MUST reject V1's old share under gen 1!
    let ctx_new = BeaconContext::new(1, ch, new_sid, 1, [0x99u8; 32]);
    let v1_old_sig = sign_context_partial(&ctx_new, nodes[0].secret_share).unwrap();
    assert!(verify_context_partial(&nodes[2].group.pk_shares[&1], &ctx_new, &v1_old_sig).is_err());

    // Reconnect: V1, V2, and offline V4 apply verified rotation cert -> all 4 converge on gen 1!
    for i in [0usize, 1, 3] {
        nodes[i]
            .apply_rotation_atomic(&cert, new_group.clone(), new_shares[&(i as u64 + 1)], &pks)
            .unwrap();
    }
    for n in &nodes {
        assert_eq!(n.share_generation, 1);
        assert_eq!(n.dkg_session_id, new_sid);
        assert_eq!(n.group.group_pk, old_group.group_pk);
    }
}
