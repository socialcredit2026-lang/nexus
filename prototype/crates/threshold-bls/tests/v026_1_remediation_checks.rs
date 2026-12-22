//! NEXUS v0.26.1 — Four Targeted Remediation Verification Checks.
//!
//! 1. SEC-01/02: Permutation & substitution invariance for `aggregate_group_public_keys`.
//! 2. SEC-04: Historical committee certificates rejected after multiple rotations.
//! 3. SEC-06: Authenticated operator attestations prevent alias-based bypass of
//!    `eclipse_health_operators`; self-declared peer signatures are rejected.
//! 4. SEC-07: Progressive mobile adversary across 10 resharing generations —
//!    explicitly contrasting punctual erasure (safe) vs retained old shares (key recovery).

use crypto::{domain_hash, SigningKey};
use networking::{AttestedOperatorRecord, PeerIdentity, PeerRegistry, ValidatorLink};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, combine_context_certificate,
    deal_zero_constant_reshare, feldman_deal_participant, scalar_from_seed, sign_context_partial,
    verify_bls_certificate, verify_bls_certificate_for_committee, verify_context_partial,
    BeaconContext, BlsError, FeldmanCommitment, GroupPublicKeys,
};

fn setup_dkg(
    epoch_id: u64,
    committee_hash: [u8; 32],
    seed_byte: u8,
) -> (GroupPublicKeys, BTreeMap<u64, Scalar>, Vec<FeldmanCommitment>) {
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
            .unwrap();
    (group, shares_by_member, commits)
}

#[test]
fn check1_sec01_sec02_permutation_and_substitution_invariance() {
    let ch = domain_hash("NEXUS:V0261:PERM", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let (baseline, _, commits) = setup_dkg(0, ch, 7);

    // Generate all 24 permutations of [0, 1, 2, 3] and assert identical group_pk & pk_shares.
    fn permute(items: &mut [usize], start: usize, out: &mut Vec<Vec<usize>>) {
        if start == items.len() {
            out.push(items.to_vec());
            return;
        }
        for i in start..items.len() {
            items.swap(start, i);
            permute(items, start + 1, out);
            items.swap(start, i);
        }
    }
    let mut perms = Vec::new();
    permute(&mut [0, 1, 2, 3], 0, &mut perms);
    assert_eq!(perms.len(), 24);

    for p in &perms {
        let ordered: Vec<FeldmanCommitment> = p.iter().map(|&i| commits[i].clone()).collect();
        let g = aggregate_group_public_keys(0, ch, 3, &indices, &ordered, &qual).unwrap();
        assert_eq!(g.group_pk, baseline.group_pk);
        assert_eq!(g.pk_shares, baseline.pk_shares);
    }

    // Extra dealer NOT in QUAL must be ignored deterministically (same result).
    let (extra_commit, _) = feldman_deal_participant(
        0,
        ch,
        99,
        &[
            scalar_from_seed(&[99u8; 32], b"a"),
            scalar_from_seed(&[99u8; 32], b"b"),
            scalar_from_seed(&[99u8; 32], b"c"),
        ],
        4,
    );
    let mut with_extra = commits.clone();
    with_extra.push(extra_commit);
    let g_extra = aggregate_group_public_keys(0, ch, 3, &indices, &with_extra, &qual).unwrap();
    assert_eq!(g_extra.group_pk, baseline.group_pk);

    // Duplicate commitment for a QUAL dealer -> rejected.
    let mut dup = commits.clone();
    dup.push(commits[2].clone());
    assert_eq!(
        aggregate_group_public_keys(0, ch, 3, &indices, &dup, &qual).unwrap_err(),
        BlsError::DuplicateShareIndex(3)
    );

    // Missing commitment for a QUAL dealer -> rejected.
    let missing: Vec<FeldmanCommitment> = commits[..3].to_vec();
    assert_eq!(
        aggregate_group_public_keys(0, ch, 3, &indices, &missing, &qual).unwrap_err(),
        BlsError::UnknownShareIndex(4)
    );

    // Substitution with wrong epoch binding -> rejected.
    let mut wrong_epoch = commits.clone();
    wrong_epoch[1].epoch_id = 1;
    assert_eq!(
        aggregate_group_public_keys(0, ch, 3, &indices, &wrong_epoch, &qual).unwrap_err(),
        BlsError::BindingMismatch
    );
}

#[test]
fn check2_sec04_historical_committee_rejected_after_multiple_rotations() {
    let qual: BTreeSet<u64> = [1u64, 2, 3, 4].into_iter().collect();
    let mut committees = Vec::new();
    for ep in 0u64..=3 {
        let ch = domain_hash("NEXUS:V0261:HIST", &ep.to_be_bytes());
        let sid = domain_hash("NEXUS:V0261:SID", &ep.to_be_bytes());
        let (group, shares, _) = setup_dkg(ep, ch, (10 + ep) as u8);
        committees.push((ep, ch, sid, group, shares));
    }

    // Active committee is epoch 3.
    let (active_ep, active_ch, active_sid, active_group, _) = &committees[3];

    // Valid certificates from EVERY historical committee (ep 0, 1, 2) MUST be rejected
    // by the active epoch 3 verifier even though signer_indices [1,2,3] overlap!
    for (old_ep, old_ch, old_sid, old_group, old_shares) in &committees[..3] {
        let ctx = BeaconContext::new(*old_ep, *old_ch, *old_sid, 1, [0x55u8; 32]);
        let mut partials = BTreeMap::new();
        for idx in [1u64, 2, 3] {
            let sig = sign_context_partial(&ctx, old_shares[&idx]).unwrap();
            let pt = verify_context_partial(&old_group.pk_shares[&idx], &ctx, &sig).unwrap();
            partials.insert(idx, pt);
        }
        let old_cert = combine_context_certificate(old_group, &ctx, &partials).unwrap();
        // Still valid strictly in its own historical epoch context:
        verify_bls_certificate_for_committee(
            &old_cert,
            &old_group.group_pk,
            *old_ep,
            old_ch,
            old_sid,
            3,
            &qual,
        )
        .unwrap();
        // MUST be rejected when presented to the active epoch 3 endpoint:
        assert_eq!(
            verify_bls_certificate_for_committee(
                &old_cert,
                &active_group.group_pk,
                *active_ep,
                active_ch,
                active_sid,
                3,
                &qual,
            )
            .unwrap_err(),
            BlsError::BindingMismatch
        );
    }
}

#[test]
fn check3_sec06_attested_operator_blocks_aliasing_and_self_declaration() {
    let authority_sk = SigningKey::from_bytes(&[0xaa; 32]);
    let authority_pk = authority_sk.verifying_key().to_bytes();
    let op_a_entity_pk = SigningKey::from_bytes(&[0xb1; 32]).verifying_key().to_bytes();
    let op_b_entity_pk = SigningKey::from_bytes(&[0xb2; 32]).verifying_key().to_bytes();

    let sk1 = SigningKey::from_bytes(&[1u8; 32]);
    let sk2 = SigningKey::from_bytes(&[2u8; 32]);
    let sk3 = SigningKey::from_bytes(&[3u8; 32]);
    let pk1 = sk1.verifying_key().to_bytes();
    let pk2 = sk2.verifying_key().to_bytes();
    let pk3 = sk3.verifying_key().to_bytes();

    let mut auth = BTreeMap::new();
    auth.insert("V1".into(), pk1);
    auth.insert("V2".into(), pk2);
    auth.insert("V3".into(), pk3);

    let mut reg = PeerRegistry::new(0, auth, 8);
    let p1 = PeerIdentity::from_seed([11u8; 32]);
    let p2 = PeerIdentity::from_seed([12u8; 32]);
    let p3 = PeerIdentity::from_seed([13u8; 32]);
    reg.register_authenticated(&ValidatorLink::create("V1", &sk1, pk1, &p1, 0).unwrap())
        .unwrap();
    reg.register_authenticated(&ValidatorLink::create("V2", &sk2, pk2, &p2, 0).unwrap())
        .unwrap();

    // Self-declared peer signature masquerading as attestation authority -> REJECTED.
    let self_att = AttestedOperatorRecord::sign(0, "V2", op_b_entity_pk, "FAKE_OP_B", &sk2).unwrap();
    assert!(reg.register_attested_operator(&self_att, &authority_pk).is_err());

    // Even with TWO different alias strings ("ALIAS_ALPHA", "ALIAS_BETA"), same canonical
    // operator_entity_key collapses to ONE entity -> eclipse_health_attested_operators(2) == false!
    let att1 = AttestedOperatorRecord::sign(0, "V1", op_a_entity_pk, "ALIAS_ALPHA", &authority_sk)
        .unwrap();
    let att2 = AttestedOperatorRecord::sign(0, "V2", op_a_entity_pk, "ALIAS_BETA", &authority_sk)
        .unwrap();
    reg.register_attested_operator(&att1, &authority_pk).unwrap();
    reg.register_attested_operator(&att2, &authority_pk).unwrap();
    assert!(
        !reg.eclipse_health_attested_operators(2),
        "aliased keys belonging to same operator entity must NOT pass diversity check"
    );

    // Adding a genuinely distinct attested operator entity satisfies min = 2.
    reg.register_authenticated(&ValidatorLink::create("V3", &sk3, pk3, &p3, 0).unwrap())
        .unwrap();
    let att3 = AttestedOperatorRecord::sign(0, "V3", op_b_entity_pk, "OP_B", &authority_sk)
        .unwrap();
    reg.register_attested_operator(&att3, &authority_pk).unwrap();
    assert!(reg.eclipse_health_attested_operators(2));
}

#[test]
fn check4_sec07_mobile_adversary_across_10_generations() {
    let ch = domain_hash("NEXUS:V0261:MOB10", b"ep0");
    let indices = [1u64, 2, 3, 4];
    let (group0, shares0, _) = setup_dkg(0, ch, 61);

    let mut groups = vec![group0];
    let mut shares_per_gen = vec![shares0];

    // Perform 10 consecutive proactive resharing rotations (gen 0 -> gen 10).
    for g in 1u64..=10 {
        let prev_group = groups.last().unwrap().clone();
        let mut next_shares = shares_per_gen.last().unwrap().clone();
        let mut dealer_commits = Vec::new();
        for &dealer in &indices {
            let tail = vec![
                scalar_from_seed(&[(70 + g) as u8; 32], &[dealer as u8, 1]),
                scalar_from_seed(&[(70 + g) as u8; 32], &[dealer as u8, 2]),
            ];
            let (c, deltas) = deal_zero_constant_reshare(dealer, &tail, 4);
            for (&j, d) in &deltas {
                *next_shares.get_mut(&j).unwrap() += d;
            }
            dealer_commits.push((dealer, c));
        }
        let (next_group, _) =
            apply_resharing_commitments(&prev_group, &indices, &dealer_commits).unwrap();
        assert_eq!(next_group.group_pk, groups[0].group_pk);
        groups.push(next_group);
        shares_per_gen.push(next_shares);
    }

    let ctx = BeaconContext::new(0, ch, [0x77u8; 32], 1, [0x88u8; 32]);

    // Case A (With punctual erasure after every generation):
    // Adversary compromises V1@g0, V2@g2, V3@g5, V4@g8 (4 DIFFERENT validators across time!).
    // Against ANY single generation (e.g. gen 10), every stale share fails individual pairing check.
    let compromised = [(1u64, 0usize), (2, 2), (3, 5), (4, 8)];
    for (idx, gen) in compromised {
        let stale_sig = sign_context_partial(&ctx, shares_per_gen[gen][&idx]).unwrap();
        assert!(
            verify_context_partial(&groups[10].pk_shares[&idx], &ctx, &stale_sig).is_err(),
            "stale share V{idx}@g{gen} must not validate against gen 10 PK_j"
        );
    }

    // Case B (Without erasure — retained gen=0 shares still exist on compromised disks):
    // Adversary steals V1@g0 (t=0), V2@g0 (t=2), V3@g0 (t=5) and forges a valid signature
    // under the CURRENT gen=10 group_pk because PK_old == PK_new!
    let mut stolen_g0 = BTreeMap::new();
    for idx in [1u64, 2, 3] {
        let sig = sign_context_partial(&ctx, shares_per_gen[0][&idx]).unwrap();
        let pt = verify_context_partial(&groups[0].pk_shares[&idx], &ctx, &sig).unwrap();
        stolen_g0.insert(idx, pt);
    }
    let forged = combine_context_certificate(&groups[0], &ctx, &stolen_g0).unwrap();
    verify_bls_certificate(&forged, &groups[10].group_pk, 0, &ch, &[0x77u8; 32], 3)
        .expect("demonstrates why retained old shares break mobile-adversary security");
}
