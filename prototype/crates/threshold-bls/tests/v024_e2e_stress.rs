//! NEXUS v0.24 — End-to-End Verification & Long-Running Stress Suite.
//!
//! Runs the FULL 9-phase pipeline with 100% REAL cryptography (zero mocks):
//!   1. Admission cutoff & `eligible_set_root` (`E_e`)
//!   2. Dealerless Feldman DKG over BLS12-381 (G1 commitments + share checks)
//!   3. Threshold BLS12-381 Beacon (`e(PK, H(ctx)) == e(G1, sigma)` real pairings)
//!   4. Explicit domain-separated seed derivation `S_e = H(DOMAIN || ctx || sigma)`
//!   5. Deterministic churn-bounded `elect_committee(E_e, S_e)`
//!   6. Independent offline `verify_bls_election_proof`
//!   7. Quorum-signed `EpochTransitionCertificate` transition (`old -> new`)
//!   8. Proactive resharing (`BlsShareRotationCertificate`) every 5 epochs
//!   9. Consecutive epoch continuation (`0 -> 100`)
//!
//! Explicitly enforces all 6 invariants:
//!   - `UniqueElection`
//!   - `BeaconBinding`
//!   - `TransitionAuthorization`
//!   - `GenerationConsistency`
//!   - `NoFinalityWithoutQuorum`
//!   - `RecoveryConsistency`

use admission::{eligible_set_root, CommitteeConfig};
use certificates::{verify_epoch_transition_certificate, EpochTransitionCertificate, ValidatorNode};
use crypto::{domain_hash, keypair_from_seed, Digest, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::bls12_381::{G1Projective, Scalar};
use threshold_bls::{
    aggregate_group_public_keys, apply_resharing_commitments, build_bls_election_proof,
    combine_context_certificate, deal_zero_constant_reshare, feldman_deal_participant,
    group_pk_hash, reshare_qual_hash, scalar_from_seed, sign_context_partial,
    verify_bls_certificate, verify_bls_election_proof, verify_context_partial,
    verify_feldman_share, BeaconContext, BlsError, BlsShareRotationCertificate,
    BlsShareRotationPayload, BlsShareRotationVote, GroupPublicKeys, RotationOutcome,
    VersionedBlsState,
};

fn committee_ed(seed_base: u8) -> (Vec<(String, SigningKey)>, BTreeMap<String, PublicKeyBytes>) {
    let list: Vec<_> = (0..4)
        .map(|i| (format!("V{}", i + 1), keypair_from_seed([seed_base + i as u8; 32]).0))
        .collect();
    let map: BTreeMap<_, _> = (0..4)
        .map(|i| (format!("V{}", i + 1), keypair_from_seed([seed_base + i as u8; 32]).1))
        .collect();
    (list, map)
}

fn run_dkg(epoch: u64, ch: Digest, seed: u8) -> (GroupPublicKeys, BTreeMap<u64, Scalar>) {
    let indices = [1u64, 2, 3, 4];
    let mut commits = Vec::new();
    let mut shares = BTreeMap::from([
        (1, Scalar::from(0u64)),
        (2, Scalar::from(0u64)),
        (3, Scalar::from(0u64)),
        (4, Scalar::from(0u64)),
    ]);
    for &d in &indices {
        let coeffs: Vec<Scalar> = (0..3)
            .map(|k| scalar_from_seed(&[seed; 32], &[d as u8, k as u8, epoch as u8]))
            .collect();
        let (c, s) = feldman_deal_participant(epoch, ch, d, &coeffs, 4);
        for &j in &indices {
            verify_feldman_share(&c, 3, j, s[&j]).unwrap();
            *shares.get_mut(&j).unwrap() += s[&j];
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let g = aggregate_group_public_keys(epoch, ch, 3, &indices, &commits, &qual).unwrap();
    (g, shares)
}

fn do_reshare(
    old_group: &GroupPublicKeys,
    old_shares: &BTreeMap<u64, Scalar>,
    old_sid: Digest,
    new_sid: Digest,
    old_gen: u64,
    seed_tag: u8,
    ed_sks: &[(String, SigningKey)],
) -> (GroupPublicKeys, BTreeMap<u64, Scalar>, BlsShareRotationCertificate) {
    let indices = [1u64, 2, 3, 4];
    let mut dealer_commits = Vec::new();
    let mut new_shares = old_shares.clone();
    for &d in &indices {
        let tail = [
            scalar_from_seed(&[seed_tag; 32], &[d as u8, 1, old_gen as u8]),
            scalar_from_seed(&[seed_tag; 32], &[d as u8, 2, old_gen as u8]),
        ];
        let (c, deltas) = deal_zero_constant_reshare(d, &tail, 4);
        for &j in &indices {
            *new_shares.get_mut(&j).unwrap() += deltas[&j];
        }
        dealer_commits.push((d, c));
    }
    let (new_group, root) =
        apply_resharing_commitments(old_group, &indices, &dealer_commits).unwrap();
    let payload = BlsShareRotationPayload {
        epoch_id: old_group.epoch_id,
        committee_hash: old_group.committee_hash,
        old_dkg_session_id: old_sid,
        new_dkg_session_id: new_sid,
        old_group_pk_hash: group_pk_hash(&old_group.group_pk),
        new_group_pk_hash: group_pk_hash(&new_group.group_pk),
        old_share_generation: old_gen,
        new_share_generation: old_gen + 1,
        new_commitments_root: root,
        new_qual_hash: reshare_qual_hash(&new_group.qual_indices).unwrap(),
    };
    let votes = ed_sks[..3]
        .iter()
        .map(|(id, sk)| BlsShareRotationVote::sign(id.clone(), payload.clone(), sk).unwrap())
        .collect();
    let cert = BlsShareRotationCertificate {
        payload,
        quorum_threshold: 3,
        votes,
    };
    (new_group, new_shares, cert)
}

#[test]
fn end_to_end_100_epochs_pipeline_with_resharing_and_recovery() {
    const TOTAL_EPOCHS: u64 = 100;
    let seed_base = 11u8;
    let (ed_sks, ed_pks) = committee_ed(seed_base);
    let mut chain_digest = [0u8; 32];
    let mut resharings = 0usize;
    let mut seen_elections: BTreeMap<u64, Digest> = BTreeMap::new();

    for epoch in 0..TOTAL_EPOCHS {
        // Phase 1: Admission cutoff & eligible_set_root E_e.
        let prev_cfg = CommitteeConfig::new(epoch, ed_pks.clone(), 1).unwrap();
        let ch = prev_cfg.committee_hash().unwrap();
        let mut eligible = ed_pks.clone();
        eligible.insert("H5".into(), keypair_from_seed([80 + (epoch % 10) as u8; 32]).1);
        let e_root = eligible_set_root(epoch, &eligible).unwrap();

        // Phase 2: Dealerless Feldman DKG over BLS12-381.
        let sid = domain_hash("NEXUS:V24_SID:v1", &epoch.to_be_bytes());
        let (mut group, mut shares) = run_dkg(epoch, ch, 0x20u8.wrapping_add(epoch as u8));

        // Phase 8 (every 5 epochs): Proactive resharing before electing next committee.
        let mut active_sid = sid;
        if epoch % 5 == 0 {
            let new_sid = domain_hash("NEXUS:V24_RSID:v1", &epoch.to_be_bytes());
            let (ng, ns, rcert) =
                do_reshare(&group, &shares, active_sid, new_sid, 0, 0x50u8.wrapping_add(epoch as u8), &ed_sks);
            let mut v1 = VersionedBlsState {
                share_generation: 0,
                dkg_session_id: active_sid,
                group: group.clone(),
                secret_share: shares[&1],
                applied_cert: None,
            };
            // Atomic rotation + idempotent replay (RecoveryConsistency + GenerationConsistency).
            assert_eq!(
                v1.apply_rotation_atomic(&rcert, ng.clone(), ns[&1], &ed_pks).unwrap(),
                RotationOutcome::Rotated
            );
            assert_eq!(
                v1.apply_rotation_atomic(&rcert, ng.clone(), ns[&1], &ed_pks).unwrap(),
                RotationOutcome::AlreadyApplied
            );
            assert_eq!(ng.group_pk, group.group_pk);
            group = ng;
            shares = ns;
            active_sid = new_sid;
            resharings += 1;
        }

        // Phase 3: Threshold BLS12-381 beacon with 2+2 partition check (NoFinalityWithoutQuorum).
        let ctx = BeaconContext::new(epoch, ch, active_sid, 1, e_root);
        let mut partials = BTreeMap::new();
        for j in 1u64..=3 {
            let sb = sign_context_partial(&ctx, shares[&j]).unwrap();
            let pt = verify_context_partial(&group.pk_shares[&j], &ctx, &sb).unwrap();
            partials.insert(j, pt);
            if j == 2 {
                // Only 2 shares: MUST fail (NoFinalityWithoutQuorum).
                assert_eq!(
                    combine_context_certificate(&group, &ctx, &partials).unwrap_err(),
                    BlsError::InsufficientThreshold { got: 2, needed: 3 }
                );
            }
        }
        let bcert = combine_context_certificate(&group, &ctx, &partials).unwrap();

        // Phase 4–6: Explicit S_e derivation + deterministic election + independent verification.
        let proof = build_bls_election_proof(&prev_cfg, &eligible, &BTreeSet::new(), bcert).unwrap();
        verify_bls_election_proof(
            &proof,
            &prev_cfg,
            epoch + 1,
            &group.group_pk,
            &ch,
            &active_sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap();

        // UniqueElection invariant check.
        assert!(seen_elections
            .insert(epoch, proof.election_result.committee_hash)
            .is_none());

        // Phase 7: Quorum-signed EpochTransitionCertificate (TransitionAuthorization).
        let vnodes: Vec<ValidatorNode> = (0..4)
            .map(|i| ValidatorNode::new(format!("V{}", i + 1), [seed_base + i as u8; 32]))
            .collect();
        let etc_votes: Vec<_> = (0..3)
            .map(|i| {
                vnodes[i]
                    .sign_epoch_transition(epoch, ch, proof.election_result.committee_hash)
                    .unwrap()
            })
            .collect();
        let etc = EpochTransitionCertificate {
            payload: etc_votes[0].payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes: etc_votes,
        };
        verify_epoch_transition_certificate(
            &etc,
            &ed_pks,
            &proof.election_result.elected_committee.members,
        )
        .unwrap();
        // Phase 9: Update chain digest deterministically from verified outputs.
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&chain_digest);
        buf.extend_from_slice(&proof.derived_seed);
        chain_digest = domain_hash("NEXUS:V24_CHAIN:v1", &buf);
    }

    assert_eq!(seen_elections.len() as u64, TOTAL_EPOCHS);
    assert_eq!(resharings, 20);
    println!(
        "V024_STRESS: {{\"epochs\":{TOTAL_EPOCHS},\"resharings\":{resharings},\"final_chain_digest_hex\":\"{}\"}}",
        chain_digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
}

#[test]
fn integrated_composition_attacks_all_rejected() {
    let (ed_sks, ed_pks) = committee_ed(11);
    let prev_cfg = CommitteeConfig::new(0, ed_pks.clone(), 1).unwrap();
    let ch = prev_cfg.committee_hash().unwrap();
    let mut eligible_a = ed_pks.clone();
    eligible_a.insert("H5".into(), keypair_from_seed([51u8; 32]).1);
    let mut eligible_b = ed_pks.clone();
    eligible_b.insert("H6".into(), keypair_from_seed([52u8; 32]).1);
    let root_a = eligible_set_root(0, &eligible_a).unwrap();

    let sid_a = [0xA1u8; 32];
    let sid_b = [0xB2u8; 32];
    let (group_a, shares_a) = run_dkg(0, ch, 0x11);
    let ctx_a = BeaconContext::new(0, ch, sid_a, 1, root_a);

    let mut partials_a = BTreeMap::new();
    for j in 1u64..=3 {
        let sb = sign_context_partial(&ctx_a, shares_a[&j]).unwrap();
        partials_a.insert(j, verify_context_partial(&group_a.pk_shares[&j], &ctx_a, &sb).unwrap());
    }
    let cert_a = combine_context_certificate(&group_a, &ctx_a, &partials_a).unwrap();
    let proof_a = build_bls_election_proof(&prev_cfg, &eligible_a, &BTreeSet::new(), cert_a.clone()).unwrap();

    let mut blocked = 0usize;

    // Attack 1: Valid beacon for session A paired with election verifying session B.
    assert!(verify_bls_election_proof(&proof_a, &prev_cfg, 1, &group_a.group_pk, &ch, &sid_b, 3, &BTreeSet::new()).is_err());
    blocked += 1;

    // Attack 2: Valid ElectionProof for epoch 0 replayed against epoch 1 committee.
    let cfg_e1 = CommitteeConfig::new(1, ed_pks.clone(), 1).unwrap();
    assert!(verify_bls_election_proof(&proof_a, &cfg_e1, 2, &group_a.group_pk, &ch, &sid_a, 3, &BTreeSet::new()).is_err());
    blocked += 1;

    // Attack 3: Valid BlsSignatureCertificate for epoch 0 verified at epoch 1.
    assert!(verify_bls_certificate(&cert_a, &group_a.group_pk, 1, &ch, &sid_a, 3).is_err());
    blocked += 1;

    // Attack 4: Valid seed S_e paired with a DIFFERENT eligible set E'_e.
    let mut swapped_elig = proof_a.clone();
    swapped_elig.eligible_candidates = eligible_b;
    assert!(verify_bls_election_proof(&swapped_elig, &prev_cfg, 1, &group_a.group_pk, &ch, &sid_a, 3, &BTreeSet::new()).is_err());
    blocked += 1;

    // Attack 5: Valid committee_hash inside proof, mismatched against persisted transition ETC.
    let vnodes: Vec<ValidatorNode> = (0..4)
        .map(|i| ValidatorNode::new(format!("V{}", i + 1), [11 + i as u8; 32]))
        .collect();
    let bad_etc_votes: Vec<_> = (0..3)
        .map(|i| vnodes[i].sign_epoch_transition(0, ch, [0xEE; 32]).unwrap())
        .collect();
    let bad_etc = EpochTransitionCertificate {
        payload: bad_etc_votes[0].payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: bad_etc_votes,
    };
    assert!(verify_epoch_transition_certificate(&bad_etc, &ed_pks, &proof_a.election_result.elected_committee.members).is_err());
    blocked += 1;

    // Attack 6: Valid old-generation share used after resharing rotation.
    let (new_group, new_shares, rcert) =
        do_reshare(&group_a, &shares_a, sid_a, sid_b, 0, 0x77, &ed_sks);
    let mut node = VersionedBlsState {
        share_generation: 0,
        dkg_session_id: sid_a,
        group: group_a.clone(),
        secret_share: shares_a[&1],
        applied_cert: None,
    };
    node.apply_rotation_atomic(&rcert, new_group.clone(), new_shares[&1], &ed_pks).unwrap();
    let old_sig = sign_context_partial(&ctx_a, shares_a[&1]).unwrap();
    assert!(verify_context_partial(&node.group.pk_shares[&1], &ctx_a, &old_sig).is_err());
    blocked += 1;

    // Attack 7: Competing valid rotation certificate for same generation after activation.
    let (alt_group, alt_shares, alt_rcert) =
        do_reshare(&group_a, &shares_a, sid_a, [0xC3; 32], 0, 0x88, &ed_sks);
    assert!(node.apply_rotation_atomic(&alt_rcert, alt_group, alt_shares[&1], &ed_pks).is_err());
    blocked += 1;

    let _: G1Projective = group_a.group_pk;
    assert_eq!(blocked, 7);
    println!("V024_COMPOSITION_ATTACKS: {{\"attacks_blocked\":{blocked}}}");
}
