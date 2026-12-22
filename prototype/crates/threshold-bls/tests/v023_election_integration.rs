//! NEXUS v0.23 — Threshold BLS12-381 Beacon → Committee Election Integration Tests.
//!
//! Covers all 5 acceptance criteria & 3 indispensable adversarial scenarios:
//!   1. End-to-end flow: `Admission cutoff E_e -> Certified DKG -> BLS12-381 Beacon
//!      -> S_e = H(NEXUS:BEACON_OUTPUT:v1 || BeaconContext || sigma_e)
//!      -> Deterministic elect_committee -> Offline independent verification`
//!   2. Uniqueness & Determinism: ALL C(4,3)=4 subsets yield identical sigma_e, S_e, and committee
//!   3. Adversarial 1 — Withholding: 3 valid shares succeed; 2 valid shares HALT (no fallback)
//!   4. Adversarial 2 — Concurrent rotation: old-session beacon rejected in new session
//!   5. Adversarial 3 — Result manipulation: altered seed, committee_hash, session_id, or
//!      eligible_set_root all rejected independently by every verifier

use admission::{eligible_set_root, CommitteeConfig};
use crypto::{keypair_from_seed, PublicKeyBytes};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, build_bls_election_proof, combine_context_certificate,
    feldman_deal_participant, scalar_from_seed, sign_context_partial, verify_bls_election_proof,
    verify_context_partial, BeaconContext, BlsError, GroupPublicKeys,
};

fn committee_e0() -> (CommitteeConfig, BTreeMap<String, PublicKeyBytes>, [u8; 32]) {
    let members: BTreeMap<String, PublicKeyBytes> = (0..4)
        .map(|i| (format!("V{}", i + 1), keypair_from_seed([11 + i as u8; 32]).1))
        .collect();
    let cfg = CommitteeConfig::new(0, members.clone(), 1).unwrap();
    let ch = cfg.committee_hash().unwrap();
    (cfg, members, ch)
}

fn dkg_session(epoch: u64, ch: [u8; 32], seed: u8) -> (GroupPublicKeys, BTreeMap<u64, Scalar>) {
    let indices = [1u64, 2, 3, 4];
    let mut commits = Vec::new();
    let mut shares = BTreeMap::from([(1, Scalar::from(0u64)), (2, Scalar::from(0u64)), (3, Scalar::from(0u64)), (4, Scalar::from(0u64))]);
    for &d in &indices {
        let coeffs: Vec<Scalar> = (0..3).map(|k| scalar_from_seed(&[seed; 32], &[d as u8, k as u8])).collect();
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

#[test]
fn end_to_end_uniqueness_determinism_and_withholding() {
    let (prev_cfg, mut eligible, ch) = committee_e0();
    // Add two admitted challengers (H5, H6) to the sealed admission cutoff E_0.
    eligible.insert("H5".into(), keypair_from_seed([51u8; 32]).1);
    eligible.insert("H6".into(), keypair_from_seed([52u8; 32]).1);
    let e_root = eligible_set_root(0, &eligible).unwrap();
    let sid = [0xA1u8; 32];
    let (group, shares) = dkg_session(0, ch, 0x33);

    // BeaconContext binds the beacon directly to the sealed admission cutoff root E_0!
    let ctx = BeaconContext::new(0, ch, sid, 1, e_root);

    // All 4 validators produce partial BLS12-381 signatures over ctx.
    let mut all_partials = BTreeMap::new();
    for j in 1u64..=4 {
        let sb = sign_context_partial(&ctx, shares[&j]).unwrap();
        let pt = verify_context_partial(&group.pk_shares[&j], &ctx, &sb).unwrap();
        all_partials.insert(j, pt);
    }

    // Adversarial 1a: Withholding 1 share -> all C(4, 3) = 4 subsets produce
    // the exact same sigma_e, exact same S_e, and exact same elected committee!
    let mut seeds = BTreeSet::new();
    let mut elected_hashes = BTreeSet::new();
    for s in [[1u64, 2, 3], [1, 2, 4], [1, 3, 4], [2, 3, 4]] {
        let mut sub = BTreeMap::new();
        for idx in s {
            sub.insert(idx, all_partials[&idx]);
        }
        let bcert = combine_context_certificate(&group, &ctx, &sub).unwrap();
        let proof = build_bls_election_proof(&prev_cfg, &eligible, &BTreeSet::new(), bcert).unwrap();

        // Offline independent verification with ZERO trust in leader/combiner!
        verify_bls_election_proof(
            &proof,
            &prev_cfg,
            1,
            &group.group_pk,
            &ch,
            &sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap();
        seeds.insert(proof.derived_seed);
        elected_hashes.insert(proof.election_result.committee_hash);
    }
    assert_eq!(seeds.len(), 1, "all 3-of-4 subsets must yield ONE unique derived seed S_e");
    assert_eq!(elected_hashes.len(), 1, "all nodes must derive the exact same committee");

    // Adversarial 1b: Withholding 2 shares (< t = 3) -> election HALTS (NO fallback!).
    let mut two = BTreeMap::new();
    two.insert(1u64, all_partials[&1]);
    two.insert(2u64, all_partials[&2]);
    assert_eq!(
        combine_context_certificate(&group, &ctx, &two).unwrap_err(),
        BlsError::InsufficientThreshold { got: 2, needed: 3 }
    );
}

#[test]
fn concurrent_rotation_and_election_manipulation_all_rejected() {
    let (prev_cfg, mut eligible, ch) = committee_e0();
    eligible.insert("H5".into(), keypair_from_seed([51u8; 32]).1);
    let e_root = eligible_set_root(0, &eligible).unwrap();
    let old_sid = [0x01u8; 32];
    let new_sid = [0x02u8; 32];
    let (group, shares) = dkg_session(0, ch, 0x44);
    let ctx_old = BeaconContext::new(0, ch, old_sid, 1, e_root);

    let mut partials = BTreeMap::new();
    for j in 1u64..=3 {
        let sb = sign_context_partial(&ctx_old, shares[&j]).unwrap();
        let pt = verify_context_partial(&group.pk_shares[&j], &ctx_old, &sb).unwrap();
        partials.insert(j, pt);
    }
    let bcert = combine_context_certificate(&group, &ctx_old, &partials).unwrap();
    let valid_proof =
        build_bls_election_proof(&prev_cfg, &eligible, &BTreeSet::new(), bcert).unwrap();

    // Adversarial 2: Concurrent rotation -> old_sid proof rejected under new_sid!
    assert_eq!(
        verify_bls_election_proof(
            &valid_proof,
            &prev_cfg,
            1,
            &group.group_pk,
            &ch,
            &new_sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap_err(),
        BlsError::BindingMismatch
    );

    // Adversarial 3a: Manipulated derived seed S_e -> rejected!
    let mut bad_seed = valid_proof.clone();
    bad_seed.derived_seed[0] ^= 0xFF;
    assert_eq!(
        verify_bls_election_proof(
            &bad_seed,
            &prev_cfg,
            1,
            &group.group_pk,
            &ch,
            &old_sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap_err(),
        BlsError::BindingMismatch
    );

    // Adversarial 3b: Manipulated target committee_hash -> rejected!
    let mut bad_ch = valid_proof.clone();
    bad_ch.election_result.committee_hash[0] ^= 0xFF;
    assert_eq!(
        verify_bls_election_proof(
            &bad_ch,
            &prev_cfg,
            1,
            &group.group_pk,
            &ch,
            &old_sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap_err(),
        BlsError::BindingMismatch
    );

    // Adversarial 3c: Tampered eligible_set_root -> rejected!
    let mut bad_root = valid_proof;
    bad_root.eligible_set_root[0] ^= 0xFF;
    assert_eq!(
        verify_bls_election_proof(
            &bad_root,
            &prev_cfg,
            1,
            &group.group_pk,
            &ch,
            &old_sid,
            3,
            &BTreeSet::new(),
        )
        .unwrap_err(),
        BlsError::BindingMismatch
    );
}
