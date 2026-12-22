//! NEXUS v0.20 — Independent Cryptographic Verification of Threshold BLS12-381.
//!
//! Verifies real BLS12-381 bilinear pairings (`e(PK, H(m)) == e(G1, sig)`),
//! RFC 9380 hash-to-G2, dealerless Feldman DKG, subset-uniqueness across
//! all C(4,3)=4 subsets, proactive resharing, strict NO-fallback, and
//! rejection of forged/duplicate/cross-epoch/cross-committee shares.

use bls12_381::Scalar;
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::{
    aggregate_group_public_keys, combine_threshold_bls, decode_g2, feldman_deal_participant,
    scalar_from_seed, sign_partial_bls, verify_bls_pairing, verify_feldman_share,
    BlsBeaconMessage, BlsError, FeldmanCommitment, GroupPublicKeys, PartialBlsSignature,
};

fn run_dealerless_dkg_4(
    epoch: u64,
    ch: [u8; 32],
    seed_tag: u8,
) -> (GroupPublicKeys, BTreeMap<u64, Scalar>, Vec<FeldmanCommitment>) {
    let indices = [1u64, 2, 3, 4];
    let threshold = 3usize;
    let mut commits = Vec::new();
    let mut all_shares = Vec::new();

    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..threshold)
            .map(|k| scalar_from_seed(&[seed_tag; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, s) = feldman_deal_participant(epoch, ch, dealer, &coeffs, 4);
        // Every recipient independently verifies its share on G1!
        for &recip in &indices {
            verify_feldman_share(&c, threshold, recip, s[&recip]).unwrap();
        }
        commits.push(c);
        all_shares.push(s);
    }

    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let group =
        aggregate_group_public_keys(epoch, ch, threshold, &indices, &commits, &qual).unwrap();

    // Aggregate each participant's long-lived secret share S_j = sum_{i in QUAL} s_{i->j}.
    let mut secret_shares = BTreeMap::new();
    for &j in &indices {
        let mut sj = Scalar::from(0u64);
        for s_from_i in &all_shares {
            sj += s_from_i[&j];
        }
        secret_shares.insert(j, sj);
    }
    (group, secret_shares, commits)
}

#[test]
fn dealerless_feldman_dkg_and_all_c4_3_subsets_produce_identical_bls_sig() {
    let ch = [0x42u8; 32];
    let (group, secret_shares, _) = run_dealerless_dkg_4(1, ch, 0x10);
    let msg = BlsBeaconMessage::new(1, ch, 1);

    let partials: Vec<PartialBlsSignature> = (1u64..=4)
        .map(|j| sign_partial_bls(msg.clone(), j, secret_shares[&j]).unwrap())
        .collect();

    // ALL C(4, 3) = 4 subsets MUST reconstruct the exact byte-identical 96-byte BLS12-381 signature!
    let mut sigs = BTreeSet::new();
    let mut outs = BTreeSet::new();
    for s in [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]] {
        let sub = vec![partials[s[0]].clone(), partials[s[1]].clone(), partials[s[2]].clone()];
        let (sig_bytes, out) = combine_threshold_bls(&group, &msg, &sub).unwrap();
        // Independently verify real bilinear pairing equation e(PK, H(m)) == e(G1, sig).
        let sig_pt = decode_g2(&sig_bytes).unwrap();
        assert!(verify_bls_pairing(&group.group_pk, &msg.canonical_bytes().unwrap(), &sig_pt));
        sigs.insert(sig_bytes);
        outs.insert(out);
    }
    assert_eq!(sigs.len(), 1, "all 3-of-4 subsets must yield ONE identical 96-byte signature");
    assert_eq!(outs.len(), 1);
}

#[test]
fn invalid_feldman_share_and_forged_partial_signature_rejected() {
    let ch = [0x42u8; 32];
    let (group, secret_shares, commits) = run_dealerless_dkg_4(1, ch, 0x20);

    // Tampered share fails Feldman G1 verification!
    let bad_share = secret_shares[&1] + Scalar::from(1u64);
    assert!(matches!(
        verify_feldman_share(&commits[0], 3, 1, bad_share).unwrap_err(),
        BlsError::InvalidFeldmanShare { share_index: 1 }
    ));

    // Tampered partial signature (signed by wrong secret share) fails bilinear pairing check!
    let msg = BlsBeaconMessage::new(1, ch, 1);
    let p1 = sign_partial_bls(msg.clone(), 1, secret_shares[&1]).unwrap();
    let p2 = sign_partial_bls(msg.clone(), 2, secret_shares[&2]).unwrap();
    let forged_p3 = sign_partial_bls(msg.clone(), 3, secret_shares[&3] + Scalar::from(1u64)).unwrap();
    assert!(matches!(
        combine_threshold_bls(&group, &msg, &[p1, p2, forged_p3]).unwrap_err(),
        BlsError::InvalidPartialSignature { share_index: 3 }
    ));
}

#[test]
fn no_fallback_below_threshold_and_strict_binding() {
    let ch = [0x55u8; 32];
    let (group, secret_shares, _) = run_dealerless_dkg_4(1, ch, 0x30);
    let msg = BlsBeaconMessage::new(1, ch, 1);
    let p1 = sign_partial_bls(msg.clone(), 1, secret_shares[&1]).unwrap();
    let p2 = sign_partial_bls(msg.clone(), 2, secret_shares[&2]).unwrap();

    // Below threshold (2 < 3) -> InsufficientThreshold (NO fallback!).
    assert_eq!(
        combine_threshold_bls(&group, &msg, &[p1.clone(), p2.clone()]).unwrap_err(),
        BlsError::InsufficientThreshold { got: 2, needed: 3 }
    );

    // Duplicate share rejected.
    assert_eq!(
        combine_threshold_bls(&group, &msg, &[p1.clone(), p1.clone(), p2.clone()]).unwrap_err(),
        BlsError::DuplicateShareIndex(1)
    );

    // Cross-epoch replay rejected.
    let msg_e2 = BlsBeaconMessage::new(2, ch, 1);
    assert_eq!(
        combine_threshold_bls(&group, &msg_e2, &[p1.clone(), p2.clone()]).unwrap_err(),
        BlsError::BindingMismatch
    );

    // Cross-committee replay rejected.
    let mut bad_ch = ch;
    bad_ch[0] ^= 0xFF;
    let msg_bad_ch = BlsBeaconMessage::new(1, bad_ch, 1);
    assert_eq!(
        combine_threshold_bls(&group, &msg_bad_ch, &[p1, p2]).unwrap_err(),
        BlsError::BindingMismatch
    );
}

#[test]
fn distinct_beacon_rounds_and_proactive_resharing() {
    let ch = [0x77u8; 32];
    let (group, secret_shares, _) = run_dealerless_dkg_4(1, ch, 0x40);

    // Distinct rounds yield distinct valid BLS12-381 signatures under the same group PK.
    let mut round_outs = BTreeSet::new();
    for round in 1..=3u64 {
        let msg = BlsBeaconMessage::new(1, ch, round);
        let parts: Vec<_> = (1u64..=3)
            .map(|j| sign_partial_bls(msg.clone(), j, secret_shares[&j]).unwrap())
            .collect();
        let (_, out) = combine_threshold_bls(&group, &msg, &parts).unwrap();
        round_outs.insert(out);
    }
    assert_eq!(round_outs.len(), 3);

    // Proactive resharing with zero-constant-term degree-2 polynomials preserves group PK
    // while invalidating mixing old shares with new shares!
    let zero_poly = [
        Scalar::from(0u64),
        scalar_from_seed(&[0x99; 32], b"r1"),
        scalar_from_seed(&[0x99; 32], b"r2"),
    ];
    let (reshare_commit, delta_shares) = feldman_deal_participant(1, ch, 99, &zero_poly, 4);
    let mut new_secret_shares = BTreeMap::new();
    for j in 1u64..=4 {
        verify_feldman_share(&reshare_commit, 3, j, delta_shares[&j]).unwrap();
        new_secret_shares.insert(j, secret_shares[&j] + delta_shares[&j]);
    }
    let msg = BlsBeaconMessage::new(1, ch, 10);
    let new_parts: Vec<_> = (1u64..=3)
        .map(|j| sign_partial_bls(msg.clone(), j, new_secret_shares[&j]).unwrap())
        .collect();
    // Old pk_shares reject new reshared partial signatures!
    assert!(combine_threshold_bls(&group, &msg, &new_parts).is_err());

    // Rebuilding pk_shares with the reshare commitment preserves the exact same group PK
    // and verifies the reshared partial signatures cleanly!
    let mut new_pk_shares = BTreeMap::new();
    for j in 1u64..=4 {
        let mut pkj = group.pk_shares[&j];
        let x = Scalar::from(j);
        let mut eval = bls12_381::G1Projective::identity();
        for c in reshare_commit.commitments.iter().rev() {
            eval = eval * x + c;
        }
        pkj += eval;
        new_pk_shares.insert(j, pkj);
    }
    let mut reshared_group = group.clone();
    reshared_group.pk_shares = new_pk_shares;
    let (sig_new, _) = combine_threshold_bls(&reshared_group, &msg, &new_parts).unwrap();
    assert_eq!(reshared_group.group_pk, group.group_pk);
    assert!(verify_bls_pairing(
        &group.group_pk,
        &msg.canonical_bytes().unwrap(),
        &decode_g2(&sig_new).unwrap()
    ));
}
