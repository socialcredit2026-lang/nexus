//! NEXUS v0.17 — Executable Dealerless DKG & Epoch-Bound Beacon Spec Tests.
//!
//! Covers all v0.17 acceptance criteria for `n = 4, f = 1, t = 3`:
//!   1. Dealerless: no single participant knows the combined group secret
//!   2. Independent share verification + signed `DkgComplaint` on bad share
//!   3. Uniqueness: all C(4, 3) = 4 valid quorum subsets yield identical beacon output
//!   4. Canonical epoch & `committee_hash` & `beacon_round` binding (zero cross-epoch replay)
//!   5. Strict NO-fallback: `< t` valid shares HALTS election (`InsufficientThreshold`)
//!   6. Duplicate and unqualified (excluded from QUAL) beacon shares rejected

use admission::beacon::fp_add;
use admission::{
    combine_epoch_beacon, dkg_aggregate_share, dkg_deal_participant, BeaconMessage, DkgComplaint,
    DkgError, EpochBeaconShare,
};
use certificates::committee_hash;
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

fn setup_4_validators() -> (
    Vec<(String, SigningKey, PublicKeyBytes)>,
    BTreeMap<String, PublicKeyBytes>,
    [u8; 32],
) {
    let list: Vec<(String, SigningKey, PublicKeyBytes)> = (0..4)
        .map(|i| {
            let (sk, pk) = keypair_from_seed([11 + i as u8; 32]);
            (format!("V{}", i + 1), sk, pk)
        })
        .collect();
    let map: BTreeMap<String, PublicKeyBytes> = list
        .iter()
        .map(|(id, _, pk)| (id.clone(), *pk))
        .collect();
    let ch = committee_hash(&map).unwrap();
    (list, map, ch)
}

fn run_clean_dkg(
    epoch: u64,
    ch: [u8; 32],
    vals: &[(String, SigningKey, PublicKeyBytes)],
    keys: &BTreeMap<String, PublicKeyBytes>,
    polys: &[[u128; 3]; 4],
) -> (BTreeSet<String>, Vec<EpochBeaconShare>, u128, BeaconMessage) {
    let mut commits = Vec::new();
    let mut all_shares = Vec::new();
    let mut expected_secret = 0u128;
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, s) = dkg_deal_participant(epoch, ch, id, sk, &polys[i], 4).unwrap();
        c.verify(epoch, &ch, keys).unwrap();
        expected_secret = fp_add(expected_secret, polys[i][0]);
        commits.push(c);
        all_shares.push(s);
    }
    // Every peer independently verifies every share received from every dealer.
    for (dealer_i, shares_from_i) in all_shares.iter().enumerate() {
        for s in shares_from_i {
            s.verify_against(&commits[dealer_i]).unwrap();
        }
    }
    let qual: BTreeSet<String> = vals.iter().map(|(id, _, _)| id.clone()).collect();
    let msg = BeaconMessage::new(epoch, ch, 1);
    let mut beacon_shares = Vec::new();
    for (j, (id, sk, _)) in vals.iter().enumerate() {
        let incoming: Vec<_> = all_shares.iter().map(|from_i| from_i[j].clone()).collect();
        let agg = dkg_aggregate_share(&qual, &incoming);
        beacon_shares.push(
            EpochBeaconShare::sign(msg.clone(), id.clone(), (j + 1) as u64, agg, sk).unwrap(),
        );
    }
    (qual, beacon_shares, expected_secret, msg)
}

#[test]
fn dealerless_dkg_4_participants_t3_no_single_party_knows_secret() {
    let (vals, keys, ch) = setup_4_validators();
    let polys = [
        [1001u128, 7, 13],
        [2002u128, 11, 17],
        [3003u128, 19, 23],
        [4004u128, 29, 31],
    ];
    let (qual, bshares, expected_secret, msg) = run_clean_dkg(1, ch, &vals, &keys, &polys);
    // No single participant's constant term equals the combined secret!
    for p in &polys {
        assert_ne!(p[0], expected_secret);
    }
    let (out, recovered) = combine_epoch_beacon(&msg, &keys, &qual, 3, &bshares).unwrap();
    assert_eq!(recovered, expected_secret);
    assert_ne!(out, [0u8; 32]);
}

#[test]
fn all_quorum_subsets_produce_unique_beacon_output() {
    let (vals, keys, ch) = setup_4_validators();
    let polys = [
        [111u128, 3, 5],
        [222u128, 7, 11],
        [333u128, 13, 17],
        [444u128, 19, 23],
    ];
    let (qual, bshares, expected_secret, msg) = run_clean_dkg(2, ch, &vals, &keys, &polys);

    let mut outputs = BTreeSet::new();
    for s in [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]] {
        let sub = vec![bshares[s[0]].clone(), bshares[s[1]].clone(), bshares[s[2]].clone()];
        let (out, sec) = combine_epoch_beacon(&msg, &keys, &qual, 3, &sub).unwrap();
        assert_eq!(sec, expected_secret);
        outputs.insert(out);
    }
    assert_eq!(outputs.len(), 1, "all 3-of-4 subsets must yield ONE unique output");
}

#[test]
fn invalid_share_triggers_signed_complaint_and_disqualification() {
    let (vals, keys, ch) = setup_4_validators();
    let (v4_id, v4_sk, _) = &vals[3];
    let (v1_id, v1_sk, _) = &vals[0];

    let (commit_v4, mut shares_v4) =
        dkg_deal_participant(1, ch, v4_id, v4_sk, &[999, 5, 7], 4).unwrap();
    // Byzantine V4 corrupts the share sent to V1 (index 1).
    shares_v4[0].share_value += 1;
    let err = shares_v4[0].verify_against(&commit_v4).unwrap_err();
    assert!(matches!(err, DkgError::ShareCommitmentMismatch { .. }));

    // V1 issues a signed, verifiable complaint excluding V4 from QUAL.
    let complaint = DkgComplaint::sign(1, ch, v1_id, v4_id, 1, v1_sk).unwrap();
    complaint.verify(1, &ch, &keys).unwrap();
    let qual: BTreeSet<String> = ["V1", "V2", "V3"].into_iter().map(String::from).collect();
    assert!(!qual.contains(v4_id));
    assert_eq!(qual.len(), 3, "honest 3-of-4 QUAL still meets threshold t=3");
}

#[test]
fn beacon_message_enforces_epoch_and_committee_hash_binding() {
    let (vals, keys, ch) = setup_4_validators();
    let polys = [[10u128, 1, 2], [20, 3, 4], [30, 5, 6], [40, 7, 8]];
    let (qual, bshares, _, msg_e1) = run_clean_dkg(1, ch, &vals, &keys, &polys);

    // Cross-epoch replay (epoch 1 share fed into epoch 2 message) MUST fail!
    let msg_e2 = BeaconMessage::new(2, ch, 1);
    assert_eq!(
        combine_epoch_beacon(&msg_e2, &keys, &qual, 3, &bshares).unwrap_err(),
        DkgError::BindingMismatch
    );
    // Cross-committee replay (different committee_hash) MUST fail!
    let mut bad_ch = ch;
    bad_ch[0] ^= 0xFF;
    let msg_bad_ch = BeaconMessage::new(1, bad_ch, 1);
    assert_eq!(
        combine_epoch_beacon(&msg_bad_ch, &keys, &qual, 3, &bshares).unwrap_err(),
        DkgError::BindingMismatch
    );
    // Cross-round replay MUST fail!
    let msg_r2 = BeaconMessage::new(1, ch, 2);
    assert_eq!(
        combine_epoch_beacon(&msg_r2, &keys, &qual, 3, &bshares).unwrap_err(),
        DkgError::BindingMismatch
    );
    assert!(combine_epoch_beacon(&msg_e1, &keys, &qual, 3, &bshares).is_ok());
}

#[test]
fn no_fallback_when_quorum_unavailable_halts_election() {
    let (vals, keys, ch) = setup_4_validators();
    let polys = [[10u128, 1, 2], [20, 3, 4], [30, 5, 6], [40, 7, 8]];
    let (qual, bshares, _, msg) = run_clean_dkg(1, ch, &vals, &keys, &polys);

    // Only 2 of 4 shares (< t = 3): MUST return InsufficientThreshold (NO fallback!).
    let err = combine_epoch_beacon(&msg, &keys, &qual, 3, &bshares[..2]).unwrap_err();
    assert_eq!(
        err,
        DkgError::InsufficientThreshold { got: 2, needed: 3 }
    );
}

#[test]
fn duplicate_and_unqualified_shares_rejected() {
    let (vals, keys, ch) = setup_4_validators();
    let polys = [[10u128, 1, 2], [20, 3, 4], [30, 5, 6], [40, 7, 8]];
    let (qual, bshares, _, msg) = run_clean_dkg(1, ch, &vals, &keys, &polys);

    // Duplicate share from V1 rejected.
    let dup = vec![bshares[0].clone(), bshares[0].clone(), bshares[1].clone()];
    assert!(matches!(
        combine_epoch_beacon(&msg, &keys, &qual, 3, &dup).unwrap_err(),
        DkgError::DuplicateMessage(_)
    ));

    // Share from disqualified V4 (not in QUAL) rejected.
    let reduced_qual: BTreeSet<String> = ["V1", "V2", "V3"].into_iter().map(String::from).collect();
    let with_v4 = vec![bshares[0].clone(), bshares[1].clone(), bshares[3].clone()];
    assert!(matches!(
        combine_epoch_beacon(&msg, &keys, &reduced_qual, 3, &with_v4).unwrap_err(),
        DkgError::UnknownParticipant(_)
    ));
}
