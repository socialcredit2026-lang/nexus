//! NEXUS v0.18 — DKG QUAL Agreement & Lifecycle Separation Verification.
//!
//! Verifies all three v0.18 pre-QUIC hardening properties:
//!   1. Order-independent deterministic resolution of Round-1 commitments & Round-3 complaints
//!      (`QUAL_i == QUAL_j` regardless of message arrival order)
//!   2. Quorum-signed `DkgQualCertificate` bound to `(epoch_id, committee_hash, dkg_session_id,
//!      commitments_root, complaints_root, qual_hash)` — rejects incompatible QUAL votes
//!   3. Strict separation between DKG session lifecycle and Beacon round generation
//!      (one certified session produces rounds 1, 2, 3; rejects cross-session shares)
//!   4. Fail-closed abort when `|QUAL| < threshold`

use admission::beacon::fp_add;
use admission::{
    combine_beacon_for_certified_session, derive_dkg_qual_result, dkg_aggregate_share,
    dkg_deal_participant, verify_dkg_qual_certificate, BeaconMessage, DkgComplaint, DkgError,
    DkgQualCertificate, DkgQualVote, EpochBeaconShare,
};
use certificates::committee_hash;
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

fn setup_4() -> (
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

#[test]
fn qual_derivation_is_order_independent_for_commits_and_complaints() {
    let (vals, keys, ch) = setup_4();
    let session_id = [0xAA; 32];
    let polys = [[11u128, 2, 3], [22, 4, 5], [33, 6, 7], [44, 8, 9]];
    let mut commits = Vec::new();
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, _) = dkg_deal_participant(1, ch, id, sk, &polys[i], 4).unwrap();
        commits.push(c);
    }
    let comp1 = DkgComplaint::sign(1, ch, "V1", "V4", 1, &vals[0].1).unwrap();
    let comp2 = DkgComplaint::sign(1, ch, "V2", "V4", 2, &vals[1].1).unwrap();

    // Node A receives commitments/complaints in forward order.
    let res_a = derive_dkg_qual_result(
        1,
        ch,
        session_id,
        3,
        &keys,
        &commits,
        &[comp1.clone(), comp2.clone()],
    )
    .unwrap();

    // Node B receives commitments/complaints in reversed order.
    let mut rev_commits = commits;
    rev_commits.reverse();
    let res_b = derive_dkg_qual_result(
        1,
        ch,
        session_id,
        3,
        &keys,
        &rev_commits,
        &[comp2, comp1],
    )
    .unwrap();

    assert_eq!(res_a, res_b, "QUAL_i must equal QUAL_j regardless of message arrival order");
    assert_eq!(
        res_a.qual_set,
        ["V1", "V2", "V3"].into_iter().map(String::from).collect()
    );
}

#[test]
fn qual_certificate_enforces_quorum_and_rejects_incompatible_qual() {
    let (vals, keys, ch) = setup_4();
    let session_id = [0xBB; 32];
    let mut commits = Vec::new();
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, _) = dkg_deal_participant(1, ch, id, sk, &[10 + i as u128, 1, 2], 4).unwrap();
        commits.push(c);
    }
    let comp = DkgComplaint::sign(1, ch, "V1", "V4", 1, &vals[0].1).unwrap();
    let res = derive_dkg_qual_result(1, ch, session_id, 3, &keys, &commits, &[comp]).unwrap();

    let v1_vote = DkgQualVote::sign("V1", res.clone(), &vals[0].1).unwrap();
    let v2_vote = DkgQualVote::sign("V2", res.clone(), &vals[1].1).unwrap();
    let v3_vote = DkgQualVote::sign("V3", res.clone(), &vals[2].1).unwrap();

    // Valid 3-of-4 certificate passes.
    let cert = DkgQualCertificate {
        result: res.clone(),
        quorum_threshold: 3,
        votes: vec![v1_vote.clone(), v2_vote.clone(), v3_vote],
    };
    verify_dkg_qual_certificate(&cert, 1, &ch, &session_id, &keys).unwrap();

    // Insufficient quorum (2 < 3) fails.
    let low_cert = DkgQualCertificate {
        result: res.clone(),
        quorum_threshold: 3,
        votes: vec![v1_vote.clone(), v2_vote.clone()],
    };
    assert!(matches!(
        verify_dkg_qual_certificate(&low_cert, 1, &ch, &session_id, &keys).unwrap_err(),
        DkgError::InsufficientQualQuorum { got: 2, needed: 3 }
    ));

    // Incompatible QUAL vote (V3 signs a different QUAL set) fails!
    let mut other_res = res.clone();
    other_res.qual_set.insert("V4".into());
    let bad_v3 = DkgQualVote::sign("V3", other_res, &vals[2].1).unwrap();
    let mixed_cert = DkgQualCertificate {
        result: res,
        quorum_threshold: 3,
        votes: vec![v1_vote, v2_vote, bad_v3],
    };
    assert_eq!(
        verify_dkg_qual_certificate(&mixed_cert, 1, &ch, &session_id, &keys).unwrap_err(),
        DkgError::BindingMismatch
    );
}

#[test]
fn beacon_round_is_decoupled_from_dkg_session_lifecycle() {
    let (vals, keys, ch) = setup_4();
    let session_id = [0xCC; 32];
    let polys = [[100u128, 3, 5], [200, 7, 11], [300, 13, 17], [400, 19, 23]];

    // Run ONE DKG session.
    let mut commits = Vec::new();
    let mut all_shares = Vec::new();
    let mut expected_secret = 0u128;
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, s) = dkg_deal_participant(1, ch, id, sk, &polys[i], 4).unwrap();
        expected_secret = fp_add(expected_secret, polys[i][0]);
        commits.push(c);
        all_shares.push(s);
    }
    let res = derive_dkg_qual_result(1, ch, session_id, 3, &keys, &commits, &[]).unwrap();
    let cert = DkgQualCertificate {
        result: res.clone(),
        quorum_threshold: 3,
        votes: (0..3)
            .map(|i| DkgQualVote::sign(&vals[i].0, res.clone(), &vals[i].1).unwrap())
            .collect(),
    };

    // Derive multiple distinct Beacon rounds (1, 2, 3) from the SAME certified DKG session!
    let mut round_outputs = BTreeSet::new();
    for round in 1..=3u64 {
        let msg = BeaconMessage::for_session(1, ch, session_id, round);
        let bshares: Vec<EpochBeaconShare> = (0..3)
            .map(|j| {
                let incoming: Vec<_> = all_shares.iter().map(|from_i| from_i[j].clone()).collect();
                let agg = dkg_aggregate_share(&res.qual_set, &incoming);
                EpochBeaconShare::sign(msg.clone(), &vals[j].0, (j + 1) as u64, agg, &vals[j].1)
                    .unwrap()
            })
            .collect();
        let (out, sec) =
            combine_beacon_for_certified_session(&cert, &msg, &keys, &bshares).unwrap();
        assert_eq!(sec, expected_secret);
        round_outputs.insert(out);

        // Reject cross-session beacon message using the wrong dkg_session_id!
        let wrong_msg = BeaconMessage::for_session(1, ch, [0xDD; 32], round);
        assert_eq!(
            combine_beacon_for_certified_session(&cert, &wrong_msg, &keys, &bshares).unwrap_err(),
            DkgError::BindingMismatch
        );
    }
    assert_eq!(round_outputs.len(), 3, "each beacon round must produce a distinct output");
}

#[test]
fn abort_below_threshold_fails_closed() {
    let (vals, keys, ch) = setup_4();
    let mut commits = Vec::new();
    // Only 2 participants complete Round 1 (the other 2 abort mid-session).
    for (i, (id, sk, _)) in vals[..2].iter().enumerate() {
        let (c, _) = dkg_deal_participant(1, ch, id, sk, &[10 + i as u128, 1, 2], 4).unwrap();
        commits.push(c);
    }
    let err = derive_dkg_qual_result(1, ch, [0xEE; 32], 3, &keys, &commits, &[]).unwrap_err();
    assert_eq!(
        err,
        DkgError::InsufficientThreshold { got: 2, needed: 3 }
    );
}
