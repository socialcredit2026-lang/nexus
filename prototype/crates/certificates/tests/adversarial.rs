//! Adversarial Protocol Verification Suite (`NEXUS v0.4`).
//!
//! Tests:
//! 1. Two conflicting QCs at the exact same `(state_version, round)` inside one TC -> HARD ERROR.
//! 2. Out-of-order TimeoutVotes embedding different-round QCs -> deterministic selection of highest QC.
//! 3. Forged low-threshold QC embedded inside a TimeoutVote -> entire TC rejected.
//! 4. Object-scope replay of a valid QC against a different `object_id` -> HARD ERROR.
//! 5. Wrong-committee replay of a valid QC against a different validator set -> HARD ERROR.

use canonical_encoding::encode_canonical;
use certificates::{
    highest_qc_from_tc, verify_certificate, verify_certificate_for_object,
    verify_timeout_certificate, CertificateError, LockedVoteRef, QuorumCertificate,
    TimeoutCertificate, ValidatorNode, Vote, VotePayload, VOTE_DOMAIN,
};
use crypto::{keypair_from_seed, sign_domain, PublicKeyBytes};
use std::collections::BTreeMap;

fn committee() -> (Vec<ValidatorNode>, BTreeMap<String, PublicKeyBytes>) {
    let nodes = vec![
        ValidatorNode::new("V1", [11u8; 32]),
        ValidatorNode::new("V2", [12u8; 32]),
        ValidatorNode::new("V3", [13u8; 32]),
        ValidatorNode::new("V4", [14u8; 32]),
    ];
    let keys = nodes
        .iter()
        .map(|n| (n.id.clone(), n.public_key))
        .collect();
    (nodes, keys)
}

fn sign_qc(
    nodes: &[ValidatorNode],
    voters: &[usize],
    object_id: &str,
    state_version: u64,
    round: u64,
    event_id: [u8; 32],
    next_commit: [u8; 32],
) -> QuorumCertificate {
    let payload = VotePayload {
        epoch_id: 0,
        object_id: object_id.into(),
        state_version,
        round,
        event_id,
        next_state_commitment: next_commit,
        parent_qc_commitment: None,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let bytes = encode_canonical(&payload).unwrap();
    let votes = voters
        .iter()
        .map(|&idx| {
            let n = &nodes[idx];
            // Derive the same demo seed for the test node id.
            let seed = 11u8 + idx as u8;
            let (sk, pk) = keypair_from_seed([seed; 32]);
            let sig = sign_domain(&sk, VOTE_DOMAIN, &bytes);
            Vote {
                validator_id: n.id.clone(),
                validator_public_key: pk,
                payload: payload.clone(),
                signature: sig.to_vec(),
            }
        })
        .collect();
    QuorumCertificate {
        epoch_id: 0,
        payload,
        quorum_threshold: 3,
        committee_size: 4,
        votes,
    }
}

#[test]
fn tc_detects_conflicting_qcs_at_same_round() {
    let (nodes, keys) = committee();
    let qc_a = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let qc_b = sign_qc(&nodes, &[0, 1, 3], "wallet:agent-A", 1, 0, [0xBB; 32], [0x22; 32]);

    let tv1 = nodes[0].sign_timeout_vote(0, Some(&qc_a)).unwrap();
    let tv2 = nodes[1].sign_timeout_vote(0, Some(&qc_b)).unwrap();
    let tv3 = nodes[2].sign_timeout_vote(0, None).unwrap();

    let tc = TimeoutCertificate {
        epoch_id: 0,
        payload: tv1.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv1, tv2, tv3],
    };

    assert!(matches!(
        verify_timeout_certificate(&tc, &keys),
        Err(CertificateError::ConflictingQuorumCertificates {
            state_version: 1,
            round: 0
        })
    ));
    assert!(matches!(
        highest_qc_from_tc(&tc),
        Err(CertificateError::ConflictingQuorumCertificates {
            state_version: 1,
            round: 0
        })
    ));
}

#[test]
fn tc_selects_highest_qc_out_of_order() {
    let (nodes, keys) = committee();
    let qc_r0 = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let qc_r2 = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 2, [0xAA; 32], [0x11; 32]);

    // Out of order: None, round=2, round=0
    let tv1 = nodes[0].sign_timeout_vote(2, None).unwrap();
    let tv2 = nodes[1].sign_timeout_vote(2, Some(&qc_r2)).unwrap();
    let tv3 = nodes[2].sign_timeout_vote(2, Some(&qc_r0)).unwrap();

    let tc = TimeoutCertificate {
        epoch_id: 0,
        payload: tv1.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv1, tv2, tv3],
    };

    assert!(verify_timeout_certificate(&tc, &keys).is_ok());
    let best = highest_qc_from_tc(&tc).unwrap().unwrap();
    assert_eq!(best.payload.round, 2);
}

#[test]
fn tc_rejects_embedded_qc_with_forged_threshold() {
    let (nodes, keys) = committee();
    let mut forged_qc = sign_qc(&nodes, &[0], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    forged_qc.quorum_threshold = 1;

    let tv1 = nodes[0].sign_timeout_vote(0, Some(&forged_qc)).unwrap();
    let tv2 = nodes[1].sign_timeout_vote(0, None).unwrap();
    let tv3 = nodes[2].sign_timeout_vote(0, None).unwrap();

    let tc = TimeoutCertificate {
        epoch_id: 0,
        payload: tv1.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv1, tv2, tv3],
    };

    assert!(matches!(
        verify_timeout_certificate(&tc, &keys),
        Err(CertificateError::QuorumThresholdMismatch {
            declared: 1,
            trusted: 3
        })
    ));
}

#[test]
fn qc_rejects_object_scope_and_committee_replay() {
    let (nodes, keys) = committee();
    let qc = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);

    assert!(verify_certificate_for_object(&qc, &keys, "wallet:agent-A").is_ok());
    assert!(matches!(
        verify_certificate_for_object(&qc, &keys, "wallet:agent-B"),
        Err(CertificateError::ObjectIdMismatch { .. })
    ));

    // Different committee (epoch/membership rotation) MUST reject the old QC.
    let mut other_committee = BTreeMap::new();
    for i in 0..4 {
        let (_, pk) = keypair_from_seed([50u8 + i; 32]);
        other_committee.insert(format!("V{}", i + 1), pk);
    }
    assert!(matches!(
        verify_certificate(&qc, &other_committee),
        Err(CertificateError::InvalidVoteSignature(_))
    ));
}

#[test]
fn tc_rejects_conflicting_locked_events_at_same_round() {
    let (nodes, keys) = committee();
    let lock_a = LockedVoteRef {
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
    };
    let lock_b = LockedVoteRef {
        state_version: 1,
        round: 0,
        event_id: [0xBB; 32],
    };

    // Mirrors TLC Bug #2: V1 and V3 locked on B, V2 locked on A -> MUST fail closed.
    let tv1 = nodes[0]
        .sign_timeout_vote_with_lock(0, 0, None, Some(&lock_b))
        .unwrap();
    let tv2 = nodes[1]
        .sign_timeout_vote_with_lock(0, 0, None, Some(&lock_a))
        .unwrap();
    let tv3 = nodes[2]
        .sign_timeout_vote_with_lock(0, 0, None, Some(&lock_b))
        .unwrap();

    let tc = TimeoutCertificate {
        epoch_id: 0,
        payload: tv1.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv1, tv2, tv3],
    };

    assert!(matches!(
        verify_timeout_certificate(&tc, &keys),
        Err(CertificateError::ConflictingQuorumCertificates {
            state_version: 1,
            round: 0
        })
    ));
}

#[test]
fn parent_qc_commitment_binds_causal_ancestry() {
    let (nodes, _) = committee();
    let qc_a = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let qc_b = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xBB; 32], [0x22; 32]);
    assert_ne!(qc_a.commitment().unwrap(), qc_b.commitment().unwrap());
}

#[test]
fn qc_chain_rejects_invalid_parent_cases() {
    use certificates::verify_qc_ancestry;

    let (nodes, keys) = committee();
    let sign_child = |parent_opt, ver, obj: &str, ev: [u8; 32], commit: [u8; 32]| {
        let payload = VotePayload {
            epoch_id: 0,
            object_id: obj.into(),
            state_version: ver,
            round: 1,
            event_id: ev,
            next_state_commitment: commit,
            parent_qc_commitment: parent_opt,
            dest_object_id: None,
            dest_state_version: None,
            dest_next_state_commitment: None,
        };
        let bytes = encode_canonical(&payload).unwrap();
        let votes = [0usize, 1, 2]
            .iter()
            .map(|&idx| {
                let seed = 11u8 + idx as u8;
                let (sk, pk) = keypair_from_seed([seed; 32]);
                Vote {
                    validator_id: nodes[idx].id.clone(),
                    validator_public_key: pk,
                    payload: payload.clone(),
                    signature: sign_domain(&sk, VOTE_DOMAIN, &bytes).to_vec(),
                }
            })
            .collect();
        QuorumCertificate {
            epoch_id: 0,
            payload,
            quorum_threshold: 3,
            committee_size: 4,
            votes,
        }
    };

    let parent_a = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let parent_b = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xBB; 32], [0x22; 32]);
    let commit_a = parent_a.commitment().unwrap();
    let commit_b = parent_b.commitment().unwrap();

    // Valid child extending parent_a
    let valid_child = sign_child(Some(commit_a), 2, "wallet:agent-A", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&valid_child, &parent_a, &keys, "wallet:agent-A").is_ok());

    // 1. Missing parent_qc_commitment
    let missing = sign_child(None, 2, "wallet:agent-A", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&missing, &parent_a, &keys, "wallet:agent-A").is_err());

    // 2. Wrong version (child v3 on parent v1)
    let wrong_ver = sign_child(Some(commit_a), 3, "wallet:agent-A", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&wrong_ver, &parent_a, &keys, "wallet:agent-A").is_err());

    // 3. Mismatched commitment
    let bad_commit = sign_child(Some([0x99; 32]), 2, "wallet:agent-A", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&bad_commit, &parent_a, &keys, "wallet:agent-A").is_err());

    // 4. Formally valid parent belonging to an incompatible branch (parent_b vs parent_a)
    let wrong_branch = sign_child(Some(commit_b), 2, "wallet:agent-A", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&wrong_branch, &parent_a, &keys, "wallet:agent-A").is_err());

    // 5. Cross-object replay (wallet:agent-B vs wallet:agent-A)
    let wrong_obj = sign_child(Some(commit_a), 2, "wallet:agent-B", [0xCC; 32], [0x33; 32]);
    assert!(verify_qc_ancestry(&wrong_obj, &parent_a, &keys, "wallet:agent-A").is_err());
}

#[test]
fn qc_chain_verifies_recursively_and_enforces_epoch_committees() {
    use certificates::verify_qc_chain_with_epochs;

    let (nodes_e0, keys_e0) = committee();

    // Epoch 1 rotates to a completely new validator key set (keys_e0 are retired).
    let mut keys_e1 = BTreeMap::new();
    let mut nodes_e1 = Vec::new();
    for i in 0..4 {
        let seed = 60u8 + i as u8;
        let id = format!("V{}", i + 1);
        let node = ValidatorNode::new(&id, [seed; 32]);
        keys_e1.insert(id, node.public_key);
        nodes_e1.push(node);
    }

    let mut epochs = BTreeMap::new();
    epochs.insert(0u64, keys_e0.clone());
    epochs.insert(1u64, keys_e1.clone());

    let qc1 = sign_qc(&nodes_e0, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let c1 = qc1.commitment().unwrap();

    // Build a valid v2 child signed by epoch 1 committee extending genesis v1 (epoch 0).
    let p2 = VotePayload {
        epoch_id: 1,
        object_id: "wallet:agent-A".into(),
        state_version: 2,
        round: 1,
        event_id: [0xCC; 32],
        next_state_commitment: [0x33; 32],
        parent_qc_commitment: Some(c1),
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let b2 = encode_canonical(&p2).unwrap();
    let votes_e1: Vec<Vote> = [0usize, 1, 2]
        .iter()
        .map(|&idx| {
            let (sk, pk) = keypair_from_seed([60u8 + idx as u8; 32]);
            Vote {
                validator_id: nodes_e1[idx].id.clone(),
                validator_public_key: pk,
                payload: p2.clone(),
                signature: sign_domain(&sk, VOTE_DOMAIN, &b2).to_vec(),
            }
        })
        .collect();
    let qc2_valid_e1 = QuorumCertificate {
        epoch_id: 1,
        payload: p2.clone(),
        quorum_threshold: 3,
        committee_size: 4,
        votes: votes_e1,
    };

    // Valid chain across epoch 0 -> epoch 1 passes!
    assert!(verify_qc_chain_with_epochs(
        &[(qc1.clone(), 0), (qc2_valid_e1, 1)],
        &epochs,
        "wallet:agent-A"
    )
    .is_ok());

    // Retired epoch 0 keys trying to sign epoch 1 continuation MUST fail!
    let votes_retired: Vec<Vote> = [0usize, 1, 2]
        .iter()
        .map(|&idx| {
            let (sk, pk) = keypair_from_seed([11u8 + idx as u8; 32]);
            Vote {
                validator_id: nodes_e0[idx].id.clone(),
                validator_public_key: pk,
                payload: p2.clone(),
                signature: sign_domain(&sk, VOTE_DOMAIN, &b2).to_vec(),
            }
        })
        .collect();
    let qc2_retired_keys = QuorumCertificate {
        epoch_id: 1,
        payload: p2,
        quorum_threshold: 3,
        committee_size: 4,
        votes: votes_retired,
    };
    assert!(verify_qc_chain_with_epochs(
        &[(qc1, 0), (qc2_retired_keys, 1)],
        &epochs,
        "wallet:agent-A"
    )
    .is_err());
}

#[test]
fn qc_tc_and_proposal_reject_cross_epoch_replay_even_with_same_keys() {
    use certificates::{
        verify_certificate_for_scope, verify_proposal, verify_timeout_certificate_for_epoch,
    };

    let (nodes, keys) = committee();
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();

    // 1. Valid epoch-0 QC replayed against expected epoch 1 with IDENTICAL committee keys MUST fail.
    let qc_e0 = sign_qc(&nodes, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    assert!(verify_certificate_for_scope(&qc_e0, &keys, "wallet:agent-A", 0).is_ok());
    assert!(matches!(
        verify_certificate_for_scope(&qc_e0, &keys, "wallet:agent-A", 1),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));

    // 2. Valid epoch-0 TC replayed against expected epoch 1 MUST fail.
    let tv1 = nodes[0].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv2 = nodes[1].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv3 = nodes[2].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tc_e0 = TimeoutCertificate {
        epoch_id: 0,
        payload: tv1.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv1, tv2, tv3],
    };
    assert!(verify_timeout_certificate_for_epoch(&tc_e0, &keys, 0).is_ok());
    assert!(matches!(
        verify_timeout_certificate_for_epoch(&tc_e0, &keys, 1),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));

    // 3. Valid epoch-0 SignedProposal replayed against expected epoch 1 MUST fail.
    let prop_e0 = nodes[0]
        .sign_proposal(0, 0, "wallet:agent-A", 0, [0xAA; 32])
        .unwrap();
    assert!(verify_proposal(&prop_e0, 0, 0, &[0xAA; 32], &keys, &ids).is_ok());
    assert!(matches!(
        verify_proposal(&prop_e0, 1, 0, &[0xAA; 32], &keys, &ids),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));
}

#[test]
fn epoch_transition_certificate_enforces_consecutive_and_committee_hash() {
    use certificates::{
        committee_hash, verify_epoch_transition_certificate, verify_qc_chain_with_epochs,
        EpochTransitionCertificate,
    };

    let (nodes_e0, keys_e0) = committee();
    let mut keys_e1 = BTreeMap::new();
    let mut nodes_e1 = Vec::new();
    for i in 0..4 {
        let id = format!("V{}", i + 1);
        let node = ValidatorNode::new(&id, [70u8 + i as u8; 32]);
        keys_e1.insert(id, node.public_key);
        nodes_e1.push(node);
    }

    let hash_e0 = committee_hash(&keys_e0).unwrap();
    let hash_e1 = committee_hash(&keys_e1).unwrap();
    assert_ne!(hash_e0, hash_e1);

    let v0 = nodes_e0[0].sign_epoch_transition(0, hash_e0, hash_e1).unwrap();
    let v1 = nodes_e0[1].sign_epoch_transition(0, hash_e0, hash_e1).unwrap();
    let v2 = nodes_e0[2].sign_epoch_transition(0, hash_e0, hash_e1).unwrap();

    let valid_etc = EpochTransitionCertificate {
        payload: v0.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![v0.clone(), v1.clone(), v2.clone()],
    };
    assert!(verify_epoch_transition_certificate(&valid_etc, &keys_e0, &keys_e1).is_ok());

    // Tampered target committee hash MUST fail.
    let mut bad_target_keys = keys_e1.clone();
    bad_target_keys.insert("V4".into(), [0xEE; 32]);
    assert!(verify_epoch_transition_certificate(&valid_etc, &keys_e0, &bad_target_keys).is_err());

    // Jump 0 -> 2 MUST fail.
    let mut jump_etc = valid_etc.clone();
    jump_etc.payload.to_epoch = 2;
    assert!(matches!(
        verify_epoch_transition_certificate(&jump_etc, &keys_e0, &keys_e1),
        Err(CertificateError::EpochMismatch { declared: 2, expected: 1 })
    ));

    // QC chain jump 0 -> 2 MUST fail.
    let mut epochs = BTreeMap::new();
    epochs.insert(0u64, keys_e0);
    epochs.insert(2u64, keys_e1.clone());
    let qc1 = sign_qc(&nodes_e0, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    let p2 = VotePayload {
        epoch_id: 2,
        object_id: "wallet:agent-A".into(),
        state_version: 2,
        round: 1,
        event_id: [0xCC; 32],
        next_state_commitment: [0x33; 32],
        parent_qc_commitment: Some(qc1.commitment().unwrap()),
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let b2 = encode_canonical(&p2).unwrap();
    let qc2 = QuorumCertificate {
        epoch_id: 2,
        payload: p2.clone(),
        quorum_threshold: 3,
        committee_size: 4,
        votes: [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let (sk, pk) = keypair_from_seed([70u8 + i as u8; 32]);
                Vote {
                    validator_id: nodes_e1[i].id.clone(),
                    validator_public_key: pk,
                    payload: p2.clone(),
                    signature: sign_domain(&sk, VOTE_DOMAIN, &b2).to_vec(),
                }
            })
            .collect(),
    };
    assert!(matches!(
        verify_qc_chain_with_epochs(&[(qc1, 0), (qc2, 2)], &epochs, "wallet:agent-A"),
        Err(CertificateError::EpochMismatch { declared: 2, expected: 1 })
    ));
}

#[test]
fn delayed_qc_tc_and_epoch_rollback_rules() {
    use certificates::{
        committee_hash, verify_certificate_for_scope, verify_epoch_transition_certificate,
        verify_qc_chain_with_epochs, verify_qc_for_active_epoch, verify_tc_for_active_epoch,
        EpochQcDisposition, EpochTransitionCertificate,
    };

    let (nodes_e0, keys_e0) = committee();
    let mut keys_e1 = BTreeMap::new();
    let mut nodes_e1 = Vec::new();
    for i in 0..4 {
        let id = format!("V{}", i + 1);
        let node = ValidatorNode::new(&id, [80u8 + i as u8; 32]);
        keys_e1.insert(id, node.public_key);
        nodes_e1.push(node);
    }

    // 1. Delayed QC from epoch 0 evaluated at active epoch 1:
    //    - Rejected as an active-epoch QC via verify_certificate_for_scope
    //    - Accepted ONLY as HistoricalOnly when prev_committee is supplied
    //    - Rejected when prev_committee is missing or at epoch 2 (too old)
    let delayed_qc_e0 = sign_qc(&nodes_e0, &[0, 1, 2], "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32]);
    assert!(matches!(
        verify_certificate_for_scope(&delayed_qc_e0, &keys_e0, "wallet:agent-A", 1),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));
    assert_eq!(
        verify_qc_for_active_epoch(&delayed_qc_e0, 1, &keys_e1, Some(&keys_e0), "wallet:agent-A").unwrap(),
        EpochQcDisposition::HistoricalOnly { epoch_id: 0 }
    );
    assert!(matches!(
        verify_qc_for_active_epoch(&delayed_qc_e0, 1, &keys_e1, None, "wallet:agent-A"),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));
    assert!(matches!(
        verify_qc_for_active_epoch(&delayed_qc_e0, 2, &keys_e1, Some(&keys_e0), "wallet:agent-A"),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 2 })
    ));

    // 2. Delayed TC from epoch 0 submitted during active epoch 1 -> ALWAYS rejected.
    let tv0 = nodes_e0[0].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv1 = nodes_e0[1].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv2 = nodes_e0[2].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let delayed_tc_e0 = TimeoutCertificate {
        epoch_id: 0,
        payload: tv0.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv0, tv1, tv2],
    };
    assert!(matches!(
        verify_tc_for_active_epoch(&delayed_tc_e0, 1, &keys_e1),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));
    assert!(matches!(
        verify_tc_for_active_epoch(&delayed_tc_e0, 1, &keys_e0),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 1 })
    ));

    // 3. Epoch rollback (1 -> 0) in ETC -> MUST fail.
    let hash_e0 = committee_hash(&keys_e0).unwrap();
    let hash_e1 = committee_hash(&keys_e1).unwrap();
    let rb0 = nodes_e1[0].sign_epoch_transition(1, hash_e1, hash_e0).unwrap();
    let rb1 = nodes_e1[1].sign_epoch_transition(1, hash_e1, hash_e0).unwrap();
    let rb2 = nodes_e1[2].sign_epoch_transition(1, hash_e1, hash_e0).unwrap();
    let mut rollback_etc = EpochTransitionCertificate {
        payload: rb0.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![rb0, rb1, rb2],
    };
    rollback_etc.payload.to_epoch = 0;
    assert!(matches!(
        verify_epoch_transition_certificate(&rollback_etc, &keys_e1, &keys_e0),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 2 })
    ));

    // 4. Epoch rollback (1 -> 0) in QC ancestry chain -> MUST fail.
    let mut epochs = BTreeMap::new();
    epochs.insert(0u64, keys_e0);
    epochs.insert(1u64, keys_e1);
    let p_e1 = VotePayload {
        epoch_id: 1,
        object_id: "wallet:agent-A".into(),
        state_version: 1,
        round: 0,
        event_id: [0xBB; 32],
        next_state_commitment: [0x22; 32],
        parent_qc_commitment: None,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let b_e1 = encode_canonical(&p_e1).unwrap();
    let qc_e1_v1 = QuorumCertificate {
        epoch_id: 1,
        payload: p_e1.clone(),
        quorum_threshold: 3,
        committee_size: 4,
        votes: [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let (sk, pk) = keypair_from_seed([80u8 + i as u8; 32]);
                Vote {
                    validator_id: nodes_e1[i].id.clone(),
                    validator_public_key: pk,
                    payload: p_e1.clone(),
                    signature: sign_domain(&sk, VOTE_DOMAIN, &b_e1).to_vec(),
                }
            })
            .collect(),
    };
    let p_e0_child = VotePayload {
        epoch_id: 0,
        object_id: "wallet:agent-A".into(),
        state_version: 2,
        round: 1,
        event_id: [0xCC; 32],
        next_state_commitment: [0x33; 32],
        parent_qc_commitment: Some(qc_e1_v1.commitment().unwrap()),
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let b_e0_child = encode_canonical(&p_e0_child).unwrap();
    let qc_e0_v2 = QuorumCertificate {
        epoch_id: 0,
        payload: p_e0_child.clone(),
        quorum_threshold: 3,
        committee_size: 4,
        votes: [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let (sk, pk) = keypair_from_seed([11u8 + i as u8; 32]);
                Vote {
                    validator_id: nodes_e0[i].id.clone(),
                    validator_public_key: pk,
                    payload: p_e0_child.clone(),
                    signature: sign_domain(&sk, VOTE_DOMAIN, &b_e0_child).to_vec(),
                }
            })
            .collect(),
    };
    assert!(matches!(
        verify_qc_chain_with_epochs(&[(qc_e1_v1, 1), (qc_e0_v2, 0)], &epochs, "wallet:agent-A"),
        Err(CertificateError::EpochMismatch { declared: 0, expected: 2 })
    ));
}
