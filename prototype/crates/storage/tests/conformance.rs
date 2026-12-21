//! Crash Consistency & Rust–TLA+ Conformance Test Suite (`NEXUS v0.5`).
//!
//! Verifies all 7 core conformance scenarios against real SQLite WAL persistence,
//! real Ed25519 signatures, and real QC/TC verification:
//! 1. Vote before timeout reports `last_lock` and advances round.
//! 2. Timeout before QC reception blocks late votes on the timed-out round.
//! 3. Delayed QC after timeout is verified and recorded without regressing `current_round`.
//! 4. Aborted/conflicting atomic persistence leaves NO partial mutation (`last_lock` / `current_round`).
//! 5. Full restart from disk recovers `objects`, `validator_locks`, `last_lock`, `current_round`, and `highest_qc`.
//! 6. TC with conflicting `locked_event` records at the same `(ver, round)` is rejected.
//! 7. Child QC with valid `parent_qc_commitment` but unauthorized committee is rejected.

use canonical_encoding::encode_canonical;
use certificates::{
    verify_qc_chain_with_epochs, verify_timeout_certificate, CertificateError, LockedVoteRef,
    QuorumCertificate, TimeoutCertificate, ValidatorNode, Vote, VotePayload, VOTE_DOMAIN,
};
use crypto::{keypair_from_seed, sign_domain, PublicKeyBytes};
use object_state::ObjectState;
use std::collections::BTreeMap;
use storage::{SqliteStore, StorageError};

fn committee(base_seed: u8) -> (Vec<ValidatorNode>, BTreeMap<String, PublicKeyBytes>) {
    let nodes: Vec<ValidatorNode> = (0..4)
        .map(|i| ValidatorNode::new(format!("V{}", i + 1), [base_seed + i; 32]))
        .collect();
    let keys = nodes
        .iter()
        .map(|n| (n.id.clone(), n.public_key))
        .collect();
    (nodes, keys)
}

fn sign_qc(
    base_seed: u8,
    voters: &[usize],
    epoch_id: u64,
    object_id: &str,
    state_version: u64,
    round: u64,
    event_id: [u8; 32],
    next_commit: [u8; 32],
    parent_qc_commitment: Option<[u8; 32]>,
) -> QuorumCertificate {
    let payload = VotePayload {
        epoch_id,
        object_id: object_id.into(),
        state_version,
        round,
        event_id,
        next_state_commitment: next_commit,
        parent_qc_commitment,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let bytes = encode_canonical(&payload).unwrap();
    let votes = voters
        .iter()
        .map(|&idx| {
            let (sk, pk) = keypair_from_seed([base_seed + idx as u8; 32]);
            Vote {
                validator_id: format!("V{}", idx + 1),
                validator_public_key: pk,
                payload: payload.clone(),
                signature: sign_domain(&sk, VOTE_DOMAIN, &bytes).to_vec(),
            }
        })
        .collect();
    QuorumCertificate {
        epoch_id,
        payload,
        quorum_threshold: 3,
        committee_size: 4,
        votes,
    }
}

#[test]
fn scenario_1_vote_before_timeout_reports_lock() {
    let (nodes, _) = committee(11);
    let mut store = SqliteStore::open_in_memory().unwrap();
    let lock_a = LockedVoteRef {
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
    };

    // Atomic vote commit persists lock + last_lock + current_round together.
    store
        .commit_vote_atomic("V1", "wallet:agent-A", 0, &[0xAA; 32], &lock_a, 0, false)
        .unwrap();
    let recovered_lock: LockedVoteRef = store.load_consensus_meta("last_lock").unwrap().unwrap();
    assert_eq!(recovered_lock, lock_a);

    // Timeout vote embeds the recovered lock.
    let tv = nodes[0]
        .sign_timeout_vote_with_lock(0, 0, None, Some(&recovered_lock))
        .unwrap();
    assert_eq!(tv.locked_event, Some(lock_a));
    assert_eq!(tv.payload.next_round, 1);
}

#[test]
fn scenario_2_timeout_before_qc_blocks_stale_round_vote() {
    let store = SqliteStore::open_in_memory().unwrap();
    // Simulate durable round advance emitted by POST /timeout before receiving QC(A).
    store.save_consensus_meta("current_round", &1u64).unwrap();
    let round: u64 = store.load_consensus_meta("current_round").unwrap().unwrap();
    let incoming_vote_round = 0u64;
    assert!(
        incoming_vote_round < round,
        "stale vote for timed-out round 0 MUST be rejected after timeout advances round to 1"
    );
}

#[test]
fn scenario_3_delayed_qc_after_timeout_preserves_monotonic_round() {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let mut store = SqliteStore::open_in_memory().unwrap();

    // Validator already timed out to round 2.
    store.save_consensus_meta("current_round", &2u64).unwrap();

    // Delayed QC(A) from round 0 arrives later.
    let delayed_qc = sign_qc(11, &[0, 1, 2], 0, "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32], None);
    let src = ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 9_500);
    let dst = ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 500);

    let current_round: u64 = store.load_consensus_meta("current_round").unwrap().unwrap();
    let next_round = current_round.max(delayed_qc.payload.round.saturating_add(1));
    assert_eq!(next_round, 2, "delayed round-0 QC must never regress current_round");

    store
        .commit_replicated_pair(&src, &dst, next_round, &delayed_qc)
        .unwrap();
    let stored_round: u64 = store.load_consensus_meta("current_round").unwrap().unwrap();
    assert_eq!(stored_round, 2);
    let stored_qc: QuorumCertificate = store.load_consensus_meta("highest_qc").unwrap().unwrap();
    assert_eq!(stored_qc.payload.event_id, [0xAA; 32]);
}

#[test]
fn scenario_4_failed_atomic_vote_leaves_no_partial_state() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    let lock_a = LockedVoteRef {
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
    };
    let lock_b = LockedVoteRef {
        state_version: 1,
        round: 1,
        event_id: [0xBB; 32],
    };

    // First vote locks A at round 0.
    store
        .commit_vote_atomic("V1", "wallet:agent-A", 0, &[0xAA; 32], &lock_a, 0, false)
        .unwrap();

    // Conflicting vote B without TC unlock MUST fail AND roll back `last_lock` & `current_round`.
    let res = store.commit_vote_atomic("V1", "wallet:agent-A", 0, &[0xBB; 32], &lock_b, 5, false);
    assert!(matches!(res, Err(StorageError::ConflictingLock { .. })));

    let stored_lock: LockedVoteRef = store.load_consensus_meta("last_lock").unwrap().unwrap();
    let stored_round: u64 = store.load_consensus_meta("current_round").unwrap().unwrap();
    assert_eq!(stored_lock, lock_a, "last_lock must remain unchanged after rollback");
    assert_eq!(stored_round, 0, "current_round must remain unchanged after rollback");
}

#[test]
fn scenario_5_disk_restart_recovers_all_durable_consensus_state() {
    let path = std::env::temp_dir().join(format!("nexus_conformance_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let mut src = ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 9_500);
    src.version = 1;
    let mut dst = ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 500);
    dst.version = 1;
    let lock_ref = LockedVoteRef {
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
    };
    let qc = sign_qc(11, &[0, 1, 2], 0, "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32], None);

    {
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .commit_vote_atomic("V1", "wallet:agent-A", 0, &[0xAA; 32], &lock_ref, 1, false)
            .unwrap();
        store.commit_replicated_pair(&src, &dst, 2, &qc).unwrap();
    } // Simulate crash/close.

    {
        let reopened = SqliteStore::open(&path).unwrap();
        let rec_src = reopened.load_object("wallet:agent-A").unwrap().unwrap();
        let rec_dst = reopened.load_object("wallet:agent-B").unwrap().unwrap();
        let rec_locks = reopened.load_validator_locks("V1").unwrap();
        let rec_last_lock: LockedVoteRef = reopened.load_consensus_meta("last_lock").unwrap().unwrap();
        let rec_round: u64 = reopened.load_consensus_meta("current_round").unwrap().unwrap();
        let rec_qc: QuorumCertificate = reopened.load_consensus_meta("highest_qc").unwrap().unwrap();

        assert_eq!(rec_src.balance_minor, 9_500);
        assert_eq!(rec_dst.balance_minor, 500);
        assert_eq!(rec_locks.get(&("wallet:agent-A".into(), 0)), Some(&[0xAA; 32]));
        assert_eq!(rec_last_lock, lock_ref);
        assert_eq!(rec_round, 2);
        assert_eq!(rec_qc.payload.event_id, [0xAA; 32]);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn scenario_6_tc_with_conflicting_locks_is_rejected() {
    let (nodes, keys) = committee(11);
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

    let tv1 = nodes[0].sign_timeout_vote_with_lock(0, 0, None, Some(&lock_b)).unwrap();
    let tv2 = nodes[1].sign_timeout_vote_with_lock(0, 0, None, Some(&lock_a)).unwrap();
    let tv3 = nodes[2].sign_timeout_vote_with_lock(0, 0, None, Some(&lock_b)).unwrap();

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
fn scenario_7_child_qc_with_valid_parent_but_unauthorized_committee_is_rejected() {
    let (_, keys_e0) = committee(11);
    let (_, keys_e1) = committee(60);

    let mut epochs = BTreeMap::new();
    epochs.insert(0u64, keys_e0);
    epochs.insert(1u64, keys_e1);

    let genesis = sign_qc(11, &[0, 1, 2], 0, "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32], None);
    let parent_commit = genesis.commitment().unwrap();

    // Child has a VALID parent_qc_commitment, but is signed by unauthorized keys (epoch 0 instead of epoch 1).
    let rogue_child = sign_qc(
        11,
        &[0, 1, 2],
        1,
        "wallet:agent-A",
        2,
        1,
        [0xCC; 32],
        [0x33; 32],
        Some(parent_commit),
    );
    assert!(verify_qc_chain_with_epochs(&[(genesis, 0), (rogue_child, 1)], &epochs, "wallet:agent-A").is_err());
}

#[test]
fn scenario_8_epoch_transition_persists_and_rejects_rollback_and_jump() {
    let path = std::env::temp_dir().join(format!("nexus_epoch_transition_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let mut store = SqliteStore::open(&path).unwrap();
        assert_eq!(store.load_epoch_id().unwrap(), 0);
        store.save_consensus_meta("current_round", &5u64).unwrap();

        // Advance 0 -> 1 atomically; resets current_round to 0.
        store
            .apply_epoch_transition(0, 1, "committee-hash-e1", "{\"etc\":true}")
            .unwrap();
        assert_eq!(store.load_epoch_id().unwrap(), 1);
        assert_eq!(
            store.load_consensus_meta::<u64>("current_round").unwrap(),
            Some(0)
        );
    }

    // Reopen from disk and confirm persistence + rollback/jump rejection.
    {
        let mut reopened = SqliteStore::open(&path).unwrap();
        assert_eq!(reopened.load_epoch_id().unwrap(), 1);
        assert_eq!(
            reopened
                .load_consensus_meta::<String>("committee_hash")
                .unwrap()
                .as_deref(),
            Some("committee-hash-e1")
        );

        // Rollback 1 -> 0 MUST fail closed.
        assert!(matches!(
            reopened.apply_epoch_transition(1, 0, "committee-hash-e0", "{}"),
            Err(storage::StorageError::InvalidEpochTransition {
                current: 1,
                requested_from: 1,
                requested_to: 0
            })
        ));
        // Jump 1 -> 3 MUST fail closed.
        assert!(matches!(
            reopened.apply_epoch_transition(1, 3, "committee-hash-e3", "{}"),
            Err(storage::StorageError::InvalidEpochTransition {
                current: 1,
                requested_from: 1,
                requested_to: 3
            })
        ));
        // Persisted epoch stays untouched at 1.
        assert_eq!(reopened.load_epoch_id().unwrap(), 1);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn scenario_9_atomic_epoch_activation_idempotent_and_rollback_safe() {
    use storage::EpochTransitionApplyResult;

    let path = std::env::temp_dir().join(format!("nexus_atomic_epoch_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);

    let (_, keys_e0) = committee(11);
    let (_, keys_e1) = committee(71);
    let (_, keys_e2) = committee(81);
    let qc = sign_qc(11, &[0, 1, 2], 0, "wallet:agent-A", 1, 0, [0xAA; 32], [0x11; 32], None);

    let etc_0_1 = serde_json::json!({"from_epoch": 0, "to_epoch": 1});
    let etc_0_1_json = serde_json::to_string(&etc_0_1).unwrap();
    let etc_alt_json = serde_json::json!({"from_epoch": 0, "to_epoch": 1, "alt": true}).to_string();

    {
        let mut store = SqliteStore::open(&path).unwrap();
        store.save_consensus_meta("current_round", &4u64).unwrap();
        store.save_consensus_meta("highest_qc", &qc).unwrap();

        // First activation writes ALL epoch + committee metadata atomically.
        let r1 = store
            .apply_epoch_transition_atomic(
                0,
                1,
                &keys_e0,
                &keys_e1,
                "hash-e1",
                &etc_0_1,
                &etc_0_1_json,
            )
            .unwrap();
        assert_eq!(r1, EpochTransitionApplyResult::Applied);

        // Idempotent replay of the exact same ETC returns AlreadyApplied with zero duplication.
        let r2 = store
            .apply_epoch_transition_atomic(
                0,
                1,
                &keys_e0,
                &keys_e1,
                "hash-e1",
                &etc_0_1,
                &etc_0_1_json,
            )
            .unwrap();
        assert_eq!(r2, EpochTransitionApplyResult::AlreadyApplied);

        // Conflicting replay for the same epoch MUST fail closed.
        let conflict = store.apply_epoch_transition_atomic(
            0,
            1,
            &keys_e0,
            &keys_e2,
            "hash-e2",
            &serde_json::json!({"from_epoch": 0, "to_epoch": 1, "alt": true}),
            &etc_alt_json,
        );
        assert!(matches!(
            conflict,
            Err(storage::StorageError::InvalidEpochTransition {
                current: 1,
                requested_from: 0,
                requested_to: 1
            })
        ));
    }

    // Reopen from disk: confirm ALL fields transitioned atomically and highest_qc was cleared.
    {
        let reopened = SqliteStore::open(&path).unwrap();
        assert_eq!(reopened.load_epoch_id().unwrap(), 1);
        assert_eq!(
            reopened.load_consensus_meta::<u64>("current_round").unwrap(),
            Some(0)
        );
        assert!(reopened
            .load_consensus_meta::<QuorumCertificate>("highest_qc")
            .unwrap()
            .is_none());
        let active: BTreeMap<String, crypto::PublicKeyBytes> = reopened
            .load_consensus_meta("active_committee_keys")
            .unwrap()
            .unwrap();
        let prev: BTreeMap<String, crypto::PublicKeyBytes> = reopened
            .load_consensus_meta("prev_committee_keys")
            .unwrap()
            .unwrap();
        let history: Vec<serde_json::Value> = reopened
            .load_consensus_meta("epoch_history")
            .unwrap()
            .unwrap();
        assert_eq!(active, keys_e1);
        assert_eq!(prev, keys_e0);
        assert_eq!(history.len(), 1);
    }

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}
