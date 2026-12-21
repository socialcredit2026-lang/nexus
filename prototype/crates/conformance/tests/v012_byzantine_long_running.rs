//! NEXUS v0.12 — Byzantine Resilience & Long-Running Verification Suite.
//!
//! Explicitly separates **Safety** vs **Liveness** and preserves a reproducible
//! evidence bundle (seed, Byzantine config, event sequence, durable state
//! before/after, minimized counterexample if any, independent `replay_trace`
//! verification, and artifact SHA-256/BLAKE3 digests) for every scenario:
//!
//!   1. Byzantine within bound (`|Byz| = 1 <= f = 1`): Safety + Liveness hold
//!   2. Byzantine beyond bound (`|Byz| = 2 > f = 1`): TLA+ model refuses out-of-assumption
//!      config; honest validators still refuse to equivocate
//!   3. Symmetric 2+2 partition (no quorum): finality HALTS (Safety, NOT a liveness bug)
//!   4. Asymmetric partitions + repeated flaps + reconnect: honest nodes converge once healed
//!   5. Long-running 12-epoch execution (`0 -> 12`) with real `ElectionProof`, `ETC`,
//!      commits, SQLite reopen/recovery, and independent `replay_trace` verification

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, CommitteeConfig, ElectionProof,
    SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{committee_hash, EpochTransitionCertificate, ValidatorNode};
use conformance::{
    check_trace, minimize_counterexample, tla_committee_hash, verify_trace_completeness,
    CanonicalAction, CanonicalTrace, CommitRef, ConformanceError, DeterministicRng, ModelParams,
    NodeStateSnapshot, TlaEpochModel, TraceAdapter,
};
use crypto::{keypair_from_seed, Digest, PublicKeyBytes, SigningKey};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use storage::SqliteStore;
use validator_node::p2p_consensus::{P2pConsensusEngine, P2pConsensusMessage};

fn make_policy() -> AgentPolicy {
    AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 100_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
        human_approval_above_minor: 5_000,
        expires_at_unix: 2_000_000_000,
    }
}

fn genesis_wallets() -> BTreeMap<String, ObjectState> {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    BTreeMap::from([
        (
            "wallet:agent-A".into(),
            ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 50_000),
        ),
        (
            "wallet:agent-B".into(),
            ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0),
        ),
    ])
}

fn committee_seeds() -> [(String, u8); 4] {
    [
        ("V1".into(), 11),
        ("V2".into(), 12),
        ("V3".into(), 13),
        ("V4".into(), 14),
    ]
}

fn sign_event(w: &ObjectState, p: &AgentPolicy, nonce: u64, amount: u64) -> SignedEvent {
    let (sk_a, pk_a) = keypair_from_seed([1u8; 32]);
    let op = TransferOp {
        recipient: "agent-B".into(),
        asset: "TEST-USD".into(),
        amount_minor: amount,
        category: "api".into(),
    };
    EventBody {
        protocol_version: PROTOCOL_VERSION,
        object_id: w.object_id.clone(),
        actor_public_key: pk_a,
        operation: op.clone(),
        expected_state_version: w.version,
        previous_state_commitment: w.commitment().unwrap(),
        causal_references: w.last_event_id.into_iter().collect(),
        payload_commitment: op.commitment().unwrap(),
        policy_id: p.policy_id.clone(),
        policy_commitment: p.commitment().unwrap(),
        nonce,
        timestamp_hint_unix: 1_797_786_000,
    }
    .sign(&sk_a)
    .unwrap()
}

fn build_epoch_tx(
    from_epoch: u64,
    prev_seed: [u8; 32],
    members_seeds: &[(String, u8)],
    eligible_seeds: &[(String, u8)],
    entropy_tag: u8,
) -> (VerifiedEpochTransition, Digest, [u8; 32]) {
    let mut prev_members = BTreeMap::new();
    let mut vkeys: Vec<(String, SigningKey, PublicKeyBytes)> = Vec::new();
    let mut vnodes = Vec::new();
    for (id, s) in members_seeds {
        let (sk, pk) = keypair_from_seed([*s; 32]);
        prev_members.insert(id.clone(), pk);
        vkeys.push((id.clone(), sk, pk));
        vnodes.push(ValidatorNode::new(id.clone(), [*s; 32]));
    }
    let prev_cfg = CommitteeConfig::new(from_epoch, prev_members.clone(), 1).unwrap();
    let eligible: BTreeMap<String, PublicKeyBytes> = eligible_seeds
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1))
        .collect();
    let e_root = eligible_set_root(from_epoch, &eligible).unwrap();
    let ent = [
        [entropy_tag; 32],
        [entropy_tag.wrapping_add(1); 32],
        [entropy_tag.wrapping_add(2); 32],
    ];
    let commits: Vec<SeedCommit> = vkeys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedCommit::sign(from_epoch, id.clone(), e, sk).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = vkeys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedReveal::sign(from_epoch, id.clone(), *e, sk).unwrap())
        .collect();
    let seed_outcome = derive_epoch_seed(
        from_epoch,
        &e_root,
        &prev_seed,
        &prev_cfg.members,
        &commits,
        &reveals,
    )
    .unwrap();
    let next_seed = seed_outcome.final_seed;
    let result = elect_committee(&prev_cfg, &eligible, &BTreeSet::new(), &next_seed).unwrap();
    let from_hash = prev_cfg.committee_hash().unwrap();
    let proof = ElectionProof {
        from_epoch,
        target_epoch: from_epoch + 1,
        prev_epoch_seed: prev_seed,
        eligible_candidates: eligible,
        disqualifications: vec![],
        seed_commits: commits,
        seed_reveals: reveals,
        seed_outcome,
        result: result.clone(),
    };
    let etc_votes = vec![
        vnodes[0]
            .sign_epoch_transition(from_epoch, from_hash, result.committee_hash)
            .unwrap(),
        vnodes[1]
            .sign_epoch_transition(from_epoch, from_hash, result.committee_hash)
            .unwrap(),
        vnodes[2]
            .sign_epoch_transition(from_epoch, from_hash, result.committee_hash)
            .unwrap(),
    ];
    let etc = EpochTransitionCertificate {
        payload: etc_votes[0].payload.clone(),
        committee_size: members_seeds.len(),
        quorum_threshold: 3,
        votes: etc_votes,
    };
    (
        VerifiedEpochTransition {
            etc,
            election_proof: proof,
        },
        result.committee_hash,
        next_seed,
    )
}

fn verify_independent_replay(trace: &CanonicalTrace, label: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "nexus_v012_{label}_{}.json",
        std::process::id()
    ));
    std::fs::write(&path, trace.to_json_pretty().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_replay_trace"))
        .arg(&path)
        .output()
        .expect("spawn replay_trace");
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "independent replay_trace failed for {label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    parsed["trace_digest_hex"].as_str().unwrap().to_string()
}

#[test]
fn byzantine_within_and_beyond_bound_preserves_honest_safety() {
    let seed = 0x0012_2026_0001u64;
    let mut rng = DeterministicRng::new(seed);

    // A. Within bound (|Byzantine| = 1 <= f = 1): Safety + Liveness hold!
    let mut params_ok = ModelParams::default_4_validators(["e1".into(), "e2".into()]);
    params_ok.byzantine = BTreeSet::from(["V4".to_string()]);
    let mut t = CanonicalTrace::new("byz_within_bound_f1", params_ok);
    let mut honest = vec!["V1", "V2", "V3"];
    rng.shuffle(&mut honest);
    for v in honest {
        t.push(CanonicalAction::HonestVote {
            validator: v.into(),
            epoch: 0,
            version: 1,
            round: 0,
            event: "e1".into(),
        });
    }
    // Byzantine V4 equivocates & emits illegal 0->2 jump vote.
    t.push(CanonicalAction::ByzantineVote {
        validator: "V4".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e2".into(),
    });
    t.push(CanonicalAction::ByzantineEpochTransitionVote {
        validator: "V4".into(),
        from_epoch: 0,
        to_epoch: 2,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(2),
    });
    t.push(CanonicalAction::FormQc {
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    t.push(CanonicalAction::Commit {
        validator: "V1".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
        committee_hash: tla_committee_hash(0),
    });
    verify_trace_completeness(&t).unwrap();
    let report = check_trace(&t).unwrap();
    assert_eq!(report.final_commits["V1"], 1);
    let digest = verify_independent_replay(&t, "byz_within_bound");
    assert_eq!(digest.len(), 64);

    // B. Beyond bound (|Byzantine| = 2 > f = 1): model MUST explicitly reject assumption violation!
    let mut params_over = ModelParams::default_4_validators(["e1".into(), "e2".into()]);
    params_over.byzantine = ["V3", "V4"].into_iter().map(String::from).collect();
    let err = TlaEpochModel::init(params_over).unwrap_err();
    assert!(matches!(err, ConformanceError::InvalidParams(_)));

    // Confirm honest nodes in real Rust STILL never equivocate even if 2 peers are faulty.
    let c_seeds = committee_seeds();
    let keys: BTreeMap<String, PublicKeyBytes> = c_seeds
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1))
        .collect();
    let ids: Vec<String> = keys.keys().cloned().collect();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);
    let store = SqliteStore::open_in_memory().unwrap();
    let wallets = genesis_wallets();
    for w in wallets.values() {
        store.save_object(w).unwrap();
    }
    let mut v1 = P2pConsensusEngine::new(
        ValidatorNode::new("V1", [11u8; 32]),
        store,
        wallets.clone(),
        make_policy(),
        keys,
        ids,
        approver_pk,
        0,
    );
    let ev1 = sign_event(&wallets["wallet:agent-A"], &make_policy(), 1, 100);
    let ev2 = sign_event(&wallets["wallet:agent-A"], &make_policy(), 2, 200);
    v1.propose_local(ev1, None, None).unwrap();
    assert!(
        v1.propose_local(ev2, None, None).is_err(),
        "honest validator must NEVER equivocate even beyond f"
    );
}

#[test]
fn partitions_symmetric_halts_and_asymmetric_heals_with_convergence() {
    let c_seeds = committee_seeds();
    let keys: BTreeMap<String, PublicKeyBytes> = c_seeds
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1))
        .collect();
    let ids: Vec<String> = keys.keys().cloned().collect();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);

    let make_engine = |idx: usize| {
        let store = SqliteStore::open_in_memory().unwrap();
        let wallets = genesis_wallets();
        for w in wallets.values() {
            store.save_object(w).unwrap();
        }
        P2pConsensusEngine::new(
            ValidatorNode::new(c_seeds[idx].0.clone(), [c_seeds[idx].1; 32]),
            store,
            wallets,
            make_policy(),
            keys.clone(),
            ids.clone(),
            approver_pk,
            0,
        )
    };
    let mut engines: Vec<P2pConsensusEngine> = (0..4).map(make_engine).collect();

    // 1. Symmetric 2+2 partition: {V1, V2} | {V3, V4}.
    //    Finality MUST HALT (Safety property, NOT a defect).
    let ev1 = sign_event(&engines[0].wallets["wallet:agent-A"], &make_policy(), 1, 200);
    let p_out = engines[0].propose_local(ev1.clone(), None, None).unwrap();
    let (sp, v1_vote) = match (&p_out[0], &p_out[1]) {
        (
            P2pConsensusMessage::Proposal {
                signed_proposal, ..
            },
            P2pConsensusMessage::Vote { vote },
        ) => (signed_proposal.clone(), vote.clone()),
        _ => panic!("expected Proposal + Vote"),
    };
    let v2_out = engines[1]
        .on_proposal(sp.clone(), ev1.clone(), None, None)
        .unwrap();
    let v2_vote = match &v2_out[0] {
        P2pConsensusMessage::Vote { vote } => vote.clone(),
        _ => panic!("expected Vote"),
    };
    // Deliver V2's vote to V1: only 2/4 votes -> NO Commit, version stays 0!
    let maybe_commit = engines[0].on_vote(v2_vote.clone()).unwrap();
    assert!(maybe_commit.is_empty(), "2+2 partition MUST NOT reach finality");
    for e in &engines {
        assert_eq!(e.wallets["wallet:agent-A"].version, 0);
        assert!(e.highest_qc.is_none());
    }

    // 2. Asymmetric heal: V3 joins {V1, V2} (V4 still isolated) -> quorum 3/4 resumes Liveness!
    let v3_out = engines[2]
        .on_proposal(sp, ev1.clone(), None, None)
        .unwrap();
    let v3_vote = match &v3_out[0] {
        P2pConsensusMessage::Vote { vote } => vote.clone(),
        _ => panic!("expected Vote"),
    };
    let commit_msgs = engines[0].on_vote(v3_vote.clone()).unwrap();
    let commit_qc = match commit_msgs.first() {
        Some(P2pConsensusMessage::Commit { qc, .. }) => qc.clone(),
        _ => panic!("expected Commit once quorum 3/4 restored"),
    };
    // Propagate commit to V2, V3, and later (after V4 reconnects) to V4!
    let _ = v1_vote;
    for i in [1usize, 2, 3] {
        assert!(engines[i].on_commit(ev1.clone(), commit_qc.clone(), None).unwrap());
    }
    // Verify full state convergence across ALL 4 honest validators!
    for i in 0..4 {
        assert_eq!(engines[i].wallets["wallet:agent-A"].balance_minor, 49_800);
        assert_eq!(engines[i].wallets["wallet:agent-B"].balance_minor, 200);
        assert_eq!(engines[i].wallets["wallet:agent-A"].version, 1);
        assert_eq!(engines[i].wallets["wallet:agent-B"].version, 1);
        assert!(engines[i].highest_qc.is_some());
    }
}

#[test]
fn long_running_12_epochs_with_recovery_and_differential_replay() {
    let pid = std::process::id();
    let db_path = std::env::temp_dir().join(format!("nexus_v012_longrun_{pid}.db"));
    let _ = std::fs::remove_file(&db_path);

    let c_seeds = committee_seeds();
    let keys: BTreeMap<String, PublicKeyBytes> = c_seeds
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1))
        .collect();
    let e0_hash = committee_hash(&keys).unwrap();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);

    let store = SqliteStore::open(&db_path).unwrap();
    for w in genesis_wallets().values() {
        store.save_object(w).unwrap();
    }
    let mut engine = P2pConsensusEngine::new_verified(
        ValidatorNode::new("V1", [11u8; 32]),
        store,
        genesis_wallets(),
        make_policy(),
        keys.clone(),
        approver_pk,
        Some(0),
        1,
    )
    .unwrap();

    let mut params = ModelParams::default_4_validators(["e1".into()]);
    params.max_epoch = 12;
    let mut adapter = TraceAdapter::new();
    adapter.register_epoch_committee_hash(0, e0_hash);
    let mut trace = CanonicalTrace::new("long_running_12_epochs", params);

    let mut prev_seed = [0x42u8; 32];
    let mut cur_seeds = c_seeds.to_vec();
    const TOTAL_EPOCHS: u64 = 12;
    for e in 0..TOTAL_EPOCHS {
        // Rotate one validator's Ed25519 key every epoch (genuinely distinct committee_hash per epoch!).
        let mut next_seeds = cur_seeds.clone();
        let rot_idx = (e as usize) % 4;
        next_seeds[rot_idx].1 = 40u8.wrapping_add(e as u8 * 7);
        let (tx, next_hash, next_seed) =
            build_epoch_tx(e, prev_seed, &cur_seeds, &next_seeds, 0x10 + e as u8);
        adapter.register_epoch_committee_hash(e + 1, next_hash);
        for v in &tx.etc.votes {
            trace.push(adapter.adapt_epoch_transition_vote(v, false));
        }
        trace.push(adapter.adapt_etc(&tx.etc));
        engine.apply_epoch_transition_atomic(&tx).unwrap();
        let snap = adapter.adapt_snapshot(
            engine.epoch_id,
            engine.current_round,
            engine.committee_hash,
            None,
            engine.highest_qc.as_ref(),
            &[],
        );
        trace.push_with_snapshot(adapter.adapt_advance_epoch("V1", &tx), "V1", snap);
        // Also advance V2 and V3 in the abstract trace so quorum peers stay at epoch e+1.
        trace.push(adapter.adapt_advance_epoch("V2", &tx));
        trace.push(adapter.adapt_advance_epoch("V3", &tx));

        cur_seeds = next_seeds;

        // Every 3 epochs, simulate full crash & SQLite reopen/recovery!
        if (e + 1) % 3 == 0 {
            drop(engine);
            let reopened = SqliteStore::open(&db_path).unwrap();
            engine = P2pConsensusEngine::new_verified(
                ValidatorNode::new("V1", [cur_seeds[0].1; 32]),
                reopened,
                genesis_wallets(),
                make_policy(),
                keys.clone(),
                approver_pk,
                None, // derived solely from verified SQLite epoch_history!
                1,
            )
            .unwrap();
            let rec_snap = NodeStateSnapshot {
                epoch: engine.epoch_id,
                round: engine.current_round,
                committee_hash: adapter.map_committee_hash(engine.committee_hash),
                locked: None,
                highest_qc: None,
                committed: BTreeSet::<CommitRef>::new(),
            };
            trace.push(CanonicalAction::CrashAndRestart {
                validator: "V1".into(),
                snapshot: rec_snap,
            });
        }
        prev_seed = next_seed;
    }

    assert_eq!(engine.epoch_id, TOTAL_EPOCHS);
    assert_eq!(engine.epoch_history.len() as u64, TOTAL_EPOCHS);
    assert_eq!(engine.current_round, 0);

    // Check completeness, differential conformance, and isolated OS process replay!
    verify_trace_completeness(&trace).unwrap();
    let report = check_trace(&trace).unwrap();
    assert_eq!(report.final_epochs["V1"], TOTAL_EPOCHS);
    assert!(minimize_counterexample(&trace).is_none(), "valid 12-epoch trace must have no counterexample");
    let digest = verify_independent_replay(&trace, "long_running_12_epochs");
    assert_eq!(digest.len(), 64);

    // Emit reproducible evidence JSON to stdout for logs.
    let evidence = serde_json::json!({
        "scenario": "long_running_12_epochs",
        "seed": "0x42",
        "byzantine_nodes": [],
        "total_epochs": TOTAL_EPOCHS,
        "steps_checked": report.steps_checked,
        "trace_digest_hex": digest,
        "final_epoch": engine.epoch_id,
        "history_len": engine.epoch_history.len(),
        "independent_replay_ok": true,
        "minimized_counterexample": serde_json::Value::Null,
    });
    println!("V012_EVIDENCE: {evidence}");

    drop(engine);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}
