//! NEXUS v0.11 — Adversarial Differential Verification Test Suite.
//!
//! Covers all 6 non-negotiable v0.11 pillars:
//!   1. Checker mutation testing (6/6 mutants killed = 100%)
//!   2. Runtime mutation testing on real `P2pConsensusEngine`
//!   3. Trace completeness across adversarial corpus
//!   4. Deterministic adversarial trace generation (reordering, duplicates, Byzantine, crashes)
//!   5. Counterexample minimization (shrinks noisy failing traces to 1-2 step minimal cores)
//!   6. Independent replay via isolated `replay_trace` OS process

use certificates::{committee_hash, ValidatorNode};
use conformance::{
    check_trace, check_trace_with_mutation, generate_safe_adversarial_corpus,
    minimize_counterexample, tla_committee_hash, verify_trace_completeness, CanonicalAction,
    CanonicalTrace, CheckerMutation, CommitRef, ModelParams, NodeStateSnapshot,
    TransitionCoverage,
};
use crypto::{keypair_from_seed, PublicKeyBytes};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;
use storage::SqliteStore;
use validator_node::p2p_consensus::P2pConsensusEngine;

fn negative_trace_for_mutation(m: CheckerMutation) -> CanonicalTrace {
    let mut t = CanonicalTrace::new(
        format!("neg_{m:?}"),
        ModelParams::default_4_validators(["e1".into(), "e2".into()]),
    );
    match m {
        CheckerMutation::IgnoreEquivocation => {
            t.push(CanonicalAction::HonestVote {
                validator: "V1".into(),
                epoch: 0,
                version: 1,
                round: 0,
                event: "e1".into(),
            });
            t.push(CanonicalAction::HonestVote {
                validator: "V1".into(),
                epoch: 0,
                version: 1,
                round: 0,
                event: "e2".into(),
            });
        }
        CheckerMutation::IgnoreQuorumThreshold => {
            t.push(CanonicalAction::FormQc {
                epoch: 0,
                version: 1,
                round: 0,
                event: "e1".into(),
                quorum: ["V1", "V2"].into_iter().map(String::from).collect(),
            });
        }
        CheckerMutation::AllowEpochJump => {
            t.push(CanonicalAction::FormEtc {
                from_epoch: 0,
                to_epoch: 2,
                from_hash: tla_committee_hash(0),
                to_hash: tla_committee_hash(2),
                quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
            });
        }
        CheckerMutation::AllowRogueCommitteeHash => {
            t.push(CanonicalAction::SendEpochTransitionVote {
                validator: "V1".into(),
                from_epoch: 0,
                to_epoch: 1,
                from_hash: tla_committee_hash(0),
                to_hash: 9999,
            });
        }
        CheckerMutation::AllowCrossEpochCommit => {
            t.push(CanonicalAction::Commit {
                validator: "V1".into(),
                epoch: 1,
                version: 1,
                round: 0,
                event: "e1".into(),
                committee_hash: tla_committee_hash(1),
            });
        }
        CheckerMutation::IgnoreCrashRegression => {
            t.push(CanonicalAction::CrashAndRestart {
                validator: "V1".into(),
                snapshot: NodeStateSnapshot {
                    epoch: 2, // does not match durable epoch 0
                    round: 0,
                    committee_hash: tla_committee_hash(2),
                    locked: None,
                    highest_qc: None,
                    committed: BTreeSet::<CommitRef>::new(),
                },
            });
        }
    }
    t
}

#[test]
fn checker_mutation_testing_kills_100_percent_of_mutants() {
    let mut killed = 0usize;
    for m in CheckerMutation::ALL {
        let neg = negative_trace_for_mutation(m);
        // Real checker MUST reject the illegal trace.
        assert!(
            check_trace(&neg).is_err(),
            "real checker failed to reject negative trace for {m:?}"
        );
        // Mutated checker (with the rule deliberately weakened) falsely accepts it,
        // proving the negative trace specifically exercises and kills mutant `m`.
        assert!(
            check_trace_with_mutation(&neg, m).is_ok(),
            "mutant {m:?} was not differentiated by its negative trace"
        );
        killed += 1;
    }
    assert_eq!(killed, CheckerMutation::ALL.len());
}

#[test]
fn runtime_mutation_testing_real_engine_rejects_mutated_protocol_rules() {
    let mut keys: BTreeMap<String, PublicKeyBytes> = BTreeMap::new();
    let mut ids = Vec::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let id = format!("V{}", i + 1);
        keys.insert(id.clone(), keypair_from_seed([*s; 32]).1);
        ids.push(id);
    }
    let (sk_a, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let wallets = BTreeMap::from([
        (
            "wallet:agent-A".into(),
            ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000),
        ),
        (
            "wallet:agent-B".into(),
            ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0),
        ),
    ]);
    let policy = AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 2_000_000_000,
    };
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);
    let store = SqliteStore::open_in_memory().unwrap();
    for w in wallets.values() {
        store.save_object(w).unwrap();
    }
    let mut engine = P2pConsensusEngine::new(
        ValidatorNode::new("V1", [11u8; 32]),
        store,
        wallets.clone(),
        policy.clone(),
        keys.clone(),
        ids.clone(),
        approver_pk,
        0,
    );

    let make_ev = |nonce: u64, amount: u64| -> SignedEvent {
        let w = &wallets["wallet:agent-A"];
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
            causal_references: vec![],
            payload_commitment: op.commitment().unwrap(),
            policy_id: policy.policy_id.clone(),
            policy_commitment: policy.commitment().unwrap(),
            nonce,
            timestamp_hint_unix: 1_797_786_000,
        }
        .sign(&sk_a)
        .unwrap()
    };

    // Runtime mutant 1: conflicting vote at same (epoch, version, round) -> rejected by lock!
    let ev1 = make_ev(1, 100);
    let ev2 = make_ev(2, 200);
    engine.propose_local(ev1, None, None).unwrap();
    let conflict = engine.propose_local(ev2, None, None);
    assert!(conflict.is_err(), "conflicting honest lock must be rejected");

    // Runtime mutant 2: forged epoch-transition vote with wrong from_committee_hash -> rejected!
    let v2 = ValidatorNode::new("V2", [12u8; 32]);
    let rogue_from_hash = [0xFFu8; 32];
    let to_hash = committee_hash(&keys).unwrap();
    let bad_vote = v2.sign_epoch_transition(0, rogue_from_hash, to_hash).unwrap();
    assert!(
        engine.on_epoch_transition_vote(0, bad_vote).is_err(),
        "rogue from_committee_hash must be rejected"
    );

    // Runtime mutant 3: epoch-jump vote (0 -> 2) -> rejected!
    let mut jump_vote = v2.sign_epoch_transition(0, to_hash, to_hash).unwrap();
    jump_vote.payload.to_epoch = 2;
    assert!(
        engine.on_epoch_transition_vote(0, jump_vote).is_err(),
        "epoch jump vote must be rejected"
    );
}

#[test]
fn adversarial_corpus_passes_with_100_percent_action_coverage() {
    let corpus = generate_safe_adversarial_corpus(20261221);
    assert_eq!(corpus.len(), 4);

    let mut cov = TransitionCoverage::default();
    for (idx, trace) in corpus.iter().enumerate() {
        verify_trace_completeness(trace)
            .unwrap_or_else(|e| panic!("completeness failed on corpus[{idx}]: {e}"));
        let report = check_trace(trace)
            .unwrap_or_else(|e| panic!("conformance failed on corpus[{idx}]: {e}"));
        assert_eq!(report.final_epochs["V1"], 1);
        assert_eq!(report.final_commits["V1"], 1);
        cov.record_trace(trace);

        // Independent replay in isolated OS process for every trace in corpus.
        let path = std::env::temp_dir().join(format!(
            "nexus_v011_corp_{idx}_{}.json",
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
            "independent replay failed on corpus[{idx}]: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    assert_eq!(
        cov.covered_count(),
        cov.total_actions(),
        "expected 100% coverage of all 9 TLA+ actions, got {:.1}% ({:?})",
        cov.coverage_pct(),
        cov.counts()
    );
}

#[test]
fn counterexample_minimization_shrinks_noisy_trace_to_minimal_core() {
    // Build a long noisy trace (10+ valid steps) with an embedded honest equivocation.
    let mut noisy = generate_safe_adversarial_corpus(42)[0].clone();
    noisy.name = "noisy_with_equivocation".into();
    noisy.push(CanonicalAction::HonestVote {
        validator: "V1".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e2".into(), // conflicts with V1's earlier honest vote for e1!
    });
    assert!(noisy.steps.len() >= 12);
    assert!(check_trace(&noisy).is_err());

    let minimized = minimize_counterexample(&noisy).expect("must minimize failing trace");
    assert!(
        minimized.steps.len() <= 2,
        "expected minimal <=2-step counterexample, got {} steps: {:?}",
        minimized.steps.len(),
        minimized.steps
    );

    // Independently verify the minimized counterexample STILL fails in `replay_trace`.
    let path = std::env::temp_dir().join(format!(
        "nexus_v011_min_ce_{}.json",
        std::process::id()
    ));
    std::fs::write(&path, minimized.to_json_pretty().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_replay_trace"))
        .arg(&path)
        .output()
        .expect("spawn replay_trace");
    let _ = std::fs::remove_file(&path);
    assert!(
        !out.status.success(),
        "minimized counterexample must still fail independent replay_trace"
    );

    // Second minimization test: noisy trace with an embedded 0->2 epoch jump shrinks to 1 step!
    let mut noisy_jump = generate_safe_adversarial_corpus(99)[0].clone();
    noisy_jump.push(CanonicalAction::FormEtc {
        from_epoch: 0,
        to_epoch: 2,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(2),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    let min_jump = minimize_counterexample(&noisy_jump).expect("must minimize jump trace");
    assert_eq!(min_jump.steps.len(), 1, "epoch jump must shrink to 1 single step");
}
