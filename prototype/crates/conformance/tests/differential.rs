//! NEXUS v0.10 — Rust–TLA+ Differential Conformance Test Suite.
//!
//! Tests real `P2pConsensusEngine` traces (with SQLite persistence & reopen)
//! against the unmodified `prototype/formal/NexusConsensus_Epoch.tla` model,
//! plus an adversarial corpus of negative traces verifying every safety rule.

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, CommitteeConfig, ElectionProof,
    SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{
    committee_hash, EpochTransitionCertificate, QuorumCertificate, ValidatorNode, Vote,
};
use conformance::{
    check_trace, render_tla_trace_module, tla_committee_hash, CanonicalAction, CanonicalTrace,
    CommitRef, ConformanceError, ModelParams, NodeStateSnapshot, TraceAdapter,
};
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use validator_node::p2p_consensus::{P2pConsensusEngine, P2pConsensusMessage};

fn make_policy() -> AgentPolicy {
    AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 2_000_000_000,
    }
}

fn genesis_wallets() -> BTreeMap<String, ObjectState> {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    BTreeMap::from([
        (
            "wallet:agent-A".into(),
            ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000),
        ),
        (
            "wallet:agent-B".into(),
            ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0),
        ),
    ])
}

fn committee_e0() -> (BTreeMap<String, PublicKeyBytes>, Vec<String>) {
    let mut keys = BTreeMap::new();
    let mut ids = Vec::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let id = format!("V{}", i + 1);
        keys.insert(id.clone(), keypair_from_seed([*s; 32]).1);
        ids.push(id);
    }
    (keys, ids)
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

fn build_verified_transition(
    from_epoch: u64,
    prev_seed: [u8; 32],
    prev_members_seeds: &[(String, u8)],
    eligible_seeds: &[(String, u8)],
    entropy_tag: u8,
) -> (VerifiedEpochTransition, crypto::Digest) {
    let mut prev_members = BTreeMap::new();
    let mut vkeys: Vec<(String, SigningKey, PublicKeyBytes)> = Vec::new();
    let mut vnodes = Vec::new();
    for (id, s) in prev_members_seeds {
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
    let ent = [[entropy_tag; 32], [entropy_tag + 1; 32], [entropy_tag + 2; 32]];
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
    let result =
        elect_committee(&prev_cfg, &eligible, &BTreeSet::new(), &seed_outcome.final_seed).unwrap();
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
        committee_size: prev_members_seeds.len(),
        quorum_threshold: 3,
        votes: etc_votes,
    };
    (
        VerifiedEpochTransition {
            etc,
            election_proof: proof,
        },
        result.committee_hash,
    )
}

#[test]
fn positive_full_lifecycle_real_rust_runtime_matches_tla_model() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let (keys, ids) = committee_e0();
    let e0_hash = committee_hash(&keys).unwrap();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);

    // Spin up 3 real P2pConsensusEngines (quorum) with isolated SQLite DBs.
    let mut engines = Vec::new();
    let mut db_paths = Vec::new();
    for (i, s) in [11u8, 12, 13].iter().enumerate() {
        let id = format!("V{}", i + 1);
        let p = tmp.join(format!("nexus_diff_{id}_{pid}.db"));
        let _ = std::fs::remove_file(&p);
        let store = SqliteStore::open(&p).unwrap();
        let wallets = genesis_wallets();
        for w in wallets.values() {
            store.save_object(w).unwrap();
        }
        engines.push(P2pConsensusEngine::new(
            ValidatorNode::new(id, [*s; 32]),
            store,
            wallets,
            make_policy(),
            keys.clone(),
            ids.clone(),
            approver_pk,
            0,
        ));
        db_paths.push(p);
    }

    let mut adapter = TraceAdapter::new();
    adapter.register_epoch_committee_hash(0, e0_hash);
    let mut trace = CanonicalTrace::new(
        "full_lifecycle_real_rust_runtime",
        ModelParams::default_4_validators([]),
    );

    // 1. Leader V1 proposes tx1 at round 0, epoch 0.
    let ev1 = sign_event(&engines[0].wallets["wallet:agent-A"], &make_policy(), 1, 250);
    let prop_msgs = engines[0].propose_local(ev1.clone(), None, None).unwrap();
    let (signed_prop, v1_vote) = match (&prop_msgs[0], &prop_msgs[1]) {
        (
            P2pConsensusMessage::Proposal {
                signed_proposal, ..
            },
            P2pConsensusMessage::Vote { vote },
        ) => (signed_proposal.clone(), vote.clone()),
        _ => panic!("expected Proposal and Vote"),
    };
    trace.push(adapter.adapt_vote(&v1_vote, false));

    // 2. V2 and V3 independently verify Proposal and emit signed Votes.
    let mut votes: Vec<Vote> = vec![v1_vote];
    let mut formed_qc: Option<QuorumCertificate> = None;
    for i in [1usize, 2] {
        let out = engines[i]
            .on_proposal(signed_prop.clone(), ev1.clone(), None, None)
            .unwrap();
        for m in out {
            if let P2pConsensusMessage::Vote { vote } = m {
                trace.push(adapter.adapt_vote(&vote, false));
                votes.push(vote);
            }
        }
    }
    // 3. Deliver votes to V1 until real Rust engine forms QC and commits.
    for v in &votes[1..] {
        let out = engines[0].on_vote(v.clone()).unwrap();
        for m in out {
            if let P2pConsensusMessage::Commit { qc, .. } = m {
                trace.push(adapter.adapt_qc(&qc));
                formed_qc = Some(qc);
            }
        }
    }
    let qc = formed_qc.expect("V1 must have formed a QC");
    let v1_snap_after_commit = adapter.adapt_snapshot(
        engines[0].epoch_id,
        engines[0].current_round,
        engines[0].committee_hash,
        engines[0]
            .last_lock
            .as_ref()
            .map(|l| (0, l.state_version, l.round, l.event_id)),
        engines[0].highest_qc.as_ref(),
        &[(0, 1, ev1.event_id)],
    );
    trace.push_with_snapshot(
        adapter.adapt_commit("V1", &qc, e0_hash),
        "V1",
        v1_snap_after_commit,
    );

    // 4. Epoch transition 0 -> 1 via verified dual-proof VerifiedEpochTransition.
    let e0_seeds = vec![
        ("V1".into(), 11u8),
        ("V2".into(), 12u8),
        ("V3".into(), 13u8),
        ("V4".into(), 14u8),
    ];
    let e1_eligible = vec![
        ("V1".into(), 71u8),
        ("V2".into(), 12u8),
        ("V3".into(), 13u8),
        ("V4".into(), 14u8),
    ];
    let (tx_0_1, e1_hash) = build_verified_transition(0, [0x10; 32], &e0_seeds, &e1_eligible, 0xC1);
    adapter.register_epoch_committee_hash(1, e1_hash);

    for v in &tx_0_1.etc.votes {
        trace.push(adapter.adapt_epoch_transition_vote(v, false));
    }
    trace.push(adapter.adapt_etc(&tx_0_1.etc));

    // Apply atomically on V1 in real Rust engine.
    engines[0].apply_epoch_transition_atomic(&tx_0_1).unwrap();
    let v1_snap_e1 = adapter.adapt_snapshot(
        engines[0].epoch_id,
        engines[0].current_round,
        engines[0].committee_hash,
        None,
        engines[0].highest_qc.as_ref(), // None: Rust clears highest_qc across epoch boundary!
        &[(0, 1, ev1.event_id)],
    );
    trace.push_with_snapshot(adapter.adapt_advance_epoch("V1", &tx_0_1), "V1", v1_snap_e1);

    // 5. Simulate Crash & Restart of V1 from SQLite (NO --epoch override!).
    let v1_db = db_paths[0].clone();
    drop(engines);
    let reopened = SqliteStore::open(&v1_db).unwrap();
    let recovered = P2pConsensusEngine::new_verified(
        ValidatorNode::new("V1", [71u8; 32]),
        reopened,
        genesis_wallets(),
        make_policy(),
        keys,
        approver_pk,
        None,
        1,
    )
    .unwrap();
    let v1_recovered_snap = adapter.adapt_snapshot(
        recovered.epoch_id,
        recovered.current_round,
        recovered.committee_hash,
        None,
        recovered.highest_qc.as_ref(),
        &[(0, 1, ev1.event_id)],
    );
    trace.push(CanonicalAction::CrashAndRestart {
        validator: "V1".into(),
        snapshot: v1_recovered_snap,
    });

    // Update model event universe & check trace differentially!
    trace.params.events = adapter.registered_events();
    let report = check_trace(&trace).expect("real Rust trace must conform to NexusConsensus_Epoch.tla");
    assert_eq!(report.final_epochs["V1"], 1);
    assert_eq!(report.final_rounds["V1"], 0);
    assert_eq!(report.final_commits["V1"], 1);
    assert!(
        report
            .explicit_abstraction_notes
            .iter()
            .any(|n| n.contains("rust_clears_highest_qc_on_epoch_advance")),
        "expected explicit abstraction note for highest_qc clearing"
    );
    assert!(
        report
            .explicit_abstraction_notes
            .iter()
            .any(|n| n.contains("rust_advances_round_on_commit")),
        "expected explicit abstraction note for round advance on commit"
    );

    let rendered = render_tla_trace_module(&trace);
    assert!(rendered.contains("NexusConsensus_Epoch.tla (UNMODIFIED)"));

    for p in db_paths {
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{}-wal", p.display()));
        let _ = std::fs::remove_file(format!("{}-shm", p.display()));
    }
}

#[test]
fn positive_determinism_vote_permutation_converges_identically() {
    let make_trace = |order: &[&str]| {
        let mut t = CanonicalTrace::new("perm", ModelParams::default_4_validators(["e1".into()]));
        for &vid in order {
            t.push(CanonicalAction::HonestVote {
                validator: vid.into(),
                epoch: 0,
                version: 1,
                round: 0,
                event: "e1".into(),
            });
        }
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
        t
    };

    let r1 = check_trace(&make_trace(&["V1", "V2", "V3"])).unwrap();
    let r2 = check_trace(&make_trace(&["V3", "V1", "V2"])).unwrap();
    assert_eq!(r1.final_epochs, r2.final_epochs);
    assert_eq!(r1.final_rounds, r2.final_rounds);
    assert_eq!(r1.final_commits, r2.final_commits);
}

#[test]
fn negative_honest_equivocation_rejected() {
    let mut t = CanonicalTrace::new(
        "neg_equiv",
        ModelParams::default_4_validators(["e1".into(), "e2".into()]),
    );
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
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_epoch_jump_0_to_2_rejected() {
    let mut t = CanonicalTrace::new("neg_jump", ModelParams::default_4_validators([]));
    t.push(CanonicalAction::FormEtc {
        from_epoch: 0,
        to_epoch: 2,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(2),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_epoch_rollback_1_to_0_rejected() {
    let mut t = CanonicalTrace::new("neg_rollback", ModelParams::default_4_validators([]));
    for v in ["V1", "V2", "V3"] {
        t.push(CanonicalAction::SendEpochTransitionVote {
            validator: v.into(),
            from_epoch: 0,
            to_epoch: 1,
            from_hash: tla_committee_hash(0),
            to_hash: tla_committee_hash(1),
        });
    }
    t.push(CanonicalAction::FormEtc {
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    t.push(CanonicalAction::AdvanceEpoch {
        validator: "V1".into(),
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
    });
    t.push(CanonicalAction::AdvanceEpoch {
        validator: "V1".into(),
        from_epoch: 1,
        to_epoch: 0,
        from_hash: tla_committee_hash(1),
        to_hash: tla_committee_hash(0),
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_rogue_committee_hash_etc_rejected() {
    let mut t = CanonicalTrace::new("neg_rogue_hash", ModelParams::default_4_validators([]));
    t.push(CanonicalAction::SendEpochTransitionVote {
        validator: "V1".into(),
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: 9001, // rogue unregistered committee hash sentinel
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_cross_epoch_commit_rejected() {
    let mut t = CanonicalTrace::new(
        "neg_cross_epoch",
        ModelParams::default_4_validators(["e1".into()]),
    );
    for v in ["V1", "V2", "V3"] {
        t.push(CanonicalAction::HonestVote {
            validator: v.into(),
            epoch: 0,
            version: 1,
            round: 0,
            event: "e1".into(),
        });
    }
    t.push(CanonicalAction::FormQc {
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    for v in ["V1", "V2", "V3"] {
        t.push(CanonicalAction::SendEpochTransitionVote {
            validator: v.into(),
            from_epoch: 0,
            to_epoch: 1,
            from_hash: tla_committee_hash(0),
            to_hash: tla_committee_hash(1),
        });
    }
    t.push(CanonicalAction::FormEtc {
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    t.push(CanonicalAction::AdvanceEpoch {
        validator: "V1".into(),
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
    });
    // Attempt to commit epoch-0 QC while V1 is in epoch 1!
    t.push(CanonicalAction::Commit {
        validator: "V1".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
        committee_hash: tla_committee_hash(0),
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_qc_insufficient_quorum_rejected() {
    let mut t = CanonicalTrace::new(
        "neg_low_quorum",
        ModelParams::default_4_validators(["e1".into()]),
    );
    t.push(CanonicalAction::HonestVote {
        validator: "V1".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
    });
    t.push(CanonicalAction::HonestVote {
        validator: "V2".into(),
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
    });
    t.push(CanonicalAction::FormQc {
        epoch: 0,
        version: 1,
        round: 0,
        event: "e1".into(),
        quorum: ["V1", "V2"].into_iter().map(String::from).collect(),
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(err, ConformanceError::TransitionRejected { .. }));
}

#[test]
fn negative_crash_recovery_regression_rejected() {
    let mut t = CanonicalTrace::new(
        "neg_crash_regress",
        ModelParams::default_4_validators(["e1".into()]),
    );
    for v in ["V1", "V2", "V3"] {
        t.push(CanonicalAction::SendEpochTransitionVote {
            validator: v.into(),
            from_epoch: 0,
            to_epoch: 1,
            from_hash: tla_committee_hash(0),
            to_hash: tla_committee_hash(1),
        });
    }
    t.push(CanonicalAction::FormEtc {
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
        quorum: ["V1", "V2", "V3"].into_iter().map(String::from).collect(),
    });
    t.push(CanonicalAction::AdvanceEpoch {
        validator: "V1".into(),
        from_epoch: 0,
        to_epoch: 1,
        from_hash: tla_committee_hash(0),
        to_hash: tla_committee_hash(1),
    });
    t.push(CanonicalAction::CrashAndRestart {
        validator: "V1".into(),
        snapshot: NodeStateSnapshot {
            epoch: 0, // REGRESSED!
            round: 0,
            committee_hash: tla_committee_hash(0),
            locked: None,
            highest_qc: None,
            committed: BTreeSet::<CommitRef>::new(),
        },
    });
    let err = check_trace(&t).unwrap_err();
    assert!(matches!(
        err,
        ConformanceError::InvariantViolation {
            invariant: "CrashRecoveryEquivalence",
            ..
        }
    ));
}
