//! NEXUS v0.10 — Independent Replay & Checker Mutation Testing Suite.
//!
//! 1. Independent replay: exports a canonical trace JSON file and verifies it
//!    in a completely separate OS process (`replay_trace`) with zero shared state.
//! 2. Mutation testing: systematically injects 6 deliberate illegal mutations
//!    into the exported trace and asserts `replay_trace` exits non-zero on EVERY one.
//! 3. Trace completeness: verifies omitted causal actions (`Commit`, `AdvanceEpoch`)
//!    are caught instead of producing false conformance.

use conformance::{
    tla_committee_hash, verify_trace_completeness, CanonicalAction, CanonicalTrace, CommitRef,
    ConformanceError, LockRef, ModelParams, NodeStateSnapshot, QcRef,
};
use std::collections::BTreeSet;
use std::process::Command;

fn valid_full_lifecycle_trace() -> CanonicalTrace {
    let mut t = CanonicalTrace::new(
        "independent_replay_lifecycle",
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
    let commit_set = BTreeSet::from([CommitRef {
        epoch: 0,
        ver: 1,
        ev: "e1".into(),
    }]);
    t.push_with_snapshot(
        CanonicalAction::Commit {
            validator: "V1".into(),
            epoch: 0,
            version: 1,
            round: 0,
            event: "e1".into(),
            committee_hash: tla_committee_hash(0),
        },
        "V1",
        NodeStateSnapshot {
            epoch: 0,
            round: 1, // explicit abstraction note: rust_advances_round_on_commit
            committee_hash: tla_committee_hash(0),
            locked: Some(LockRef {
                epoch: 0,
                ver: 1,
                r: 0,
                ev: "e1".into(),
            }),
            highest_qc: Some(QcRef {
                epoch: 0,
                ver: 1,
                r: 0,
                ev: "e1".into(),
            }),
            committed: commit_set.clone(),
        },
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
    let e1_snap = NodeStateSnapshot {
        epoch: 1,
        round: 0,
        committee_hash: tla_committee_hash(1),
        locked: None,
        highest_qc: None, // explicit abstraction note: rust_clears_highest_qc_on_epoch_advance
        committed: commit_set,
    };
    t.push_with_snapshot(
        CanonicalAction::AdvanceEpoch {
            validator: "V1".into(),
            from_epoch: 0,
            to_epoch: 1,
            from_hash: tla_committee_hash(0),
            to_hash: tla_committee_hash(1),
        },
        "V1",
        e1_snap.clone(),
    );
    t.push(CanonicalAction::CrashAndRestart {
        validator: "V1".into(),
        snapshot: e1_snap,
    });
    t
}

fn run_replay_bin(trace: &CanonicalTrace, label: &str) -> std::process::Output {
    let path = std::env::temp_dir().join(format!(
        "nexus_replay_{label}_{}.json",
        std::process::id()
    ));
    std::fs::write(&path, trace.to_json_pretty().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_replay_trace"))
        .arg(&path)
        .output()
        .expect("spawn replay_trace");
    let _ = std::fs::remove_file(&path);
    out
}

#[test]
fn independent_process_replay_accepts_valid_trace_and_catches_all_mutations() {
    let base = valid_full_lifecycle_trace();
    let ok_out = run_replay_bin(&base, "valid");
    assert!(
        ok_out.status.success(),
        "valid trace must pass independent replay: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["final_epochs"]["V1"], 1);
    assert_eq!(parsed["final_commits"]["V1"], 1);
    assert!(parsed["trace_digest_hex"].as_str().unwrap().len() == 64);

    // Mutation 1: drop one HonestVote so FormQc loses quorum backing.
    let mut m1 = base.clone();
    m1.steps.remove(0);
    assert!(!run_replay_bin(&m1, "m1_drop_vote").status.success());

    // Mutation 2: drop FormQc so Commit references a non-existent QC.
    let mut m2 = base.clone();
    m2.steps.remove(3);
    assert!(!run_replay_bin(&m2, "m2_drop_qc").status.success());

    // Mutation 3: tamper event ID in Commit.
    let mut m3 = base.clone();
    if let CanonicalAction::Commit { ref mut event, .. } = m3.steps[4].action {
        *event = "e_forged".into();
    }
    assert!(!run_replay_bin(&m3, "m3_tamper_commit_ev").status.success());

    // Mutation 4: jump epoch 0 -> 2 in AdvanceEpoch.
    let mut m4 = base.clone();
    if let CanonicalAction::AdvanceEpoch {
        ref mut to_epoch, ..
    } = m4.steps[9].action
    {
        *to_epoch = 2;
    }
    assert!(!run_replay_bin(&m4, "m4_epoch_jump").status.success());

    // Mutation 5: drop commit from post_snapshots (snapshot divergence).
    let mut m5 = base.clone();
    m5.steps[4]
        .post_snapshots
        .get_mut("V1")
        .unwrap()
        .committed
        .clear();
    assert!(!run_replay_bin(&m5, "m5_snapshot_commit_drop").status.success());

    // Mutation 6: regress epoch in CrashAndRestart snapshot.
    let mut m6 = base.clone();
    if let CanonicalAction::CrashAndRestart {
        ref mut snapshot, ..
    } = m6.steps[10].action
    {
        snapshot.epoch = 0;
        snapshot.committee_hash = tla_committee_hash(0);
    }
    assert!(!run_replay_bin(&m6, "m6_crash_regress").status.success());
}

#[test]
fn trace_completeness_detects_omitted_advance_epoch_and_commit() {
    // Case A: epoch changed in snapshot without an AdvanceEpoch action.
    let mut missing_epoch =
        CanonicalTrace::new("missing_epoch", ModelParams::default_4_validators([]));
    missing_epoch.push_with_snapshot(
        CanonicalAction::SendEpochTransitionVote {
            validator: "V1".into(),
            from_epoch: 0,
            to_epoch: 1,
            from_hash: tla_committee_hash(0),
            to_hash: tla_committee_hash(1),
        },
        "V1",
        NodeStateSnapshot {
            epoch: 0,
            round: 0,
            committee_hash: tla_committee_hash(0),
            locked: None,
            highest_qc: None,
            committed: BTreeSet::new(),
        },
    );
    missing_epoch.push_with_snapshot(
        CanonicalAction::CrashAndRestart {
            validator: "V1".into(),
            snapshot: NodeStateSnapshot {
                epoch: 1,
                round: 0,
                committee_hash: tla_committee_hash(1),
                locked: None,
                highest_qc: None,
                committed: BTreeSet::new(),
            },
        },
        "V1",
        NodeStateSnapshot {
            epoch: 1,
            round: 0,
            committee_hash: tla_committee_hash(1),
            locked: None,
            highest_qc: None,
            committed: BTreeSet::new(),
        },
    );
    let err = verify_trace_completeness(&missing_epoch).unwrap_err();
    assert!(matches!(
        err,
        ConformanceError::InvariantViolation {
            invariant: "TraceCompleteness",
            ..
        }
    ));

    // Case B: committed set grew without a Commit action.
    let mut missing_commit =
        CanonicalTrace::new("missing_commit", ModelParams::default_4_validators(["e1".into()]));
    missing_commit.push_with_snapshot(
        CanonicalAction::HonestVote {
            validator: "V1".into(),
            epoch: 0,
            version: 1,
            round: 0,
            event: "e1".into(),
        },
        "V1",
        NodeStateSnapshot {
            epoch: 0,
            round: 0,
            committee_hash: tla_committee_hash(0),
            locked: None,
            highest_qc: None,
            committed: BTreeSet::new(),
        },
    );
    missing_commit.push_with_snapshot(
        CanonicalAction::CrashAndRestart {
            validator: "V1".into(),
            snapshot: NodeStateSnapshot {
                epoch: 0,
                round: 0,
                committee_hash: tla_committee_hash(0),
                locked: None,
                highest_qc: None,
                committed: BTreeSet::from([CommitRef {
                    epoch: 0,
                    ver: 1,
                    ev: "e1".into(),
                }]),
            },
        },
        "V1",
        NodeStateSnapshot {
            epoch: 0,
            round: 0,
            committee_hash: tla_committee_hash(0),
            locked: None,
            highest_qc: None,
            committed: BTreeSet::from([CommitRef {
                epoch: 0,
                ver: 1,
                ev: "e1".into(),
            }]),
        },
    );
    let err = verify_trace_completeness(&missing_commit).unwrap_err();
    assert!(matches!(
        err,
        ConformanceError::InvariantViolation {
            invariant: "TraceCompleteness",
            ..
        }
    ));
}
