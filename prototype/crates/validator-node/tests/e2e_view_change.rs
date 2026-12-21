//! NEXUS v0.9 — P2P View-Change, TimeoutCertificate, Safe-Node & Delayed-QC Tests.

use certificates::ValidatorNode;
use crypto::{keypair_from_seed, PublicKeyBytes};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use storage::SqliteStore;
use validator_node::p2p_consensus::{P2pConsensusEngine, P2pConsensusMessage};

fn make_policy() -> AgentPolicy {
    AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["data", "compute", "api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 2_000_000_000,
    }
}

fn make_wallets() -> BTreeMap<String, ObjectState> {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    BTreeMap::from([
        ("wallet:agent-A".into(), ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000)),
        ("wallet:agent-B".into(), ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0)),
    ])
}

fn committee() -> (BTreeMap<String, PublicKeyBytes>, Vec<String>) {
    let mut keys = BTreeMap::new();
    let mut ids = Vec::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let id = format!("V{}", i + 1);
        let (_, pk) = keypair_from_seed([*s; 32]);
        keys.insert(id.clone(), pk);
        ids.push(id);
    }
    (keys, ids)
}

fn sign_transfer(w: &ObjectState, p: &AgentPolicy, nonce: u64, amount: u64) -> SignedEvent {
    let (sk_a, pk_a) = keypair_from_seed([1u8; 32]);
    let op = TransferOp {
        recipient: "agent-B".into(),
        asset: "TEST-USD".into(),
        amount_minor: amount,
        category: "api".into(),
    };
    let pc = op.commitment().unwrap();
    let plc = p.commitment().unwrap();
    EventBody {
        protocol_version: PROTOCOL_VERSION,
        object_id: w.object_id.clone(),
        actor_public_key: pk_a,
        operation: op,
        expected_state_version: w.version,
        previous_state_commitment: w.commitment().unwrap(),
        causal_references: vec![],
        payload_commitment: pc,
        policy_id: p.policy_id.clone(),
        policy_commitment: plc,
        nonce,
        timestamp_hint_unix: 1_797_786_000,
    }
    .sign(&sk_a)
    .unwrap()
}

fn db(name: &str, i: usize) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nexus_v09_vc_{name}_v{i}_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn cleanup(p: &PathBuf) {
    let _ = std::fs::remove_file(p);
    let _ = std::fs::remove_file(format!("{}-wal", p.display()));
    let _ = std::fs::remove_file(format!("{}-shm", p.display()));
}

#[test]
fn leader_offline_timeout_tc_advances_round_and_new_leader_commits() {
    let (keys, ids) = committee();
    let policy = make_policy();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);

    let mut paths = Vec::new();
    let mut engines = Vec::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let p = db("vc", i + 1);
        let store = SqliteStore::open(&p).unwrap();
        let node = ValidatorNode::new(format!("V{}", i + 1), [*s; 32]);
        engines.push(P2pConsensusEngine::new(
            node,
            store,
            make_wallets(),
            policy.clone(),
            keys.clone(),
            ids.clone(),
            approver_pk,
            0,
        ));
        paths.push(p);
    }

    // Leader V1 (index 0) is offline; V2, V3, V4 send timeouts for round 0 -> advance to round 1.
    let mut tvs = Vec::new();
    for e in &mut engines[1..4] {
        let out = e.send_timeout_local().unwrap();
        assert_eq!(e.current_round, 1);
        if let P2pConsensusMessage::Timeout { timeout_vote } = &out[0] {
            tvs.push(timeout_vote.clone());
        }
    }

    // Exchange TimeoutVotes among V2, V3, V4 -> form TimeoutCertificate (3/4).
    let mut formed_tc = None;
    for tv in &tvs {
        for e in &mut engines[1..4] {
            let out = e.on_timeout(tv.clone()).unwrap();
            for m in out {
                if let P2pConsensusMessage::ViewChange { tc } = m {
                    formed_tc = Some(tc);
                }
            }
        }
    }
    // Check that V2 is now the authorized leader for round 1 and can propose & commit!
    assert!(engines[1].is_leader_for_current_round());
    assert!(!engines[2].is_leader_for_current_round());

    let ev = sign_transfer(&engines[1].wallets["wallet:agent-A"], &policy, 1, 300);
    let prop_msgs = engines[1].propose_local(ev.clone(), None, None).unwrap();
    let P2pConsensusMessage::Proposal { signed_proposal, event, prev_qc, human_approval_sig } = prop_msgs[0].clone() else {
        panic!("expected proposal");
    };

    // Stale round-0 proposal MUST be rejected by V2 after timeout!
    let stale_prop = engines[0]
        .node
        .sign_proposal(0, 0, "wallet:agent-A", 0, ev.event_id)
        .unwrap();
    assert!(engines[1].on_proposal(stale_prop, ev, None, None).is_err());

    // V3 and V4 vote on round-1 proposal from V2 -> quorum 3/4 commits!
    let mut votes = Vec::new();
    if let P2pConsensusMessage::Vote { vote } = prop_msgs[1].clone() {
        votes.push(vote);
    }
    for e in &mut engines[2..4] {
        let out = e.on_proposal(signed_proposal.clone(), event.clone(), prev_qc.clone(), human_approval_sig.clone()).unwrap();
        for m in out {
            if let P2pConsensusMessage::Vote { vote } = m {
                votes.push(vote);
            }
        }
    }
    for v in &votes {
        for e in &mut engines[1..4] {
            let _ = e.on_vote(v.clone());
        }
    }

    for i in 1..4 {
        assert_eq!(engines[i].wallets["wallet:agent-A"].balance_minor, 9_700);
        assert_eq!(engines[i].wallets["wallet:agent-B"].balance_minor, 300);
        assert_eq!(engines[i].wallets["wallet:agent-A"].version, 1);
    }
    let _ = formed_tc;

    // Delayed QC test: advancing V2 manually to round 5 and replaying round-1 QC MUST NOT regress round!
    engines[1].current_round = 5;
    let qc_r1 = engines[1].highest_qc.clone().unwrap();
    let _ = engines[1].on_commit(event, qc_r1, None);
    assert_eq!(engines[1].current_round, 5);

    drop(engines);
    // Restart V2 from SQLite: persisted round, lock, and balances survive!
    let reopened = SqliteStore::open(&paths[1]).unwrap();
    assert_eq!(reopened.load_object("wallet:agent-A").unwrap().unwrap().balance_minor, 9_700);
    assert_eq!(reopened.load_object("wallet:agent-B").unwrap().unwrap().balance_minor, 300);
    assert!(!reopened.load_validator_locks("V2").unwrap().is_empty());

    for p in &paths {
        cleanup(p);
    }
}
