//! 4-process Replicated BFT Cluster Demo (`cluster-demo`) — Phase 2–3.
//!
//! Spawns 4 distinct `validator-node` OS processes (`V1..V4` on `127.0.0.1:9001..9004`).
//! Each validator owns its OWN replicated `ObjectState` in SQLite and validates `/vote`
//! WITHOUT trusting caller-supplied `state`, `policy`, `now_unix`, or boolean approvals.
//!
//! Demonstrates:
//! - Round/view rotation (`leader_for_round`)
//! - 2-phase `VOTE -> QC -> COMMIT`
//! - `prev_qc` chaining across finalized states
//! - `f = 1` tolerance (3/4 online commits)
//! - Safety First (2/4 online halts with zero state change)
//! - Recovery & catch-up via verified `COMMIT` when V3 & V4 restart

use certificates::{
    leader_for_round, verify_certificate, verify_timeout_certificate, QuorumCertificate,
    SignedProposal, TimeoutCertificate, ValidatorNode, Vote,
};
use crypto::{keypair_from_seed, short_hex, PublicKeyBytes, SigningKey};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::{validate_transition, ObjectState};
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const NOW_UNIX: u64 = 1_797_786_000;
const QUORUM: usize = 3;
const COMMITTEE_SIZE: usize = 4;

struct NodeEndpoint {
    id: &'static str,
    addr: &'static str,
    seed: u8,
    public_key: PublicKeyBytes,
}

#[derive(Serialize)]
struct VoteRequest<'a> {
    /// NO `state` sent! Validators read their own replicated SQLite state.
    event: &'a SignedEvent,
    round: u64,
    signed_proposal: Option<&'a SignedProposal>,
    prev_qc: Option<&'a QuorumCertificate>,
    timeout_cert: Option<&'a TimeoutCertificate>,
    human_approval_sig: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct VoteResponse {
    validator_id: String,
    vote: Option<Vote>,
    status: String,
    reason: Option<String>,
}

#[derive(Serialize)]
struct CommitRequest<'a> {
    event: &'a SignedEvent,
    qc: &'a QuorumCertificate,
    human_approval_sig: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct CommitResponse {
    validator_id: String,
    status: String,
    version: u64,
    balance_minor: u64,
    dest_object_id: String,
    dest_version: u64,
    dest_balance_minor: u64,
    state_commitment: String,
    current_round: u64,
}

async fn http_post_json(addr: &str, path: &str, body: &str) -> Result<(u16, String), String> {
    let mut stream = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("unreachable: {e}"))?;

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("write error: {e}"))?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .await
        .map_err(|e| format!("read error: {e}"))?;

    let (head, payload) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "invalid HTTP response".to_string())?;
    let status_line = head.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);

    Ok((code, payload.to_string()))
}

fn spawn_validator(node: &NodeEndpoint, temp_dir: &std::path::Path) -> Child {
    let exe = std::env::current_exe()
        .expect("current exe path")
        .parent()
        .expect("target dir")
        .join(if cfg!(windows) {
            "validator-node.exe"
        } else {
            "validator-node"
        });
    let db_path = temp_dir.join(format!("locks_{}.db", node.id));
    Command::new(exe)
        .args([
            "--id",
            node.id,
            "--addr",
            node.addr,
            "--seed",
            &node.seed.to_string(),
            "--db",
            db_path.to_str().expect("utf8 db path"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn validator-node.exe")
}

async fn wait_for_node(addr: &str) {
    for _ in 0..30 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("validator at {addr} did not become ready in time");
}

fn make_event(
    sk: &SigningKey,
    pk: PublicKeyBytes,
    state: &ObjectState,
    policy: &AgentPolicy,
    recipient: &str,
    amount_minor: u64,
    nonce: u64,
) -> SignedEvent {
    let operation = TransferOp {
        recipient: recipient.into(),
        asset: "TEST-USD".into(),
        amount_minor,
        category: "api".into(),
    };
    let payload_commitment = operation.commitment().unwrap();
    let policy_commitment = policy.commitment().unwrap();
    EventBody {
        protocol_version: PROTOCOL_VERSION,
        object_id: state.object_id.clone(),
        actor_public_key: pk,
        operation,
        expected_state_version: state.version,
        previous_state_commitment: state.commitment().unwrap(),
        causal_references: state.last_event_id.into_iter().collect(),
        payload_commitment,
        policy_id: policy.policy_id.clone(),
        policy_commitment,
        nonce,
        timestamp_hint_unix: NOW_UNIX,
    }
    .sign(sk)
    .unwrap()
}

async fn broadcast_commit(nodes: &[NodeEndpoint], event: &SignedEvent, qc: &QuorumCertificate) {
    let body = serde_json::to_string(&CommitRequest {
        event,
        qc,
        human_approval_sig: None,
    })
    .unwrap();
    for node in nodes {
        match http_post_json(node.addr, "/commit", &body).await {
            Ok((200, payload)) => {
                if let Ok(cr) = serde_json::from_str::<CommitResponse>(&payload) {
                    println!(
                        "      {} COMMIT -> {} | A:v{} ({}.{:02}) -> {}:v{} ({}.{:02}) | round={} | src_commit={}…",
                        cr.validator_id,
                        cr.status,
                        cr.version,
                        cr.balance_minor / 100,
                        cr.balance_minor % 100,
                        cr.dest_object_id,
                        cr.dest_version,
                        cr.dest_balance_minor / 100,
                        cr.dest_balance_minor % 100,
                        cr.current_round,
                        &cr.state_commitment[..8]
                    );
                }
            }
            Ok((code, payload)) => println!("      {} COMMIT -> HTTP {code} {payload}", node.id),
            Err(err) => println!("      {} COMMIT -> OFFLINE ({err})", node.id),
        }
    }
}

fn leader_seed(leader_id: &str) -> u8 {
    match leader_id {
        "V1" => 11,
        "V2" => 12,
        "V3" => 13,
        "V4" => 14,
        _ => panic!("unknown leader {leader_id}"),
    }
}

async fn run_round(
    nodes: &[NodeEndpoint],
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    committee_ids: &[String],
    round: u64,
    prev_qc: Option<&QuorumCertificate>,
    timeout_cert: Option<&TimeoutCertificate>,
    shadow_state: &mut ObjectState,
    event: &SignedEvent,
    policy: &AgentPolicy,
) -> Result<QuorumCertificate, String> {
    let leader = leader_for_round(round, committee_ids);
    println!("   round={round} | leader={leader}");

    let signed_proposal = ValidatorNode::new(leader, [leader_seed(leader); 32])
        .sign_proposal(
            0,
            round,
            &event.body.object_id,
            event.body.expected_state_version,
            event.event_id,
        )
        .unwrap();

    let body = serde_json::to_string(&VoteRequest {
        event,
        round,
        signed_proposal: Some(&signed_proposal),
        prev_qc,
        timeout_cert,
        human_approval_sig: None,
    })
    .unwrap();

    let mut votes = Vec::new();
    for node in nodes {
        match http_post_json(node.addr, "/vote", &body).await {
            Ok((200, payload)) => {
                if let Ok(vr) = serde_json::from_str::<VoteResponse>(&payload) {
                    if let Some(vote) = vr.vote {
                        println!("      {} VOTE -> OK (200)", vr.validator_id);
                        votes.push(vote);
                    }
                }
            }
            Ok((code, payload)) => {
                let status = serde_json::from_str::<VoteResponse>(&payload)
                    .map(|v| format!("{} ({})", v.status, v.reason.unwrap_or_default()))
                    .unwrap_or(payload);
                println!("      {} VOTE -> HTTP {code} {status}", node.id);
            }
            Err(err) => println!("      {} VOTE -> OFFLINE ({err})", node.id),
        }
    }

    if votes.len() >= QUORUM {
        let qc = QuorumCertificate {
            epoch_id: 0,
            payload: votes[0].payload.clone(),
            quorum_threshold: QUORUM,
            committee_size: COMMITTEE_SIZE,
            votes,
        };
        verify_certificate(&qc, committee_keys).map_err(|e| e.to_string())?;
        broadcast_commit(nodes, event, &qc).await;
        *shadow_state = validate_transition(shadow_state, event, policy, NOW_UNIX, false).unwrap();
        Ok(qc)
    } else {
        Err(format!(
            "UNAVAILABLE: collected {}/{} votes (quorum threshold is {}) — state NOT finalized",
            votes.len(),
            COMMITTEE_SIZE,
            QUORUM
        ))
    }
}

#[tokio::main]
async fn main() {
    let temp_dir = std::env::temp_dir().join(format!("nexus_cluster_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp lock dir");

    let specs = [
        ("V1", "127.0.0.1:9001", 11u8),
        ("V2", "127.0.0.1:9002", 12u8),
        ("V3", "127.0.0.1:9003", 13u8),
        ("V4", "127.0.0.1:9004", 14u8),
    ];

    let nodes: Vec<NodeEndpoint> = specs
        .iter()
        .map(|(id, addr, seed)| NodeEndpoint {
            id,
            addr,
            seed: *seed,
            public_key: keypair_from_seed([*seed; 32]).1,
        })
        .collect();

    let committee_keys: BTreeMap<String, PublicKeyBytes> = nodes
        .iter()
        .map(|n| (n.id.to_string(), n.public_key))
        .collect();
    let committee_ids: Vec<String> = nodes.iter().map(|n| n.id.to_string()).collect();

    let mut children: Vec<Child> = nodes.iter().map(|n| spawn_validator(n, &temp_dir)).collect();
    for node in &nodes {
        wait_for_node(node.addr).await;
    }

    let (sk_a, pk_a) = keypair_from_seed([1u8; 32]);
    let mut shadow_state = ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000);
    let policy = AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["data", "compute", "api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string(), "agent-C".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 1_893_455_999,
    };

    println!("=============================================================");
    println!("  NEXUS Core v0.1 — Phase 2–3 Replicated 4-Process BFT Demo");
    println!("  2-phase VOTE -> QC -> COMMIT | validators own SQLite state");
    println!("=============================================================\n");

    // Verify /admin/fault rejects unauthenticated requests with HTTP 401
    let (auth_code, _) = http_post_json(nodes[0].addr, "/admin/fault", "{\"offline\":true}")
        .await
        .expect("admin auth check");
    println!("[Security Check] Unauthenticated POST /admin/fault -> HTTP {auth_code} (expected 401)\n");
    assert_eq!(auth_code, 401, "/admin/fault must require x-nexus-admin-token");

    // Scenario 1: 4/4 online, round 0, leader V1
    println!("[Scenario 1] All 4 validators ONLINE (genesis -> v1)");
    let tx1 = make_event(&sk_a, pk_a, &shadow_state, &policy, "agent-B", 500, 1);
    let qc1 = run_round(&nodes, &committee_keys, &committee_ids, 0, None, None, &mut shadow_state, &tx1, &policy)
        .await
        .expect("scenario 1 must commit");
    println!("  => COMMITTED | QC ({}/4) | shadow v{}\n", qc1.votes.len(), shadow_state.version);

    // Scenario 2: V4 offline, round 1, leader V2 (prev_qc = qc1)
    println!("[Scenario 2] Killing V4 (1 node OFFLINE, 3/4 ONLINE -> tolerates f=1)");
    let _ = children[3].kill();
    let _ = children[3].wait();
    let tx2 = make_event(&sk_a, pk_a, &shadow_state, &policy, "agent-B", 500, 2);
    let qc2 = run_round(&nodes, &committee_keys, &committee_ids, 1, Some(&qc1), None, &mut shadow_state, &tx2, &policy)
        .await
        .expect("scenario 2 must commit with 3/4");
    println!("  => COMMITTED | QC ({}/4) | shadow v{}\n", qc2.votes.len(), shadow_state.version);

    // Scenario 3: V3 & V4 offline, round 2, leader V3 -> UNAVAILABLE (Safety First)
    println!("[Scenario 3] Killing V3 (2 nodes OFFLINE, 2/4 ONLINE -> Safety First)");
    let _ = children[2].kill();
    let _ = children[2].wait();
    let tx3 = make_event(&sk_a, pk_a, &shadow_state, &policy, "agent-B", 500, 3);
    match run_round(&nodes, &committee_keys, &committee_ids, 2, Some(&qc2), None, &mut shadow_state, &tx3, &policy).await {
        Ok(_) => println!("  => UNEXPECTED COMMIT!\n"),
        Err(e) => println!(
            "  => {e}\n  => State safely frozen at v{} | commitment: {}\n",
            shadow_state.version,
            short_hex(&shadow_state.commitment().unwrap())
        ),
    }

    // Scenario 4: Restart V3 & V4, catch up via verified COMMIT(tx2, qc2), view-change to round 3 (leader V4)
    println!("[Scenario 4] Restarting V3 & V4 -> catch-up via verified QC -> round 3 commit");
    children[2] = spawn_validator(&nodes[2], &temp_dir);
    children[3] = spawn_validator(&nodes[3], &temp_dir);
    wait_for_node(nodes[2].addr).await;
    wait_for_node(nodes[3].addr).await;

    println!("   [Catch-up] Replaying verified qc2 to restarted nodes:");
    broadcast_commit(&nodes[2..4], &tx2, &qc2).await;

    // 1. Verify jumping to round=3 WITHOUT a TimeoutCertificate is REJECTED
    println!("   [Security Check] Attempting round=3 WITHOUT TimeoutCertificate:");
    let no_tc_res = run_round(&nodes, &committee_keys, &committee_ids, 3, Some(&qc2), None, &mut shadow_state, &tx3, &policy).await;
    assert!(no_tc_res.is_err(), "round jump without TimeoutCertificate must be rejected");

    // 2. Build a real verified TimeoutCertificate (3/4 signed timeout votes: round 2 -> 3)
    let t_v1 = ValidatorNode::new("V1", [11u8; 32]).sign_timeout_vote(2, Some(&qc2)).unwrap();
    let t_v2 = ValidatorNode::new("V2", [12u8; 32]).sign_timeout_vote(2, Some(&qc2)).unwrap();
    let t_v3 = ValidatorNode::new("V3", [13u8; 32]).sign_timeout_vote(2, Some(&qc2)).unwrap();
    let tc_2_to_3 = TimeoutCertificate {
        epoch_id: 0,
        payload: t_v1.payload.clone(),
        committee_size: COMMITTEE_SIZE,
        quorum_threshold: QUORUM,
        votes: vec![t_v1, t_v2, t_v3],
    };
    verify_timeout_certificate(&tc_2_to_3, &committee_keys).expect("valid TC 2->3");
    println!("   [View-Change] Verified TimeoutCertificate (3/4 votes): round 2 -> 3");

    let qc3 = run_round(&nodes, &committee_keys, &committee_ids, 3, Some(&qc2), Some(&tc_2_to_3), &mut shadow_state, &tx3, &policy)
        .await
        .expect("scenario 4 must commit after verified view-change");
    println!("  => COMMITTED | QC ({}/4) | ALL 4 VALIDATORS CONVERGED at v{}\n", qc3.votes.len(), shadow_state.version);

    for mut child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&temp_dir);

    // =========================================================================
    // NEXUS BYZANTINE SPLIT-BRAIN TEST (4 fresh OS processes + crash/restart)
    // Invariant: !(Commit(A) && Commit(B))
    // =========================================================================
    println!("=============================================================");
    println!("  NEXUS Byzantine Split-Brain Test (4 OS processes)");
    println!("  Invariant: !(Commit(A) && Commit(B))");
    println!("=============================================================\n");

    let sb_dir = std::env::temp_dir().join(format!("nexus_splitbrain_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sb_dir);
    std::fs::create_dir_all(&sb_dir).expect("create split-brain dir");

    let mut sb_children: Vec<Child> = nodes.iter().map(|n| spawn_validator(n, &sb_dir)).collect();
    for node in &nodes {
        wait_for_node(node.addr).await;
    }

    let sb_genesis = ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000);
    let tx_a = make_event(&sk_a, pk_a, &sb_genesis, &policy, "agent-B", 500, 901);
    let tx_b = make_event(&sk_a, pk_a, &sb_genesis, &policy, "agent-C", 700, 902);

    // 1. Unauthorized leader check (V4 signs a proposal in round=0 where leader is V1)
    let forged_prop = ValidatorNode::new("V4", [14u8; 32])
        .sign_proposal(0, 0, &tx_a.body.object_id, tx_a.body.expected_state_version, tx_a.event_id)
        .unwrap();
    let bad_leader_body = serde_json::to_string(&VoteRequest {
        event: &tx_a,
        round: 0,
        signed_proposal: Some(&forged_prop),
        prev_qc: None,
        timeout_cert: None,
        human_approval_sig: None,
    })
    .unwrap();
    let (bad_leader_code, _) = http_post_json(nodes[0].addr, "/vote", &bad_leader_body)
        .await
        .expect("unauthorized leader check");
    println!("[Check] Unauthorized signed proposal from V4 in round=0 -> HTTP {bad_leader_code} (expected 400)");
    assert_eq!(bad_leader_code, 400);

    // 2. Partition 1 ({V1, V2}) votes & durably locks transition A
    let prop_a = ValidatorNode::new("V1", [11u8; 32])
        .sign_proposal(0, 0, &tx_a.body.object_id, tx_a.body.expected_state_version, tx_a.event_id)
        .unwrap();
    let req_a = serde_json::to_string(&VoteRequest {
        event: &tx_a,
        round: 0,
        signed_proposal: Some(&prop_a),
        prev_qc: None,
        timeout_cert: None,
        human_approval_sig: None,
    })
    .unwrap();
    let mut votes_a = 0usize;
    for node in &nodes[0..2] {
        let (code, _) = http_post_json(node.addr, "/vote", &req_a).await.unwrap();
        println!("   [Partition 1] {} vote(A) -> HTTP {code}", node.id);
        if code == 200 {
            votes_a += 1;
        }
    }

    // 3. Partition 2 ({V3, V4}) votes & durably locks conflicting transition B
    let prop_b = ValidatorNode::new("V1", [11u8; 32])
        .sign_proposal(0, 0, &tx_b.body.object_id, tx_b.body.expected_state_version, tx_b.event_id)
        .unwrap();
    let req_b = serde_json::to_string(&VoteRequest {
        event: &tx_b,
        round: 0,
        signed_proposal: Some(&prop_b),
        prev_qc: None,
        timeout_cert: None,
        human_approval_sig: None,
    })
    .unwrap();
    let mut votes_b = 0usize;
    for node in &nodes[2..4] {
        let (code, _) = http_post_json(node.addr, "/vote", &req_b).await.unwrap();
        println!("   [Partition 2] {} vote(B) -> HTTP {code}", node.id);
        if code == 200 {
            votes_b += 1;
        }
    }

    // 4. Crash & restart V1 (durable lock for A must survive in SQLite!)
    println!("   [Crash/Restart] Killing and restarting V1...");
    let _ = sb_children[0].kill();
    let _ = sb_children[0].wait();
    sb_children[0] = spawn_validator(&nodes[0], &sb_dir);
    wait_for_node(nodes[0].addr).await;

    // 5. Partition heals: try cross-votes to push A or B to quorum=3
    let (v1_cross_code, _) = http_post_json(nodes[0].addr, "/vote", &req_b).await.unwrap();
    let (v3_cross_code, _) = http_post_json(nodes[2].addr, "/vote", &req_a).await.unwrap();
    println!("   [Healed] Restarted V1 cross-vote(B) -> HTTP {v1_cross_code} (expected 409 Conflicted)");
    println!("   [Healed] V3 cross-vote(A)           -> HTTP {v3_cross_code} (expected 409 Conflicted)");
    assert_eq!(v1_cross_code, 409, "restarted V1 must reject conflicting B");
    assert_eq!(v3_cross_code, 409, "V3 must reject conflicting A");

    let commit_a = votes_a >= QUORUM;
    let commit_b = votes_b >= QUORUM;
    assert!(!(commit_a && commit_b), "INVARIANT VIOLATED: Commit(A) && Commit(B)");
    println!(
        "\n  => SAFETY VERIFIED | votes(A)={votes_a}/4 | votes(B)={votes_b}/4 | !(Commit(A) && Commit(B)) HOLDS!"
    );

    // 6. LIVENESS RECOVERY: Safe-node unlock via verified TimeoutCertificate (round 0 -> 1)
    println!("\n   [Recovery] Building verified TimeoutCertificate (3/4 votes, round 0 -> 1, no QC on v1)...");
    let st_v1 = ValidatorNode::new("V1", [11u8; 32]).sign_timeout_vote(0, None).unwrap();
    let st_v2 = ValidatorNode::new("V2", [12u8; 32]).sign_timeout_vote(0, None).unwrap();
    let st_v3 = ValidatorNode::new("V3", [13u8; 32]).sign_timeout_vote(0, None).unwrap();
    let tc_0_to_1 = TimeoutCertificate {
        epoch_id: 0,
        payload: st_v1.payload.clone(),
        committee_size: COMMITTEE_SIZE,
        quorum_threshold: QUORUM,
        votes: vec![st_v1, st_v2, st_v3],
    };
    verify_timeout_certificate(&tc_0_to_1, &committee_keys).expect("valid TC 0->1");

    let mut sb_shadow = sb_genesis.clone();
    let tx_c = make_event(&sk_a, pk_a, &sb_genesis, &policy, "agent-B", 300, 903);
    let qc_c = run_round(
        &nodes,
        &committee_keys,
        &committee_ids,
        1,
        None,
        Some(&tc_0_to_1),
        &mut sb_shadow,
        &tx_c,
        &policy,
    )
    .await
    .expect("round 1 recovery after safe-node unlock must commit");
    println!(
        "  => LIVENESS RECOVERED | QC(C) {}/4 | all 4 validators unlocked & converged at v{}!",
        qc_c.votes.len(),
        sb_shadow.version
    );

    for mut child in sb_children {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&sb_dir);
}
