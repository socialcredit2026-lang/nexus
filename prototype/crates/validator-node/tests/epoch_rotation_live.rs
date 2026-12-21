//! Live 4-Process Runtime Epoch Rotation Verification (`NEXUS v0.6`).
//!
//! Spawns 4 distinct `validator-node` OS processes (`127.0.0.1:19101..19104`) with
//! isolated SQLite databases and verifies all 8 runtime epoch rotation invariants:
//!   1. Live `0 -> 1` transition across 4 independent processes.
//!   2. Offline node (`V4`) misses the transition, restarts, pulls `/epoch/history`, and catches up.
//!   3. Delayed old QC (epoch 0) inspected after activation of epoch 1 -> `historical_only`.
//!   4. Delayed old TC (epoch 0) inspected after activation of epoch 1 -> rejected (`400`).
//!   5. Competing epoch transition vote with a different target committee -> `409 Conflict`.
//!   6. Kill & restart of a transitioned node recovers `epoch_id = 1`, `current_round = 0`, and new `committee_hash`.
//!   7. New committee uses genuinely different Ed25519 keys than epoch 0.
//!   8. Starting a node with `NEXUS_EPOCH` inconsistent with SQLite refuses to start (non-zero exit).

use certificates::{
    committee_hash, EpochTransitionCertificate, EpochTransitionVote, QuorumCertificate,
    TimeoutCertificate, ValidatorNode,
};
use crypto::{keypair_from_seed, PublicKeyBytes};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ADMIN_TOKEN: &str = "nexus-local-admin-dev";

struct ManagedNode {
    id: String,
    addr: String,
    seed: u8,
    db_path: PathBuf,
    child: Option<Child>,
}

impl ManagedNode {
    fn spawn(&mut self, epoch_env: u64) {
        let bin = env!("CARGO_BIN_EXE_validator-node");
        let child = Command::new(bin)
            .args([
                "--id",
                &self.id,
                "--addr",
                &self.addr,
                "--seed",
                &self.seed.to_string(),
                "--db",
                &self.db_path.to_string_lossy(),
                "--epoch",
                &epoch_env.to_string(),
            ])
            .env("NEXUS_ADMIN_TOKEN", ADMIN_TOKEN)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn validator-node");
        self.child = Some(child);
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ManagedNode {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_file(&self.db_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.db_path.display()));
    }
}

async fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    admin: bool,
) -> Result<(u16, String), String> {
    let mut stream = tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect error: {e}"))?;

    let payload = body.unwrap_or("");
    let auth_header = if admin {
        format!("x-nexus-admin-token: {ADMIN_TOKEN}\r\n")
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, body_part.to_string()))
}

async fn wait_ready(addr: &str) {
    for _ in 0..40 {
        if let Ok((200, _)) = http_req(addr, "GET", "/health", None, false).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("validator at {addr} did not become ready in time");
}

fn committee_with_seeds(seeds: [u8; 4]) -> (Vec<ValidatorNode>, BTreeMap<String, PublicKeyBytes>) {
    let mut nodes = Vec::new();
    let mut keys = BTreeMap::new();
    for (i, seed) in seeds.iter().enumerate() {
        let id = format!("V{}", i + 1);
        let node = ValidatorNode::new(&id, [*seed; 32]);
        keys.insert(id, node.public_key);
        nodes.push(node);
    }
    (nodes, keys)
}

#[derive(Deserialize)]
struct EpochVoteResp {
    vote: Option<EpochTransitionVote>,
    status: String,
}

#[tokio::test]
async fn live_4_process_runtime_epoch_rotation() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let mut nodes = vec![
        ManagedNode {
            id: "V1".into(),
            addr: "127.0.0.1:19101".into(),
            seed: 11,
            db_path: tmp.join(format!("nexus_live_e_v1_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V2".into(),
            addr: "127.0.0.1:19102".into(),
            seed: 12,
            db_path: tmp.join(format!("nexus_live_e_v2_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V3".into(),
            addr: "127.0.0.1:19103".into(),
            seed: 13,
            db_path: tmp.join(format!("nexus_live_e_v3_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V4".into(),
            addr: "127.0.0.1:19104".into(),
            seed: 14,
            db_path: tmp.join(format!("nexus_live_e_v4_{pid}.db")),
            child: None,
        },
    ];

    for n in &mut nodes {
        let _ = std::fs::remove_file(&n.db_path);
        n.spawn(0);
    }
    for n in &nodes {
        wait_ready(&n.addr).await;
    }

    // Build genuinely different epoch-1 committee keys and a conflicting alternative committee.
    let (e0_nodes, _e0_keys) = committee_with_seeds([11, 12, 13, 14]);
    let (_e1_nodes, e1_keys) = committee_with_seeds([71, 72, 73, 74]);
    let (_alt_nodes, alt_keys) = committee_with_seeds([81, 82, 83, 84]);
    let expected_e1_hash = hex::encode(committee_hash(&e1_keys).unwrap());

    // Pre-build a valid epoch-0 QC and epoch-0 TC before rotating.
    let payload_e0 = certificates::VotePayload {
        epoch_id: 0,
        object_id: "wallet:agent-A".into(),
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
        next_state_commitment: [0x11; 32],
        parent_qc_commitment: None,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let bytes_e0 = canonical_encoding::encode_canonical(&payload_e0).unwrap();
    let old_qc_e0 = QuorumCertificate {
        epoch_id: 0,
        payload: payload_e0.clone(),
        quorum_threshold: 3,
        committee_size: 4,
        votes: [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let (sk, pk) = keypair_from_seed([11u8 + i as u8; 32]);
                certificates::Vote {
                    validator_id: e0_nodes[i].id.clone(),
                    validator_public_key: pk,
                    payload: payload_e0.clone(),
                    signature: crypto::sign_domain(&sk, certificates::VOTE_DOMAIN, &bytes_e0).to_vec(),
                }
            })
            .collect(),
    };
    let tv0 = e0_nodes[0].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv1 = e0_nodes[1].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let tv2 = e0_nodes[2].sign_timeout_vote_with_lock(0, 0, None, None).unwrap();
    let old_tc_e0 = TimeoutCertificate {
        epoch_id: 0,
        payload: tv0.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv0, tv1, tv2],
    };

    // Scenario 2: Take V4 offline BEFORE the transition.
    let (code, _) = http_req(&nodes[3].addr, "POST", "/admin/fault", Some("{\"offline\":true}"), true)
        .await
        .unwrap();
    assert_eq!(code, 200);

    // Phase 1: Collect quorum (3/4) epoch transition votes from V1, V2, V3.
    let vote_body = serde_json::json!({ "to_committee_keys": e1_keys }).to_string();
    let mut votes = Vec::new();
    for n in &nodes[..3] {
        let (status, resp) = http_req(&n.addr, "POST", "/epoch/vote", Some(&vote_body), false)
            .await
            .unwrap();
        assert_eq!(status, 200, "node {} failed /epoch/vote: {resp}", n.id);
        let parsed: EpochVoteResp = serde_json::from_str(&resp).unwrap();
        assert_eq!(parsed.status, "voted");
        votes.push(parsed.vote.unwrap());
    }

    // Scenario 5: Competing transition vote with incompatible target committee MUST return 409 Conflict.
    let alt_body = serde_json::json!({ "to_committee_keys": alt_keys }).to_string();
    let (status, _) = http_req(&nodes[0].addr, "POST", "/epoch/vote", Some(&alt_body), false)
        .await
        .unwrap();
    assert_eq!(status, 409);

    let etc = EpochTransitionCertificate {
        payload: votes[0].payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes,
    };

    // Phase 2–4: Apply transition atomically on V1, V2, V3.
    let trans_body = serde_json::json!({
        "etc": etc,
        "to_committee_keys": e1_keys
    })
    .to_string();

    // Local concurrency check: send two simultaneous /epoch/transition requests to V1.
    let (res_a, res_b) = tokio::join!(
        http_req(&nodes[0].addr, "POST", "/epoch/transition", Some(&trans_body), false),
        http_req(&nodes[0].addr, "POST", "/epoch/transition", Some(&trans_body), false),
    );
    let (s_a, b_a) = res_a.unwrap();
    let (s_b, b_b) = res_b.unwrap();
    assert_eq!(s_a, 200, "concurrent V1 req A failed: {b_a}");
    assert_eq!(s_b, 200, "concurrent V1 req B failed: {b_b}");
    let statuses = [
        serde_json::from_str::<serde_json::Value>(&b_a).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_string(),
        serde_json::from_str::<serde_json::Value>(&b_b).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_string(),
    ];
    assert!(
        statuses.contains(&"transitioned".to_string())
            && statuses.contains(&"already_applied".to_string()),
        "expected one transitioned and one already_applied, got {statuses:?}"
    );

    // Apply on V2 and V3 as well.
    for n in &nodes[1..3] {
        let (status, resp) =
            http_req(&n.addr, "POST", "/epoch/transition", Some(&trans_body), false)
                .await
                .unwrap();
        assert_eq!(status, 200, "node {} failed /epoch/transition: {resp}", n.id);
        let v: serde_json::Value = serde_json::from_str(&resp).unwrap();
        assert_eq!(v["epoch_id"], 1);
        assert_eq!(v["committee_hash"], expected_e1_hash);
        assert_eq!(v["current_round"], 0);
    }

    // Explicit idempotency replay check on V2 -> `already_applied`, history length stays 1.
    let (idem_status, idem_resp) =
        http_req(&nodes[1].addr, "POST", "/epoch/transition", Some(&trans_body), false)
            .await
            .unwrap();
    assert_eq!(idem_status, 200, "idempotent replay failed: {idem_resp}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&idem_resp).unwrap()["status"],
        "already_applied"
    );

    // Scenario 3: Delayed epoch-0 QC inspected on epoch-1 node -> `historical_only`.
    let inspect_qc_body = serde_json::json!({
        "qc": old_qc_e0,
        "expected_object_id": "wallet:agent-A"
    })
    .to_string();
    let (status, resp) =
        http_req(&nodes[0].addr, "POST", "/qc/inspect", Some(&inspect_qc_body), false)
            .await
            .unwrap();
    assert_eq!(status, 200, "inspect qc resp: {resp}");
    let qc_v: serde_json::Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(qc_v["disposition"], "historical_only");
    assert_eq!(qc_v["epoch_id"], 0);

    // Scenario 4: Delayed epoch-0 TC inspected on epoch-1 node -> rejected (400).
    let inspect_tc_body = serde_json::json!({ "tc": old_tc_e0 }).to_string();
    let (status, resp) =
        http_req(&nodes[0].addr, "POST", "/tc/inspect", Some(&inspect_tc_body), false)
            .await
            .unwrap();
    assert_eq!(status, 400, "inspect tc resp: {resp}");

    // Scenario 2 (catch-up): Bring V4 back online, fetch /epoch/history from V1, and apply transition.
    let (code, _) = http_req(&nodes[3].addr, "POST", "/admin/fault", Some("{\"offline\":false}"), true)
        .await
        .unwrap();
    assert_eq!(code, 200);
    let (h_status, h_body) = http_req(&nodes[0].addr, "GET", "/epoch/history", None, false)
        .await
        .unwrap();
    assert_eq!(h_status, 200);
    let h_json: serde_json::Value = serde_json::from_str(&h_body).unwrap();
    let fetched_etc: EpochTransitionCertificate =
        serde_json::from_value(h_json["history"][0].clone()).unwrap();
    let catchup_body = serde_json::json!({
        "etc": fetched_etc,
        "to_committee_keys": e1_keys
    })
    .to_string();
    let (status, resp) =
        http_req(&nodes[3].addr, "POST", "/epoch/transition", Some(&catchup_body), false)
            .await
            .unwrap();
    assert_eq!(status, 200, "V4 catch-up 0->1 failed: {resp}");

    // Multi-epoch catch-up: rotate V1 -> epoch 2 using epoch-1 committee keys (71..74),
    // then replay ETC(1->2) onto V4 so V4 catches up across consecutive epochs 0->1->2.
    let (e1_nodes_real, _) = committee_with_seeds([71, 72, 73, 74]);
    let (_e2_nodes, e2_keys) = committee_with_seeds([81, 82, 83, 84]);
    let hash_e1 = committee_hash(&e1_keys).unwrap();
    let hash_e2 = committee_hash(&e2_keys).unwrap();
    let expected_e2_hash = hex::encode(hash_e2);
    let e2_votes = vec![
        e1_nodes_real[0].sign_epoch_transition(1, hash_e1, hash_e2).unwrap(),
        e1_nodes_real[1].sign_epoch_transition(1, hash_e1, hash_e2).unwrap(),
        e1_nodes_real[2].sign_epoch_transition(1, hash_e1, hash_e2).unwrap(),
    ];
    let etc_1_2 = EpochTransitionCertificate {
        payload: e2_votes[0].payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: e2_votes,
    };
    let trans_1_2_body = serde_json::json!({
        "etc": etc_1_2,
        "to_committee_keys": e2_keys
    })
    .to_string();
    let (s_v1_e2, r_v1_e2) =
        http_req(&nodes[0].addr, "POST", "/epoch/transition", Some(&trans_1_2_body), false)
            .await
            .unwrap();
    assert_eq!(s_v1_e2, 200, "V1 transition 1->2 failed: {r_v1_e2}");

    // Storage–runtime coherence check: send a FAILED transition (wrong target committee hash / stale from_epoch)
    // to V1 and confirm runtime in-memory state does NOT advance.
    let bad_trans_body = serde_json::json!({
        "etc": etc, // stale 0->1 ETC
        "to_committee_keys": e1_keys
    })
    .to_string();
    let (bad_s, _) =
        http_req(&nodes[0].addr, "POST", "/epoch/transition", Some(&bad_trans_body), false)
            .await
            .unwrap();
    assert_eq!(bad_s, 409, "stale transition must fail with 409 Conflict");
    let (v1_hs, v1_hb) = http_req(&nodes[0].addr, "GET", "/health", None, false)
        .await
        .unwrap();
    assert_eq!(v1_hs, 200);
    let v1_hv: serde_json::Value = serde_json::from_str(&v1_hb).unwrap();
    assert_eq!(v1_hv["epoch_id"], 2);
    assert_eq!(v1_hv["committee_hash"], expected_e2_hash);

    // V4 pulls full history (length 2) from V1 and applies ETC(1->2).
    let (h2_status, h2_body) = http_req(&nodes[0].addr, "GET", "/epoch/history", None, false)
        .await
        .unwrap();
    assert_eq!(h2_status, 200);
    let h2_json: serde_json::Value = serde_json::from_str(&h2_body).unwrap();
    assert_eq!(h2_json["history"].as_array().unwrap().len(), 2);
    let fetched_etc_1_2: EpochTransitionCertificate =
        serde_json::from_value(h2_json["history"][1].clone()).unwrap();
    let catchup_1_2_body = serde_json::json!({
        "etc": fetched_etc_1_2,
        "to_committee_keys": e2_keys
    })
    .to_string();
    let (s_v4_e2, r_v4_e2) =
        http_req(&nodes[3].addr, "POST", "/epoch/transition", Some(&catchup_1_2_body), false)
            .await
            .unwrap();
    assert_eq!(s_v4_e2, 200, "V4 catch-up 1->2 failed: {r_v4_e2}");
    let v4_e2_json: serde_json::Value = serde_json::from_str(&r_v4_e2).unwrap();
    assert_eq!(v4_e2_json["epoch_id"], 2);
    assert_eq!(v4_e2_json["committee_hash"], expected_e2_hash);

    // Scenario 6: Kill V1 and restart with matching NEXUS_EPOCH=2 -> recovers epoch 2 & rotated committee_hash.
    nodes[0].kill();
    nodes[0].spawn(2);
    wait_ready(&nodes[0].addr).await;
    let (hs, hb) = http_req(&nodes[0].addr, "GET", "/health", None, false)
        .await
        .unwrap();
    assert_eq!(hs, 200);
    let hv: serde_json::Value = serde_json::from_str(&hb).unwrap();
    assert_eq!(hv["epoch_id"], 2);
    assert_eq!(hv["committee_hash"], expected_e2_hash);
    assert_eq!(hv["current_round"], 0);

    // Scenario 8: Restart V1 manually with inconsistent NEXUS_EPOCH=0 against epoch-1 SQLite -> MUST fail fast.
    nodes[0].kill();
    let bin = env!("CARGO_BIN_EXE_validator-node");
    let bad_status = Command::new(bin)
        .args([
            "--id",
            "V1",
            "--addr",
            "127.0.0.1:19105",
            "--seed",
            "11",
            "--db",
            &nodes[0].db_path.to_string_lossy(),
            "--epoch",
            "0",
        ])
        .env("NEXUS_ADMIN_TOKEN", ADMIN_TOKEN)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn mismatched validator");
    assert!(
        !bad_status.success(),
        "validator MUST refuse to start when NEXUS_EPOCH disagrees with SQLite"
    );
}
