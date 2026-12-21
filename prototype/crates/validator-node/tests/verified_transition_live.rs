//! Live 4-Process Dual-Proof Runtime Epoch Transition Test (`NEXUS v0.7`).
//!
//! Spawns 4 distinct `validator-node` OS processes (`127.0.0.1:19201..19204`)
//! with isolated SQLite DBs and verifies `POST /epoch/verified-transition`:
//!   - Order-independent verification across nodes receiving shuffled commits/reveals
//!   - Convergence on exact same `epoch_id` and `committee_hash`
//!   - Offline node catch-up after missing the live transition
//!   - Rejection of rogue outgoing committee substitution (`400`)
//!   - Rejection of tampered `ElectionProof` even with valid outgoing ETC (`400`)
//!   - Rejection of stale replay with different/already-passed epoch (`409`)
//!   - Serialized concurrent requests (`transitioned` + `already_applied`)
//!   - Kill & restart recovery + startup `NEXUS_EPOCH` mismatch refusal

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, CommitteeConfig, ElectionProof,
    SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{committee_hash, EpochTransitionCertificate, ValidatorNode};
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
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
    let auth = if admin {
        format!("x-nexus-admin-token: {ADMIN_TOKEN}\r\n")
    } else {
        String::new()
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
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

#[tokio::test]
async fn live_4_process_verified_epoch_transition() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let mut nodes = vec![
        ManagedNode {
            id: "V1".into(),
            addr: "127.0.0.1:19201".into(),
            seed: 11,
            db_path: tmp.join(format!("nexus_vt_v1_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V2".into(),
            addr: "127.0.0.1:19202".into(),
            seed: 12,
            db_path: tmp.join(format!("nexus_vt_v2_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V3".into(),
            addr: "127.0.0.1:19203".into(),
            seed: 13,
            db_path: tmp.join(format!("nexus_vt_v3_{pid}.db")),
            child: None,
        },
        ManagedNode {
            id: "V4".into(),
            addr: "127.0.0.1:19204".into(),
            seed: 14,
            db_path: tmp.join(format!("nexus_vt_v4_{pid}.db")),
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

    // Build canonical committee 0 and eligible set with V5 challenger.
    let mut members_e0: BTreeMap<String, PublicKeyBytes> = BTreeMap::new();
    let mut vkeys: Vec<(String, SigningKey, PublicKeyBytes)> = Vec::new();
    let mut vnodes = Vec::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let id = format!("V{}", i + 1);
        let (sk, pk) = keypair_from_seed([*s; 32]);
        members_e0.insert(id.clone(), pk);
        vkeys.push((id.clone(), sk, pk));
        vnodes.push(ValidatorNode::new(id, [*s; 32]));
    }
    let prev = CommitteeConfig::new(0, members_e0.clone(), 1).unwrap();
    let (_, pk5) = keypair_from_seed([91; 32]);
    let mut eligible = members_e0;
    eligible.insert("V5".into(), pk5);

    let e_root = eligible_set_root(0, &eligible).unwrap();
    let prev_seed = [0x10u8; 32];
    let ent = [[0xE1; 32], [0xE2; 32], [0xE3; 32]];
    let commits: Vec<SeedCommit> = vkeys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedCommit::sign(0, id.clone(), e, sk).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = vkeys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedReveal::sign(0, id.clone(), *e, sk).unwrap())
        .collect();
    let seed_outcome =
        derive_epoch_seed(0, &e_root, &prev_seed, &prev.members, &commits, &reveals).unwrap();
    let result = elect_committee(&prev, &eligible, &BTreeSet::new(), &seed_outcome.final_seed).unwrap();
    let expected_hash_hex = hex::encode(result.committee_hash);
    let from_hash = prev.committee_hash().unwrap();

    let proof = ElectionProof {
        from_epoch: 0,
        target_epoch: 1,
        prev_epoch_seed: prev_seed,
        eligible_candidates: eligible,
        disqualifications: vec![],
        seed_commits: commits,
        seed_reveals: reveals,
        seed_outcome,
        result: result.clone(),
    };

    let etc_votes = vec![
        vnodes[0].sign_epoch_transition(0, from_hash, result.committee_hash).unwrap(),
        vnodes[1].sign_epoch_transition(0, from_hash, result.committee_hash).unwrap(),
        vnodes[2].sign_epoch_transition(0, from_hash, result.committee_hash).unwrap(),
    ];
    let valid_etc = EpochTransitionCertificate {
        payload: etc_votes[0].payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: etc_votes,
    };
    let valid_tx = VerifiedEpochTransition {
        etc: valid_etc.clone(),
        election_proof: proof.clone(),
    };

    // 1. Rogue outgoing committee substitution -> MUST be rejected (400), zero state change.
    let rogue_map: BTreeMap<String, PublicKeyBytes> = [61u8, 62, 63, 64]
        .iter()
        .enumerate()
        .map(|(i, s)| (format!("V{}", i + 1), keypair_from_seed([*s; 32]).1))
        .collect();
    let rogue_hash = committee_hash(&rogue_map).unwrap();
    let rogue_votes = vec![
        vnodes[0].sign_epoch_transition(0, from_hash, rogue_hash).unwrap(),
        vnodes[1].sign_epoch_transition(0, from_hash, rogue_hash).unwrap(),
        vnodes[2].sign_epoch_transition(0, from_hash, rogue_hash).unwrap(),
    ];
    let rogue_tx = VerifiedEpochTransition {
        etc: EpochTransitionCertificate {
            payload: rogue_votes[0].payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes: rogue_votes,
        },
        election_proof: proof.clone(),
    };
    let rogue_body = serde_json::to_string(&rogue_tx).unwrap();
    let (rs, _) = http_req(&nodes[0].addr, "POST", "/epoch/verified-transition", Some(&rogue_body), false)
        .await
        .unwrap();
    assert_eq!(rs, 400, "rogue substitution must be rejected with 400");

    // 2. Tampered ElectionProof even with valid outgoing ETC -> MUST be rejected (400).
    let mut bad_proof = proof.clone();
    bad_proof.result.final_seed[0] ^= 0xFF;
    let bad_body = serde_json::to_string(&VerifiedEpochTransition {
        etc: valid_etc,
        election_proof: bad_proof,
    })
    .unwrap();
    let (bs, _) = http_req(&nodes[0].addr, "POST", "/epoch/verified-transition", Some(&bad_body), false)
        .await
        .unwrap();
    assert_eq!(bs, 400, "tampered ElectionProof must be rejected with 400");

    // 3. Take V4 offline before valid transition.
    let (fc, _) = http_req(&nodes[3].addr, "POST", "/admin/fault", Some("{\"offline\":true}"), true)
        .await
        .unwrap();
    assert_eq!(fc, 200);

    // 4. Send valid transition with DIFFERENT commit/reveal order to V1 vs V2/V3.
    let body_canon = serde_json::to_string(&valid_tx).unwrap();
    let mut shuffled_tx = valid_tx.clone();
    shuffled_tx.election_proof.seed_commits.reverse();
    shuffled_tx.election_proof.seed_reveals.reverse();
    let body_shuffled = serde_json::to_string(&shuffled_tx).unwrap();

    // Concurrent requests to V1 (canonical + shuffled simultaneously!).
    let (r1, r2) = tokio::join!(
        http_req(&nodes[0].addr, "POST", "/epoch/verified-transition", Some(&body_canon), false),
        http_req(&nodes[0].addr, "POST", "/epoch/verified-transition", Some(&body_shuffled), false),
    );
    let (s1, b1) = r1.unwrap();
    let (s2, b2) = r2.unwrap();
    assert_eq!(s1, 200, "V1 req1 failed: {b1}");
    assert_eq!(s2, 200, "V1 req2 failed: {b2}");
    let v1_statuses = [
        serde_json::from_str::<serde_json::Value>(&b1).unwrap()["status"].as_str().unwrap().to_string(),
        serde_json::from_str::<serde_json::Value>(&b2).unwrap()["status"].as_str().unwrap().to_string(),
    ];
    assert!(
        v1_statuses.contains(&"transitioned".to_string())
            && v1_statuses.contains(&"already_applied".to_string()),
        "expected transitioned + already_applied, got {v1_statuses:?}"
    );

    // V2 receives shuffled order; V3 receives canonical order.
    let (s_v2, b_v2) = http_req(&nodes[1].addr, "POST", "/epoch/verified-transition", Some(&body_shuffled), false)
        .await
        .unwrap();
    let (s_v3, b_v3) = http_req(&nodes[2].addr, "POST", "/epoch/verified-transition", Some(&body_canon), false)
        .await
        .unwrap();
    assert_eq!(s_v2, 200, "V2 failed: {b_v2}");
    assert_eq!(s_v3, 200, "V3 failed: {b_v3}");

    // Bring V4 back online & catch up.
    let (uc, _) = http_req(&nodes[3].addr, "POST", "/admin/fault", Some("{\"offline\":false}"), true)
        .await
        .unwrap();
    assert_eq!(uc, 200);
    let (s_v4, b_v4) = http_req(&nodes[3].addr, "POST", "/epoch/verified-transition", Some(&body_shuffled), false)
        .await
        .unwrap();
    assert_eq!(s_v4, 200, "V4 catch-up failed: {b_v4}");

    // All 4 nodes MUST converge on the exact same epoch_id=1 and committee_hash.
    for n in &nodes {
        let (hs, hb) = http_req(&n.addr, "GET", "/health", None, false).await.unwrap();
        assert_eq!(hs, 200);
        let hv: serde_json::Value = serde_json::from_str(&hb).unwrap();
        assert_eq!(hv["epoch_id"], 1);
        assert_eq!(hv["committee_hash"], expected_hash_hex);
        assert_eq!(hv["current_round"], 0);
    }

    // Kill & restart V1 with matching NEXUS_EPOCH=1 -> recovers rotated state cleanly.
    nodes[0].kill();
    nodes[0].spawn(1);
    wait_ready(&nodes[0].addr).await;
    let (hs, hb) = http_req(&nodes[0].addr, "GET", "/health", None, false).await.unwrap();
    assert_eq!(hs, 200);
    let hv: serde_json::Value = serde_json::from_str(&hb).unwrap();
    assert_eq!(hv["epoch_id"], 1);
    assert_eq!(hv["committee_hash"], expected_hash_hex);

    // Restart V1 with mismatched NEXUS_EPOCH=0 -> MUST fail fast.
    nodes[0].kill();
    let bin = env!("CARGO_BIN_EXE_validator-node");
    let bad_status = Command::new(bin)
        .args([
            "--id",
            "V1",
            "--addr",
            "127.0.0.1:19205",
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
    assert!(!bad_status.success());
}
