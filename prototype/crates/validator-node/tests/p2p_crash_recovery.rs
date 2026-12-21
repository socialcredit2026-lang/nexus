//! NEXUS v0.9 — Crash-Recovery and Runtime Consistency Fault Matrix.
//!
//! Tests all 7 critical crash/restart scenarios across real OS `p2p_validator` processes:
//!   1. Crash BEFORE SQLite commit -> no partial transition; recovers epoch 0
//!   2. Crash AFTER SQLite commit, BEFORE in-memory/runtime activation -> recovers cleanly into epoch 1
//!   3. Crash DURING closing of old-epoch QUIC connections -> no mixed state after restart
//!   4. Crash DURING multi-epoch catch-up (0->1->2) -> idempotent resumption into epoch 2
//!   5. Restart with OLD/unauthorized local signing key -> refused (non-zero exit)
//!   6. Restart after consecutive transitions (0->1->2) -> exact reconstruction of epoch, committee, history
//!   7. Delayed QC and ETC during recovery -> historical_only / AlreadyApplied / rejected, no regression

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, CommitteeConfig, ElectionProof,
    SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{
    EpochTransitionCertificate, QuorumCertificate, TimeoutCertificate, ValidatorNode, VotePayload,
};
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct ManagedValidator {
    id: String,
    val_seed: u8,
    val_key_pool: Option<String>,
    peer_seed: u8,
    quic_addr: String,
    ctl_addr: String,
    db_path: PathBuf,
    peer_db_path: PathBuf,
    cert_hash_hex: String,
    child: Option<Child>,
}

impl ManagedValidator {
    fn spawn(&mut self, epoch_flag: Option<u64>) {
        let bin = env!("CARGO_BIN_EXE_p2p_validator");
        let mut cmd = Command::new(bin);
        cmd.args([
            "--id",
            &self.id,
            "--val-seed",
            &self.val_seed.to_string(),
            "--peer-seed",
            &self.peer_seed.to_string(),
            "--quic-addr",
            &self.quic_addr,
            "--ctl-addr",
            &self.ctl_addr,
            "--db",
            &self.db_path.to_string_lossy(),
            "--peer-db",
            &self.peer_db_path.to_string_lossy(),
        ]);
        if let Some(ref pool) = self.val_key_pool {
            cmd.args(["--val-key-pool", pool]);
        }
        if let Some(ep) = epoch_flag {
            cmd.args(["--epoch", &ep.to_string()]);
        }
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn p2p_validator");
        self.child = Some(child);
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn wait_exit(&mut self) -> std::process::ExitStatus {
        self.child
            .take()
            .expect("child running")
            .wait()
            .expect("wait child")
    }

    async fn ctl_try(&self, cmd: serde_json::Value) -> Result<serde_json::Value, String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(&self.ctl_addr),
        )
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
        stream
            .write_all(format!("{cmd}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        let n = reader.read_line(&mut resp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed on crash".into());
        }
        serde_json::from_str(&resp).map_err(|e| e.to_string())
    }

    async fn ctl(&self, cmd: serde_json::Value) -> serde_json::Value {
        self.ctl_try(cmd).await.expect("ctl failed")
    }

    async fn status(&self) -> serde_json::Value {
        self.ctl(serde_json::json!({"cmd": "status"})).await
    }

    async fn wait_ready(&mut self) {
        for _ in 0..40 {
            if let Ok(st) = self.ctl_try(serde_json::json!({"cmd": "status"})).await {
                if st["ok"] == true {
                    self.cert_hash_hex = st["data"]["cert_hash_hex"].as_str().unwrap().to_string();
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("p2p_validator {} did not start", self.id);
    }
}

impl Drop for ManagedValidator {
    fn drop(&mut self) {
        self.kill();
        for p in [&self.db_path, &self.peer_db_path] {
            let _ = std::fs::remove_file(p);
            let _ = std::fs::remove_file(format!("{}-wal", p.display()));
            let _ = std::fs::remove_file(format!("{}-shm", p.display()));
        }
    }
}

fn build_transition(
    from_epoch: u64,
    prev_seed: [u8; 32],
    prev_members_seeds: &[(String, u8)],
    eligible_seeds: &[(String, u8)],
    entropy_tag: u8,
) -> (VerifiedEpochTransition, BTreeMap<String, PublicKeyBytes>, String) {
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
    let to_hash_hex = hex::encode(result.committee_hash);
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
    let tx = VerifiedEpochTransition {
        etc,
        election_proof: proof,
    };
    (tx, result.elected_committee.members, to_hash_hex)
}

fn build_epoch_0_qc_and_tc() -> (QuorumCertificate, TimeoutCertificate) {
    let e0_nodes: Vec<ValidatorNode> = (0..4)
        .map(|i| ValidatorNode::new(format!("V{}", i + 1), [11 + i as u8; 32]))
        .collect();
    let payload_e0 = VotePayload {
        epoch_id: 0,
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
    let bytes_e0 = canonical_encoding::encode_canonical(&payload_e0).unwrap();
    let qc = QuorumCertificate {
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
                    signature: crypto::sign_domain(&sk, certificates::VOTE_DOMAIN, &bytes_e0)
                        .to_vec(),
                }
            })
            .collect(),
    };
    let tv0 = e0_nodes[0]
        .sign_timeout_vote_with_lock(0, 0, None, None)
        .unwrap();
    let tv1 = e0_nodes[1]
        .sign_timeout_vote_with_lock(0, 0, None, None)
        .unwrap();
    let tv2 = e0_nodes[2]
        .sign_timeout_vote_with_lock(0, 0, None, None)
        .unwrap();
    let tc = TimeoutCertificate {
        epoch_id: 0,
        payload: tv0.payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes: vec![tv0, tv1, tv2],
    };
    (qc, tc)
}

#[tokio::test]
async fn crash_recovery_fault_matrix_all_scenarios() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();

    let e0_seeds = vec![
        ("V1".into(), 11u8),
        ("V2".into(), 12u8),
        ("V3".into(), 13u8),
        ("V4".into(), 14u8),
    ];
    // Eligible set rotates V1's key from seed 11 -> seed 71 (plus keeps V2..V4).
    let e1_eligible = vec![
        ("V1".into(), 71u8),
        ("V2".into(), 12u8),
        ("V3".into(), 13u8),
        ("V4".into(), 14u8),
    ];
    let (tx_0_1, _e1_members, e1_hash_hex) =
        build_transition(0, [0x10; 32], &e0_seeds, &e1_eligible, 0xA1);
    let e1_seed_out = tx_0_1.election_proof.seed_outcome.final_seed;

    let e2_eligible = vec![
        ("V1".into(), 71u8),
        ("V2".into(), 72u8),
        ("V3".into(), 13u8),
        ("V4".into(), 14u8),
    ];
    let (tx_1_2, _e2_members, e2_hash_hex) =
        build_transition(1, e1_seed_out, &e1_eligible, &e2_eligible, 0xB1);

    let (old_qc_e0, old_tc_e0) = build_epoch_0_qc_and_tc();

    // Helper to build a ManagedValidator with isolated DBs.
    let make_node = |label: &str, id: &str, val_seed: u8, pool: Option<&str>, port_off: u16| {
        ManagedValidator {
            id: id.into(),
            val_seed,
            val_key_pool: pool.map(String::from),
            peer_seed: 220 + port_off as u8,
            quic_addr: format!("127.0.0.1:{}", 20100 + port_off),
            ctl_addr: format!("127.0.0.1:{}", 20200 + port_off),
            db_path: tmp.join(format!("nexus_cr_{label}_{pid}.db")),
            peer_db_path: tmp.join(format!("nexus_cr_peer_{label}_{pid}.db")),
            cert_hash_hex: String::new(),
            child: None,
        }
    };

    // ------------------------------------------------------------------
    // 1. Crash BEFORE SQLite commit -> no partial transition; recovers epoch 0
    // ------------------------------------------------------------------
    let mut n1 = make_node("before_commit", "V1", 11, Some("11,71"), 1);
    n1.spawn(Some(0));
    n1.wait_ready().await;
    let e0_hash_hex = n1.status().await["data"]["committee_hash_hex"]
        .as_str()
        .unwrap()
        .to_string();
    n1.ctl(serde_json::json!({"cmd": "set_crash_point", "point": "BeforeSqliteCommit"}))
        .await;
    let _ = n1
        .ctl_try(serde_json::json!({"cmd": "apply_epoch_transition", "transition": tx_0_1}))
        .await;
    let exit = n1.wait_exit();
    assert!(!exit.success(), "expected simulated crash before commit");

    n1.spawn(None);
    n1.wait_ready().await;
    let st = n1.status().await;
    assert_eq!(st["data"]["epoch_id"], 0);
    assert_eq!(st["data"]["committee_hash_hex"], e0_hash_hex);
    assert_eq!(st["data"]["history_len"], 0);
    n1.kill();

    // ------------------------------------------------------------------
    // 2. CRITICAL: Crash AFTER SQLite commit, BEFORE in-memory/runtime activation
    //    SQLite has epoch 1, memory/PeerRegistry/ValidatorLink never updated.
    //    Restart MUST reconstruct epoch 1 completely from verified SQLite state!
    // ------------------------------------------------------------------
    let mut n2 = make_node("after_commit", "V1", 11, Some("11,71"), 2);
    n2.spawn(Some(0));
    n2.wait_ready().await;
    n2.ctl(serde_json::json!({
        "cmd": "set_crash_point",
        "point": "AfterSqliteCommitBeforeMemory"
    }))
    .await;
    let _ = n2
        .ctl_try(serde_json::json!({"cmd": "apply_epoch_transition", "transition": tx_0_1}))
        .await;
    let exit = n2.wait_exit();
    assert!(!exit.success(), "expected simulated crash after SQLite commit");

    // 5. Restart with OLD unauthorized local key (seed 11 only) -> MUST refuse to start!
    let mut n2_bad_key = make_node("after_commit", "V1", 11, None, 2);
    n2_bad_key.spawn(None);
    let bad_exit = n2_bad_key.wait_exit();
    assert!(
        !bad_exit.success(),
        "restart with old unauthorized key MUST be refused after epoch 1 rotation"
    );

    // Restart with authorized key pool (no --epoch flag!) -> recovers epoch 1 cleanly.
    n2.spawn(None);
    n2.wait_ready().await;
    let st2 = n2.status().await;
    assert_eq!(st2["data"]["epoch_id"], 1);
    assert_eq!(st2["data"]["committee_hash_hex"], e1_hash_hex);
    assert_eq!(st2["data"]["history_len"], 1);
    assert_eq!(st2["data"]["current_round"], 0);
    n2.kill();

    // ------------------------------------------------------------------
    // 3. Crash DURING closing of old-epoch QUIC connections -> no mixed state
    // ------------------------------------------------------------------
    let mut n3 = make_node("during_close", "V1", 11, Some("11,71"), 3);
    n3.spawn(Some(0));
    n3.wait_ready().await;
    n3.ctl(serde_json::json!({"cmd": "set_crash_point", "point": "DuringQuicClose"}))
        .await;
    let _ = n3
        .ctl_try(serde_json::json!({"cmd": "apply_epoch_transition", "transition": tx_0_1}))
        .await;
    let exit = n3.wait_exit();
    assert!(!exit.success(), "expected simulated crash during QUIC close");

    n3.spawn(None);
    n3.wait_ready().await;
    let st3 = n3.status().await;
    assert_eq!(st3["data"]["epoch_id"], 1);
    assert_eq!(st3["data"]["committee_hash_hex"], e1_hash_hex);
    assert_eq!(st3["data"]["history_len"], 1);

    // ------------------------------------------------------------------
    // 6. Consecutive transitions (0 -> 1 -> 2) & exact restart reconstruction
    // ------------------------------------------------------------------
    let r12 = n3
        .ctl(serde_json::json!({"cmd": "apply_epoch_transition", "transition": tx_1_2}))
        .await;
    assert_eq!(r12["ok"], true, "0->1->2 failed on n3: {r12}");
    n3.kill();
    n3.spawn(None);
    n3.wait_ready().await;
    let st3_e2 = n3.status().await;
    assert_eq!(st3_e2["data"]["epoch_id"], 2);
    assert_eq!(st3_e2["data"]["committee_hash_hex"], e2_hash_hex);
    assert_eq!(st3_e2["data"]["history_len"], 2);
    assert_eq!(st3_e2["data"]["current_round"], 0);

    // ------------------------------------------------------------------
    // 7. Delayed QC & ETC during recovery -> no epoch or round regression
    // ------------------------------------------------------------------
    let qc_res = n3
        .ctl(serde_json::json!({
            "cmd": "inject_qc",
            "qc": old_qc_e0,
            "expected_object_id": "wallet:agent-A"
        }))
        .await;
    assert_eq!(qc_res["ok"], true);
    assert_eq!(qc_res["data"]["disposition"], "historical_only");
    assert_eq!(qc_res["data"]["epoch_id"], 0);

    let tc_res = n3
        .ctl(serde_json::json!({"cmd": "inject_tc", "tc": old_tc_e0}))
        .await;
    assert_eq!(tc_res["ok"], false, "old TC must be rejected in epoch 2");

    let replay_0_1 = n3
        .ctl(serde_json::json!({"cmd": "apply_epoch_transition", "transition": tx_0_1}))
        .await;
    assert_eq!(replay_0_1["ok"], true);
    assert_eq!(replay_0_1["data"]["outcome"], "AlreadyApplied");
    assert_eq!(n3.status().await["data"]["epoch_id"], 2);
    assert_eq!(n3.status().await["data"]["history_len"], 2);

    // ------------------------------------------------------------------
    // 4. Crash DURING multi-epoch catch-up (0 -> 1 -> 2) -> idempotent resumption
    // ------------------------------------------------------------------
    let mut n4 = make_node("catchup_crash", "V4", 14, None, 4);
    n4.spawn(Some(0));
    n4.wait_ready().await;
    // Allow mutual mTLS 1.3 certs between source n3 (epoch 2) and lagging n4 (epoch 0).
    n3.ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": n4.cert_hash_hex}))
        .await;
    n4.ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": n3.cert_hash_hex}))
        .await;
    n4.ctl(serde_json::json!({"cmd": "set_crash_point", "point": "DuringCatchup"}))
        .await;

    let _ = n4
        .ctl_try(serde_json::json!({"cmd": "sync_epoch", "peer_addr": n3.quic_addr}))
        .await;
    let exit = n4.wait_exit();
    assert!(!exit.success(), "expected simulated crash mid-catchup");

    // Restart n4 (no --epoch flag) -> MUST recover at epoch 1 (0->1 persisted before crash)!
    n4.spawn(None);
    n4.wait_ready().await;
    let st4_mid = n4.status().await;
    assert_eq!(st4_mid["data"]["epoch_id"], 1);
    assert_eq!(st4_mid["data"]["committee_hash_hex"], e1_hash_hex);
    assert_eq!(st4_mid["data"]["history_len"], 1);

    // Re-allow n4's new TLS cert on n3 and resume catch-up idempotently -> epoch 2!
    n3.ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": n4.cert_hash_hex}))
        .await;
    n4.ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": n3.cert_hash_hex}))
        .await;
    let sync_resume = n4
        .ctl(serde_json::json!({"cmd": "sync_epoch", "peer_addr": n3.quic_addr}))
        .await;
    assert_eq!(sync_resume["ok"], true, "resumed catch-up failed: {sync_resume}");
    assert_eq!(sync_resume["data"]["epoch_id"], 2);
    assert_eq!(sync_resume["data"]["committee_hash_hex"], e2_hash_hex);
    assert_eq!(sync_resume["data"]["history_len"], 2);

    n3.kill();
    n4.kill();
}
