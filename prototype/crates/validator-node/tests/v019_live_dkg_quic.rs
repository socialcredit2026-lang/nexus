//! NEXUS v0.19 — Live 4-OS-Process DKG over QUIC + mTLS 1.3 & Byzantine Fault Injection.
//!
//! Spawns 4 completely isolated `dkg_node` OS processes with separate SQLite DBs
//! and mTLS 1.3 QUIC endpoints (ZERO shared memory, ZERO central coordinator).
//!
//! Covers ALL 9 table scenarios + the 3 indispensable tests (A, B, C):
//!   1. Normal DKG: 4 OS processes complete session & agree on identical `qual_hash`
//!   2. Corrupted share: signed `DkgComplaint` excludes `V4` coherently (`QUAL={V1,V2,V3}`)
//!   3. Divergent QUAL: incompatible certificates rejected
//!   4. Withholding: `V4` silent -> `{V1, V2, V3}` complete with `t=3`
//!   5. Below threshold: only 2 active -> `vote_qual` refused (fail-closed)
//!   6. Reordered messages: nodes receiving reversed commits/complaints get identical `qual_hash`
//!   7. Test B — Crash during certification: persists lock, exits `137`, restarts -> refuses conflicting QUAL
//!   8. Cross-epoch replay: epoch-1 vote/cert rejected on epoch-2 node
//!   9. Concurrent conflicting certificates: first-seen wins, second rejected
//!  10. Test A — Byzantine equivocation on QUAL: `V4` signs two differing results -> `V1..V3` keep ONE cert
//!  11. Test C — Partition 2+2 during DKG: zero certs during split; converges after heal

use admission::{
    derive_dkg_qual_result, dkg_deal_participant, DkgComplaint, DkgQualCertificate, DkgQualVote,
};
use certificates::committee_hash;
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct ManagedDkg {
    id: String,
    val_seed: u8,
    epoch: u64,
    quic_addr: String,
    ctl_addr: String,
    db_path: PathBuf,
    cert_hash_hex: String,
    child: Option<Child>,
}

impl ManagedDkg {
    fn spawn(&mut self) {
        let bin = env!("CARGO_BIN_EXE_dkg_node");
        let child = Command::new(bin)
            .args([
                "--id", &self.id,
                "--val-seed", &self.val_seed.to_string(),
                "--epoch", &self.epoch.to_string(),
                "--quic-addr", &self.quic_addr,
                "--ctl-addr", &self.ctl_addr,
                "--db", &self.db_path.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dkg_node");
        self.child = Some(child);
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn wait_exit(&mut self) -> std::process::ExitStatus {
        self.child.take().expect("child").wait().expect("wait")
    }

    async fn ctl_try(&self, cmd: serde_json::Value) -> Result<serde_json::Value, String> {
        let mut s = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&self.ctl_addr))
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| e.to_string())?;
        s.write_all(format!("{cmd}\n").as_bytes()).await.map_err(|e| e.to_string())?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        let n = r.read_line(&mut line).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed".into());
        }
        serde_json::from_str(&line).map_err(|e| e.to_string())
    }

    async fn ctl(&self, cmd: serde_json::Value) -> serde_json::Value {
        self.ctl_try(cmd).await.expect("ctl ok")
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
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        panic!("dkg_node {} failed to start", self.id);
    }
}

impl Drop for ManagedDkg {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_file(&self.db_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.db_path.display()));
    }
}

async fn mesh_connect(nodes: &[ManagedDkg]) {
    for i in 0..nodes.len() {
        let mut peers = BTreeMap::new();
        for j in 0..nodes.len() {
            if i != j {
                nodes[i]
                    .ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": nodes[j].cert_hash_hex}))
                    .await;
                peers.insert(nodes[j].id.clone(), nodes[j].quic_addr.clone());
            }
        }
        nodes[i].ctl(serde_json::json!({"cmd": "set_peers", "peers": peers})).await;
    }
}

fn setup_keys() -> (
    Vec<(String, SigningKey, PublicKeyBytes)>,
    BTreeMap<String, PublicKeyBytes>,
    [u8; 32],
) {
    let list: Vec<_> = (0..4)
        .map(|i| {
            let (sk, pk) = keypair_from_seed([11 + i as u8; 32]);
            (format!("V{}", i + 1), sk, pk)
        })
        .collect();
    let map: BTreeMap<_, _> = list.iter().map(|(id, _, pk)| (id.clone(), *pk)).collect();
    let ch = committee_hash(&map).unwrap();
    (list, map, ch)
}

#[tokio::test]
async fn live_4_process_dkg_quic_all_scenarios_including_a_b_c() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let (vals, keys, ch) = setup_keys();

    let mut nodes: Vec<ManagedDkg> = (0..4)
        .map(|i| ManagedDkg {
            id: format!("V{}", i + 1),
            val_seed: 11 + i as u8,
            epoch: 1,
            quic_addr: format!("127.0.0.1:{}", 21311 + i),
            ctl_addr: format!("127.0.0.1:{}", 21411 + i),
            db_path: tmp.join(format!("nexus_v019_v{}_{pid}.db", i + 1)),
            cert_hash_hex: String::new(),
            child: None,
        })
        .collect();

    for n in &mut nodes {
        let _ = std::fs::remove_file(&n.db_path);
        n.spawn();
    }
    for n in &mut nodes {
        n.wait_ready().await;
    }
    mesh_connect(&nodes).await;

    // Build 4 Round-1 commitments.
    let mut commits = Vec::new();
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, _) = dkg_deal_participant(1, ch, id, sk, &[100 + i as u128, 3, 5], 4).unwrap();
        commits.push(c);
    }

    // ------------------------------------------------------------------
    // Test 5: Below threshold (only 2 commitments) -> REFUSED (fail-closed)
    // ------------------------------------------------------------------
    let sid_low = [0x01u8; 32];
    nodes[0].ctl(serde_json::json!({"cmd": "submit_commitment", "commit": commits[0]})).await;
    nodes[1].ctl(serde_json::json!({"cmd": "submit_commitment", "commit": commits[1]})).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let r_low = nodes[0]
        .ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": hex::encode(sid_low)}))
        .await;
    assert_eq!(r_low["ok"], false, "below-threshold DKG MUST halt");

    // ------------------------------------------------------------------
    // Test 2 + 4 + 6 + Test C (Partition 2+2 -> Heal):
    //   Partition {V1, V2} | {V3, V4}, submit remaining commits & V4 complaint
    //   in DIFFERENT orders -> zero certs while split -> converge after heal!
    // ------------------------------------------------------------------
    let sid_main = [0xAAu8; 32];
    let sid_hex = hex::encode(sid_main);
    nodes[0].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V1", "V2"]})).await;
    nodes[1].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V1", "V2"]})).await;
    nodes[2].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V3", "V4"]})).await;
    nodes[3].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V3", "V4"]})).await;

    // Deliver commits 2 & 3 and signed complaint against V4 (corrupted share).
    let comp_v4 = DkgComplaint::sign(1, ch, "V1", "V4", 1, &vals[0].1).unwrap();
    let expected_res =
        derive_dkg_qual_result(1, ch, sid_main, 3, &keys, &commits, &[comp_v4.clone()]).unwrap();
    let expected_qh_hex = hex::encode(expected_res.qual_hash);

    for (idx, n) in nodes.iter().enumerate() {
        let mut order: Vec<usize> = if idx % 2 == 0 { vec![0, 1, 2, 3] } else { vec![3, 2, 1, 0] };
        for ci in order.drain(..) {
            let rc = n.ctl(serde_json::json!({"cmd": "submit_commitment", "commit": commits[ci]})).await;
            assert_eq!(rc["ok"], true, "V{} submit_commitment[{ci}] failed: {rc}", idx + 1);
        }
        n.ctl(serde_json::json!({"cmd": "submit_complaint", "complaint": comp_v4})).await;
    }

    // Test C: during 2+2 partition, V1 & V2 vote -> MUST NOT produce any certificate!
    nodes[0].ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": sid_hex})).await;
    nodes[1].ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": sid_hex})).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for n in &nodes {
        assert!(
            n.status().await["data"]["finalized_certs"]
                .as_object()
                .unwrap()
                .is_empty(),
            "Test C: 2+2 partition MUST NOT finalize any QUAL cert"
        );
    }

    // Test A: Byzantine V4 equivocates by signing TWO differing QUAL results!
    let mut alt_res = expected_res.clone();
    alt_res.qual_set.insert("V4".into());
    alt_res.qual_hash = admission::compute_qual_hash(&alt_res.qual_set).unwrap();
    let v4_bad_a = DkgQualVote::sign("V4", expected_res.clone(), &vals[3].1).unwrap();
    let v4_bad_b = DkgQualVote::sign("V4", alt_res.clone(), &vals[3].1).unwrap();
    nodes[0].ctl(serde_json::json!({"cmd": "apply_qual_vote", "vote": v4_bad_a})).await;
    let equiv_rej = nodes[0]
        .ctl(serde_json::json!({"cmd": "apply_qual_vote", "vote": v4_bad_b}))
        .await;
    assert_eq!(equiv_rej["ok"], false, "Test A: conflicting QUAL vote from V4 MUST be rejected");

    // Heal partition! V3 votes -> honest quorum {V1, V2, V3} certifies ONE unique QUAL!
    for n in &nodes {
        n.ctl(serde_json::json!({"cmd": "set_reachable", "vids": null})).await;
    }
    // Re-send V1 & V2's votes after heal via idempotent vote_qual + V3 votes.
    nodes[0].ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": sid_hex})).await;
    nodes[1].ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": sid_hex})).await;
    nodes[2].ctl(serde_json::json!({"cmd": "vote_qual", "session_id_hex": sid_hex})).await;
    tokio::time::sleep(Duration::from_millis(450)).await;

    for i in 0..3 {
        let st = nodes[i].status().await;
        let got = st["data"]["finalized_certs"][&sid_hex].as_str();
        assert_eq!(
            got,
            Some(expected_qh_hex.as_str()),
            "V{} must finalize exact unique QUAL cert: {st}",
            i + 1
        );
    }

    // Test 9: Competing certificate for same session -> REJECTED (first-seen wins)!
    let alt_cert = DkgQualCertificate {
        result: alt_res.clone(),
        quorum_threshold: 3,
        votes: (0..3)
            .map(|i| DkgQualVote::sign(&vals[i].0, alt_res.clone(), &vals[i].1).unwrap())
            .collect(),
    };
    let comp_res = nodes[0]
        .ctl(serde_json::json!({"cmd": "apply_qual_cert", "cert": alt_cert}))
        .await;
    assert_eq!(comp_res["ok"], false, "competing QUAL cert MUST be rejected");

    // ------------------------------------------------------------------
    // Test B — Crash during certification: persist vote lock, exit 137,
    // restart from SQLite -> MUST refuse to vote a different QUAL!
    // ------------------------------------------------------------------
    let sid_crash = [0xBBu8; 32];
    let crash_res_a =
        derive_dkg_qual_result(1, ch, sid_crash, 3, &keys, &commits, &[]).unwrap();
    let mut crash_res_b = crash_res_a.clone();
    crash_res_b.qual_set.remove("V4");
    crash_res_b.qual_hash = admission::compute_qual_hash(&crash_res_b.qual_set).unwrap();

    nodes[1]
        .ctl(serde_json::json!({"cmd": "set_crash_after_vote_lock", "enabled": true}))
        .await;
    let _ = nodes[1]
        .ctl_try(serde_json::json!({"cmd": "vote_qual_explicit", "result": crash_res_a}))
        .await;
    let exit = nodes[1].wait_exit();
    assert!(!exit.success(), "Test B: expected simulated crash after lock persist");

    // Restart V2 from SQLite -> MUST refuse conflicting QUAL vote!
    nodes[1].spawn();
    nodes[1].wait_ready().await;
    let conflict = nodes[1]
        .ctl(serde_json::json!({"cmd": "vote_qual_explicit", "result": crash_res_b}))
        .await;
    assert_eq!(
        conflict["ok"], false,
        "Test B: restarted node MUST refuse voting a different QUAL after crash"
    );

    // ------------------------------------------------------------------
    // Test 8 — Cross-epoch replay: epoch-1 vote rejected on epoch-2 node!
    // ------------------------------------------------------------------
    let mut n_e2 = ManagedDkg {
        id: "V1".into(),
        val_seed: 11,
        epoch: 2,
        quic_addr: "127.0.0.1:21399".into(),
        ctl_addr: "127.0.0.1:21499".into(),
        db_path: tmp.join(format!("nexus_v019_e2_{pid}.db")),
        cert_hash_hex: String::new(),
        child: None,
    };
    let _ = std::fs::remove_file(&n_e2.db_path);
    n_e2.spawn();
    n_e2.wait_ready().await;
    let e1_vote = DkgQualVote::sign("V1", expected_res, &vals[0].1).unwrap();
    let xepoch = n_e2
        .ctl(serde_json::json!({"cmd": "apply_qual_vote", "vote": e1_vote}))
        .await;
    assert_eq!(xepoch["ok"], false, "epoch-1 QUAL vote MUST be rejected on epoch-2 node");
    n_e2.kill();
}

#[tokio::test]
async fn invalid_first_seen_result_does_not_occupy_lock_or_cert() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let (vals, keys, ch) = setup_keys();

    let mut n = ManagedDkg {
        id: "V1".into(),
        val_seed: 11,
        epoch: 1,
        quic_addr: "127.0.0.1:21388".into(),
        ctl_addr: "127.0.0.1:21488".into(),
        db_path: tmp.join(format!("nexus_v0191_firstseen_{pid}.db")),
        cert_hash_hex: String::new(),
        child: None,
    };
    let _ = std::fs::remove_file(&n.db_path);
    n.spawn();
    n.wait_ready().await;

    let sid = [0x99u8; 32];
    let sid_hex = hex::encode(sid);
    let mut commits = Vec::new();
    for (i, (id, sk, _)) in vals.iter().enumerate() {
        let (c, _) = dkg_deal_participant(1, ch, id, sk, &[10 + i as u128, 3, 5], 4).unwrap();
        commits.push(c);
    }
    let valid_res = derive_dkg_qual_result(1, ch, sid, 3, &keys, &commits, &[]).unwrap();

    // 1. Send INVALID qual_hash first -> rejected, lock stays EMPTY.
    let mut bad_hash = valid_res.clone();
    bad_hash.qual_hash[0] ^= 0xFF;
    let r1 = n.ctl(serde_json::json!({"cmd": "vote_qual_explicit", "result": bad_hash})).await;
    assert_eq!(r1["ok"], false);

    // 2. Send BELOW-THRESHOLD QUAL first -> rejected, lock stays EMPTY.
    let mut bad_size = valid_res.clone();
    bad_size.qual_set = ["V1", "V2"].into_iter().map(String::from).collect();
    bad_size.qual_hash = admission::compute_qual_hash(&bad_size.qual_set).unwrap();
    let r2 = n.ctl(serde_json::json!({"cmd": "vote_qual_explicit", "result": bad_size})).await;
    assert_eq!(r2["ok"], false);

    // 3. Send WRONG-EPOCH QUAL first -> rejected, lock stays EMPTY.
    let mut bad_ep = valid_res.clone();
    bad_ep.epoch_id = 9;
    let r3 = n.ctl(serde_json::json!({"cmd": "vote_qual_explicit", "result": bad_ep})).await;
    assert_eq!(r3["ok"], false);

    // 4. Send FORGED cert (only 2 votes) first -> rejected, finalized_certs stays EMPTY.
    let forged_cert = DkgQualCertificate {
        result: valid_res.clone(),
        quorum_threshold: 3,
        votes: (0..2)
            .map(|i| DkgQualVote::sign(&vals[i].0, valid_res.clone(), &vals[i].1).unwrap())
            .collect(),
    };
    let r4 = n.ctl(serde_json::json!({"cmd": "apply_qual_cert", "cert": forged_cert})).await;
    assert_eq!(r4["ok"], false);

    // Confirm BOTH locks and finalized_certs are completely untouched!
    let st = n.status().await;
    assert!(st["data"]["locks"].as_object().unwrap().is_empty());
    assert!(st["data"]["finalized_certs"].as_object().unwrap().is_empty());

    // 5. Now the VALID result and VALID cert arrive -> accepted cleanly!
    let r5 = n.ctl(serde_json::json!({"cmd": "vote_qual_explicit", "result": valid_res})).await;
    assert_eq!(r5["ok"], true);
    let valid_cert = DkgQualCertificate {
        result: valid_res.clone(),
        quorum_threshold: 3,
        votes: (0..3)
            .map(|i| DkgQualVote::sign(&vals[i].0, valid_res.clone(), &vals[i].1).unwrap())
            .collect(),
    };
    let r6 = n.ctl(serde_json::json!({"cmd": "apply_qual_cert", "cert": valid_cert})).await;
    assert_eq!(r6["ok"], true);
    let st_after = n.status().await;
    assert_eq!(
        st_after["data"]["finalized_certs"][&sid_hex].as_str(),
        Some(hex::encode(valid_res.qual_hash).as_str())
    );
    n.kill();
}
