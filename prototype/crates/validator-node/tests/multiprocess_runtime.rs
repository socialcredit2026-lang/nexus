//! NEXUS v0.9 — Real 4-OS-Process P2P Consensus & View-Change over QUIC + mTLS 1.3.
//!
//! Spawns 4 completely isolated `p2p_validator` OS processes with:
//!   - Separate SQLite consensus DBs
//!   - Separate SQLite `PeerStore` DBs
//!   - Separate Ed25519 keys & TLS 1.3 certificates
//!   - ZERO shared memory and ZERO central consensus coordinator
//!
//! Verifies:
//!   1. Normal consensus (`Proposal -> Vote -> QC -> Commit`) across all 4 OS processes.
//!   2. Leader offline (`V2` killed at round 1) -> `V1, V3, V4` timeout, form `TC (3/4)`
//!      over QUIC, advance to round `2`, and new leader `V3` proposes & commits `tx2`!
//!   3. Restart after commit & timeout: `V1` killed and restarted from SQLite -> recovers
//!      exact balances, version, `current_round`, `highest_qc`, and durable locks!

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct ManagedValidator {
    id: String,
    val_seed: u8,
    peer_seed: u8,
    quic_addr: String,
    ctl_addr: String,
    db_path: PathBuf,
    peer_db_path: PathBuf,
    cert_hash_hex: String,
    child: Option<Child>,
}

impl ManagedValidator {
    fn spawn(&mut self) {
        let bin = env!("CARGO_BIN_EXE_p2p_validator");
        let child = Command::new(bin)
            .args([
                "--id",
                &self.id,
                "--val-seed",
                &self.val_seed.to_string(),
                "--peer-seed",
                &self.peer_seed.to_string(),
                "--epoch",
                "0",
                "--quic-addr",
                &self.quic_addr,
                "--ctl-addr",
                &self.ctl_addr,
                "--db",
                &self.db_path.to_string_lossy(),
                "--peer-db",
                &self.peer_db_path.to_string_lossy(),
            ])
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

    async fn ctl(&self, cmd: serde_json::Value) -> serde_json::Value {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(&self.ctl_addr),
        )
        .await
        .expect("ctl timeout")
        .expect("ctl connect");
        stream.write_all(format!("{cmd}\n").as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(&resp).expect("json resp")
    }

    async fn wait_ready(&mut self) {
        for _ in 0..40 {
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(200),
                TcpStream::connect(&self.ctl_addr),
            )
            .await
            {
                let st = self.ctl(serde_json::json!({"cmd": "status"})).await;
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

async fn exchange_certs_and_peers(nodes: &[ManagedValidator], indices: &[usize]) {
    for &i in indices {
        let mut peer_map = BTreeMap::new();
        for &j in indices {
            if i != j {
                nodes[i]
                    .ctl(serde_json::json!({
                        "cmd": "allow",
                        "cert_hash_hex": nodes[j].cert_hash_hex
                    }))
                    .await;
                peer_map.insert(nodes[j].id.clone(), nodes[j].quic_addr.clone());
            }
        }
        nodes[i]
            .ctl(serde_json::json!({"cmd": "set_peers", "peers": peer_map}))
            .await;
    }
}

async fn wait_for_version(node: &ManagedValidator, expected_ver: u64) -> serde_json::Value {
    for _ in 0..40 {
        let st = node.ctl(serde_json::json!({"cmd": "status"})).await;
        if st["data"]["version"].as_u64() == Some(expected_ver) {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    node.ctl(serde_json::json!({"cmd": "status"})).await
}

#[tokio::test]
async fn multiprocess_4_os_validators_quic_consensus_view_change_and_restart() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let mut nodes = vec![
        ManagedValidator {
            id: "V1".into(),
            val_seed: 11,
            peer_seed: 201,
            quic_addr: "127.0.0.1:19601".into(),
            ctl_addr: "127.0.0.1:19701".into(),
            db_path: tmp.join(format!("nexus_mpv_v1_{pid}.db")),
            peer_db_path: tmp.join(format!("nexus_mpp_v1_{pid}.db")),
            cert_hash_hex: String::new(),
            child: None,
        },
        ManagedValidator {
            id: "V2".into(),
            val_seed: 12,
            peer_seed: 202,
            quic_addr: "127.0.0.1:19602".into(),
            ctl_addr: "127.0.0.1:19702".into(),
            db_path: tmp.join(format!("nexus_mpv_v2_{pid}.db")),
            peer_db_path: tmp.join(format!("nexus_mpp_v2_{pid}.db")),
            cert_hash_hex: String::new(),
            child: None,
        },
        ManagedValidator {
            id: "V3".into(),
            val_seed: 13,
            peer_seed: 203,
            quic_addr: "127.0.0.1:19603".into(),
            ctl_addr: "127.0.0.1:19703".into(),
            db_path: tmp.join(format!("nexus_mpv_v3_{pid}.db")),
            peer_db_path: tmp.join(format!("nexus_mpp_v3_{pid}.db")),
            cert_hash_hex: String::new(),
            child: None,
        },
        ManagedValidator {
            id: "V4".into(),
            val_seed: 14,
            peer_seed: 204,
            quic_addr: "127.0.0.1:19604".into(),
            ctl_addr: "127.0.0.1:19704".into(),
            db_path: tmp.join(format!("nexus_mpv_v4_{pid}.db")),
            peer_db_path: tmp.join(format!("nexus_mpp_v4_{pid}.db")),
            cert_hash_hex: String::new(),
            child: None,
        },
    ];

    for n in &mut nodes {
        let _ = std::fs::remove_file(&n.db_path);
        let _ = std::fs::remove_file(&n.peer_db_path);
        n.spawn();
    }
    for n in &mut nodes {
        n.wait_ready().await;
    }
    exchange_certs_and_peers(&nodes, &[0, 1, 2, 3]).await;

    // 1. Normal consensus: V1 (leader at round 0) proposes tx1 (500).
    let pr1 = nodes[0]
        .ctl(serde_json::json!({"cmd": "propose", "nonce": 1, "amount": 500}))
        .await;
    assert_eq!(pr1["ok"], true, "V1 propose failed: {pr1}");

    for n in &nodes {
        let st = wait_for_version(n, 1).await;
        assert_eq!(st["data"]["version"], 1, "{} did not commit v1: {st}", n.id);
        assert_eq!(st["data"]["src_balance"], 9_500);
        assert_eq!(st["data"]["dst_balance"], 500);
        assert_eq!(st["data"]["current_round"], 1);
        assert_eq!(st["data"]["has_highest_qc"], true);
    }

    // 2. Leader offline: kill V2 (leader for round 1!).
    nodes[1].kill();

    // V1, V3, V4 send timeouts over QUIC -> form TC (3/4) -> advance to round 2 (V3 is new leader!).
    for idx in [0usize, 2, 3] {
        let tr = nodes[idx].ctl(serde_json::json!({"cmd": "timeout"})).await;
        assert_eq!(tr["ok"], true, "timeout failed on V{}: {tr}", idx + 1);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;
    for idx in [0usize, 2, 3] {
        let st = nodes[idx].ctl(serde_json::json!({"cmd": "status"})).await;
        assert_eq!(st["data"]["current_round"], 2, "V{} did not advance to round 2: {st}", idx + 1);
    }

    // 3. New leader V3 proposes tx2 (250) chained via prev_qc -> quorum 3/4 commits v2!
    let pr2 = nodes[2]
        .ctl(serde_json::json!({"cmd": "propose", "nonce": 2, "amount": 250}))
        .await;
    assert_eq!(pr2["ok"], true, "V3 propose failed: {pr2}");

    for idx in [0usize, 2, 3] {
        let st = wait_for_version(&nodes[idx], 2).await;
        assert_eq!(st["data"]["version"], 2, "V{} did not commit v2: {st}", idx + 1);
        assert_eq!(st["data"]["src_balance"], 9_250);
        assert_eq!(st["data"]["dst_balance"], 750);
        assert_eq!(st["data"]["current_round"], 3);
    }

    // 4. Restart V1 after commit & view-change -> recovers exact persistent state & locks!
    nodes[0].kill();
    nodes[0].spawn();
    nodes[0].wait_ready().await;
    let recovered = nodes[0].ctl(serde_json::json!({"cmd": "status"})).await;
    assert_eq!(recovered["data"]["version"], 2);
    assert_eq!(recovered["data"]["src_balance"], 9_250);
    assert_eq!(recovered["data"]["dst_balance"], 750);
    assert_eq!(recovered["data"]["current_round"], 3);
    assert_eq!(recovered["data"]["has_highest_qc"], true);
    assert!(recovered["data"]["locks"].as_u64().unwrap() >= 2);
}
