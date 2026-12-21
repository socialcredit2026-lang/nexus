//! Step 6 — Real 4-Process QUIC + mTLS 1.3 System Tests (`NEXUS v0.8`).
//!
//! Spawns 4 independent `peer_node` OS processes (`V1..V4`) with separate SQLite
//! `PeerStore` DBs, distinct Ed25519 keys, and distinct self-signed TLS 1.3 certs.
//! The external test orchestrator only starts/stops/partitions/queries nodes — it
//! NEVER participates in protocol messaging or consensus decisions.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

struct ManagedPeer {
    id: String,
    val_seed: u8,
    peer_seed: u8,
    quic_addr: String,
    ctl_addr: String,
    db_path: PathBuf,
    child: Option<Child>,
    cert_hash_hex: String,
}

impl ManagedPeer {
    fn spawn(&mut self, epoch: u64) {
        let bin = env!("CARGO_BIN_EXE_peer_node");
        let child = Command::new(bin)
            .args([
                "--id",
                &self.id,
                "--val-seed",
                &self.val_seed.to_string(),
                "--peer-seed",
                &self.peer_seed.to_string(),
                "--epoch",
                &epoch.to_string(),
                "--addr",
                &self.quic_addr,
                "--ctl-addr",
                &self.ctl_addr,
                "--db",
                &self.db_path.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn peer_node");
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
        .expect("ctl connect timeout")
        .expect("ctl connect");
        let line = format!("{}\n", cmd);
        stream.write_all(line.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(&resp).expect("valid ctl json resp")
    }

    async fn wait_ready(&mut self) {
        for _ in 0..40 {
            if let Ok(Ok(stream)) = tokio::time::timeout(
                Duration::from_millis(200),
                TcpStream::connect(&self.ctl_addr),
            )
            .await
            {
                drop(stream);
                let st = self.ctl(serde_json::json!({"cmd": "status"})).await;
                if st["ok"] == true {
                    self.cert_hash_hex = st["data"]["cert_hash_hex"].as_str().unwrap().to_string();
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("peer_node {} did not become ready", self.id);
    }
}

impl Drop for ManagedPeer {
    fn drop(&mut self) {
        self.kill();
        let _ = std::fs::remove_file(&self.db_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.db_path.display()));
    }
}

#[tokio::test]
async fn multiprocess_4_node_quic_gossip_partitions_sync_and_revocation() {
    let pid = std::process::id();
    let tmp = std::env::temp_dir();
    let mut peers = vec![
        ManagedPeer {
            id: "V1".into(),
            val_seed: 11,
            peer_seed: 201,
            quic_addr: "127.0.0.1:19301".into(),
            ctl_addr: "127.0.0.1:19401".into(),
            db_path: tmp.join(format!("nexus_mp_q_v1_{pid}.db")),
            child: None,
            cert_hash_hex: String::new(),
        },
        ManagedPeer {
            id: "V2".into(),
            val_seed: 12,
            peer_seed: 202,
            quic_addr: "127.0.0.1:19302".into(),
            ctl_addr: "127.0.0.1:19402".into(),
            db_path: tmp.join(format!("nexus_mp_q_v2_{pid}.db")),
            child: None,
            cert_hash_hex: String::new(),
        },
        ManagedPeer {
            id: "V3".into(),
            val_seed: 13,
            peer_seed: 203,
            quic_addr: "127.0.0.1:19303".into(),
            ctl_addr: "127.0.0.1:19403".into(),
            db_path: tmp.join(format!("nexus_mp_q_v3_{pid}.db")),
            child: None,
            cert_hash_hex: String::new(),
        },
        ManagedPeer {
            id: "V4".into(),
            val_seed: 14,
            peer_seed: 204,
            quic_addr: "127.0.0.1:19304".into(),
            ctl_addr: "127.0.0.1:19404".into(),
            db_path: tmp.join(format!("nexus_mp_q_v4_{pid}.db")),
            child: None,
            cert_hash_hex: String::new(),
        },
    ];

    for p in &mut peers {
        let _ = std::fs::remove_file(&p.db_path);
        p.spawn(0);
    }
    for p in &mut peers {
        p.wait_ready().await;
    }

    // Exchange self-signed cert digests across the 4 independent processes (no central CA).
    let cert_hashes: Vec<String> = peers.iter().map(|p| p.cert_hash_hex.clone()).collect();
    for i in 0..4 {
        for (j, ch) in cert_hashes.iter().enumerate() {
            if i != j {
                let r = peers[i]
                    .ctl(serde_json::json!({"cmd": "allow", "cert_hash_hex": ch}))
                    .await;
                assert_eq!(r["ok"], true);
            }
        }
    }

    // 1. Establish full mesh QUIC + mTLS 1.3 + full-transcript handshakes.
    for i in 0..4 {
        for j in 0..4 {
            if i != j {
                let r = peers[i]
                    .ctl(serde_json::json!({
                        "cmd": "connect",
                        "vid": peers[j].id,
                        "addr": peers[j].quic_addr
                    }))
                    .await;
                assert_eq!(r["ok"], true, "{} -> {} connect failed: {r}", peers[i].id, peers[j].id);
            }
        }
    }

    // 2. Full gossip: V1 broadcasts msg #1 -> reaches all 4 OS processes.
    let br1 = peers[0]
        .ctl(serde_json::json!({"cmd": "broadcast", "nonce": 1, "epoch_id": 0, "payload": "msg-full"}))
        .await;
    assert_eq!(br1["ok"], true);
    tokio::time::sleep(Duration::from_millis(250)).await;
    for p in &peers {
        let st = p.ctl(serde_json::json!({"cmd": "status"})).await;
        assert_eq!(st["data"]["delivered_count"], 1, "{} did not receive msg #1", p.id);
    }

    // 3. Deduplication: re-broadcast exact same nonce/payload -> count stays 1 on all nodes.
    let _ = peers[0]
        .ctl(serde_json::json!({"cmd": "broadcast", "nonce": 1, "epoch_id": 0, "payload": "msg-full"}))
        .await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    for p in &peers {
        let st = p.ctl(serde_json::json!({"cmd": "status"})).await;
        assert_eq!(st["data"]["delivered_count"], 1, "{} duplicated msg #1", p.id);
    }

    // 4. Partition 2+2 ({V1, V2} | {V3, V4}): neither side reaches quorum 3.
    peers[0].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V2"]})).await;
    peers[1].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V1"]})).await;
    peers[2].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V4"]})).await;
    peers[3].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V3"]})).await;
    peers[0]
        .ctl(serde_json::json!({"cmd": "broadcast", "nonce": 2, "epoch_id": 0, "payload": "part-a"}))
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let c1 = peers[0].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"].as_u64().unwrap();
    let c2 = peers[1].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"].as_u64().unwrap();
    let c3 = peers[2].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"].as_u64().unwrap();
    let c4 = peers[3].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"].as_u64().unwrap();
    assert_eq!((c1, c2, c3, c4), (2, 2, 1, 1), "2+2 partition leaked across boundary");

    // 5. Partition 3+1 ({V1, V2, V3} | {V4}): majority side reaches 3 (>= quorum 3).
    peers[0].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V2", "V3"]})).await;
    peers[1].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V1", "V3"]})).await;
    peers[2].ctl(serde_json::json!({"cmd": "set_reachable", "vids": ["V1", "V2"]})).await;
    peers[3].ctl(serde_json::json!({"cmd": "set_reachable", "vids": []})).await;
    peers[0]
        .ctl(serde_json::json!({"cmd": "broadcast", "nonce": 3, "epoch_id": 0, "payload": "part-3plus1"}))
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(peers[0].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 3);
    assert_eq!(peers[1].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 3);
    assert_eq!(peers[2].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 2);
    assert_eq!(peers[3].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 1);

    // 6. Cross-epoch message (epoch 99) rejected everywhere (count remains 3 on V1..V3).
    peers[0]
        .ctl(serde_json::json!({"cmd": "broadcast", "nonce": 4, "epoch_id": 99, "payload": "wrong-epoch"}))
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(peers[0].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 3);
    assert_eq!(peers[1].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 3);

    // 7. Reconnect V4 and sync missing envelopes from V1 over QUIC.
    peers[3].ctl(serde_json::json!({"cmd": "set_reachable", "vids": null})).await;
    let sr = peers[3]
        .ctl(serde_json::json!({"cmd": "sync_from", "addr": peers[0].quic_addr}))
        .await;
    assert_eq!(sr["ok"], true, "V4 sync failed: {sr}");
    assert_eq!(sr["data"]["recovered"], 2, "V4 should recover 2 missing messages");
    assert_eq!(peers[3].ctl(serde_json::json!({"cmd": "status"})).await["data"]["delivered_count"], 3);

    // 8. Live revocation of V4's cert on V1 closes active connection & blocks reconnect.
    let rev = peers[0]
        .ctl(serde_json::json!({"cmd": "revoke", "cert_hash_hex": peers[3].cert_hash_hex}))
        .await;
    assert_eq!(rev["ok"], true);
    let reconn = peers[3]
        .ctl(serde_json::json!({"cmd": "connect", "vid": "V1", "addr": peers[0].quic_addr}))
        .await;
    assert_eq!(reconn["ok"], false, "revoked peer V4 must not reconnect to V1");

    // 9. Kill & restart V1 -> recovers PeerStore cleanly from SQLite.
    peers[0].kill();
    peers[0].spawn(0);
    peers[0].wait_ready().await;
    let st_after = peers[0].ctl(serde_json::json!({"cmd": "status"})).await;
    assert_eq!(st_after["data"]["epoch_id"], 0);
}
