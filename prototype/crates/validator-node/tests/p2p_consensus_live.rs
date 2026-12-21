//! Step 7 integration tests: controlled QUIC + mTLS 1.3 ingress into `validator-node`
//! and `--p2p-only` HTTP consensus bypass protection.

use canonical_encoding::encode_canonical;
use certificates::{QuorumCertificate, Vote, VotePayload, VOTE_DOMAIN};
use crypto::{keypair_from_seed, sign_domain, PublicKeyBytes};
use networking::{
    quic_client_handshake, quic_send_envelope, AllowedCertSet, NetworkMessageKind, PeerIdentity,
    QuicPeerCert, SignedEnvelope, ValidatorLink,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use validator_node::p2p::{
    spawn_p2p_ingress_loop, verify_inbound_qc_envelope, IngressDecision, ValidatorP2pState,
};

fn committee_keys() -> BTreeMap<String, PublicKeyBytes> {
    let mut m = BTreeMap::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let (_, pk) = keypair_from_seed([*s; 32]);
        m.insert(format!("V{}", i + 1), pk);
    }
    m
}

fn sign_qc(epoch_id: u64, object_id: &str, tamper_sig: bool) -> QuorumCertificate {
    let payload = VotePayload {
        epoch_id,
        object_id: object_id.into(),
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
        next_state_commitment: [0x11; 32],
        parent_qc_commitment: None,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let bytes = encode_canonical(&payload).unwrap();
    let votes: Vec<Vote> = [0usize, 1, 2]
        .iter()
        .map(|&i| {
            let (sk, pk) = keypair_from_seed([11u8 + i as u8; 32]);
            let mut sig = sign_domain(&sk, VOTE_DOMAIN, &bytes).to_vec();
            if tamper_sig && i == 0 {
                sig[0] ^= 0xFF;
            }
            Vote {
                validator_id: format!("V{}", i + 1),
                validator_public_key: pk,
                payload: payload.clone(),
                signature: sig,
            }
        })
        .collect();
    QuorumCertificate {
        epoch_id,
        payload,
        quorum_threshold: 3,
        committee_size: 4,
        votes,
    }
}

#[tokio::test]
async fn quic_ingress_boundary_enforces_consensus_checks_and_revocation() {
    let keys = committee_keys();
    let pid = std::process::id();
    let db_path = std::env::temp_dir().join(format!("nexus_p2p_val_v1_{pid}.db"));
    let _ = std::fs::remove_file(&db_path);

    let v1_p2p = ValidatorP2pState::init("V1", [11u8; 32], [201u8; 32], 0, keys.clone(), &db_path).unwrap();
    let (v2_sk, v2_pk) = keypair_from_seed([12u8; 32]);
    let v2_peer = PeerIdentity::from_seed([202u8; 32]);
    let v2_link = ValidatorLink::create("V2", &v2_sk, v2_pk, &v2_peer, 0).unwrap();
    let v2_cert = QuicPeerCert::generate_self_signed("localhost").unwrap();
    v1_p2p.allowed_certs.allow(v2_cert.cert_hash);

    let v1_cert_hash = v1_p2p.cert.cert_hash;
    let ep_server = v1_p2p.bind_endpoint("127.0.0.1:0".parse::<SocketAddr>().unwrap()).unwrap();
    let server_addr = ep_server.local_addr().unwrap();

    let decisions: Arc<Mutex<Vec<IngressDecision>>> = Arc::new(Mutex::new(Vec::new()));
    let dec_cb = decisions.clone();
    let p2p_arc = Arc::new(Mutex::new(v1_p2p));
    let ck_arc = Arc::new(Mutex::new(keys.clone()));
    spawn_p2p_ingress_loop(
        ep_server,
        p2p_arc.clone(),
        ck_arc,
        [201u8; 32],
        Arc::new(move |d| dec_cb.lock().unwrap().push(d)),
    );

    // Client V2 connects over real QUIC + mTLS 1.3 and sends:
    //   1. Valid envelope carrying a FORGED consensus QC signature -> MUST reject!
    //   2. Valid envelope carrying a QC for the WRONG object_id -> MUST reject!
    //   3. Valid envelope carrying a valid QC for wallet:agent-A -> MUST accept!
    let client_allowed = AllowedCertSet::new([v1_cert_hash, v2_cert.cert_hash]);
    let ep_client = networking::bind_quic_endpoint("127.0.0.1:0".parse().unwrap(), &v2_cert, &client_allowed).unwrap();
    let conn = ep_client.connect(server_addr, "localhost").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let _ = quic_client_handshake(&conn, &mut send, &mut recv, &v2_peer, &v2_link, &v2_cert, 0, &keys, Duration::from_secs(2))
        .await
        .unwrap();

    let forged_qc_env = SignedEnvelope::sign(
        &v2_peer,
        0,
        1,
        100,
        NetworkMessageKind::QuorumCertificate,
        serde_json::to_vec(&sign_qc(0, "wallet:agent-A", true)).unwrap(),
    )
    .unwrap();
    let wrong_obj_env = SignedEnvelope::sign(
        &v2_peer,
        0,
        2,
        101,
        NetworkMessageKind::QuorumCertificate,
        serde_json::to_vec(&sign_qc(0, "wallet:other", false)).unwrap(),
    )
    .unwrap();
    let valid_qc_env = SignedEnvelope::sign(
        &v2_peer,
        0,
        3,
        102,
        NetworkMessageKind::QuorumCertificate,
        serde_json::to_vec(&sign_qc(0, "wallet:agent-A", false)).unwrap(),
    )
    .unwrap();

    quic_send_envelope(&mut send, &forged_qc_env).await.unwrap();
    quic_send_envelope(&mut send, &wrong_obj_env).await.unwrap();
    quic_send_envelope(&mut send, &valid_qc_env).await.unwrap();
    let _ = send.finish();

    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = decisions.lock().unwrap().clone();
    assert_eq!(got.len(), 3, "expected 3 ingress decisions, got {got:?}");
    assert!(matches!(got[0], IngressDecision::Rejected(_)));
    assert!(matches!(got[1], IngressDecision::Rejected(_)));
    assert_eq!(
        got[2],
        IngressDecision::AcceptedQc {
            epoch_id: 0,
            object_id: "wallet:agent-A".into(),
            state_version: 1
        }
    );

    // Revoking V2 closes active connection and blocks further ingress decisions.
    p2p_arc.lock().unwrap().revoke_peer(&v2_peer.peer_id, &v2_cert.cert_hash);
    let after_revoke = {
        let st = p2p_arc.lock().unwrap();
        verify_inbound_qc_envelope(
            &v2_peer.peer_id,
            &valid_qc_env,
            0,
            "wallet:agent-A",
            &st.registry,
            &keys,
        )
    };
    assert!(matches!(after_revoke, IngressDecision::Rejected(_)));

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

#[tokio::test]
async fn p2p_only_mode_blocks_legacy_http_consensus_routes() {
    let pid = std::process::id();
    let db_path = std::env::temp_dir().join(format!("nexus_p2p_only_{pid}.db"));
    let _ = std::fs::remove_file(&db_path);

    let bin = env!("CARGO_BIN_EXE_validator-node");
    let mut child = Command::new(bin)
        .args([
            "--id",
            "V1",
            "--addr",
            "127.0.0.1:19501",
            "--seed",
            "11",
            "--db",
            &db_path.to_string_lossy(),
            "--p2p-only",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn validator-node --p2p-only");

    // Wait for /health to respond 200 OK.
    let mut ready = false;
    for _ in 0..40 {
        if let Ok(mut s) = TcpStream::connect("127.0.0.1:19501").await {
            let _ = s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1:19501\r\nConnection: close\r\n\r\n").await;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            if String::from_utf8_lossy(&buf).contains("200 OK") {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "validator-node --p2p-only did not start");

    // POST /timeout must return 403 Forbidden (legacy HTTP consensus bypass blocked).
    let mut s = TcpStream::connect("127.0.0.1:19501").await.unwrap();
    s.write_all(b"POST /timeout HTTP/1.1\r\nHost: 127.0.0.1:19501\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("403 Forbidden"), "expected 403 Forbidden, got: {text}");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}
