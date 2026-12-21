//! Standalone QUIC + mTLS 1.3 peer node process for multi-process system testing (`NEXUS v0.8` Step 6).
//!
//! Each process owns:
//! - Its own validator Ed25519 key & rotatable transport `PeerIdentity`
//! - Its own self-signed `QuicPeerCert` (via `rcgen`, no CA)
//! - Its own persistent SQLite `PeerStore`
//! - Its own QUIC + mTLS 1.3 `Endpoint` (`ALPN = nexus-p2p/1`)
//! - Its own `GossipEngine`, `DedupCache`, and `SyncBuffer`
//!
//! The loopback `--ctl-addr` control socket is strictly for the external test
//! orchestrator to start/stop/partition/inspect nodes and NEVER participates in
//! consensus or relays protocol messages.

use crypto::{keypair_from_seed, PublicKeyBytes};
use networking::{
    bind_quic_endpoint, quic_client_handshake, quic_recv_envelope, quic_send_envelope,
    quic_server_handshake, AllowedCertSet, GossipEngine, MessageId, NetworkMessageKind, PeerId,
    PeerIdentity, PeerRegistry, PeerStore, PropagationPolicy, QuicPeerCert, ResourceLimits,
    SignedEnvelope, ValidatorLink,
};
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn parse_arg(flag: &str, default: &str) -> String {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == flag) {
        if let Some(v) = args.get(i + 1) {
            return v.clone();
        }
    }
    default.to_string()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err("expected 64 hex chars".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn committee_authorized() -> BTreeMap<String, PublicKeyBytes> {
    let mut m = BTreeMap::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        let (_, pk) = keypair_from_seed([*s; 32]);
        m.insert(format!("V{}", i + 1), pk);
    }
    m
}

struct NodeState {
    id: String,
    epoch_id: u64,
    peer_id: PeerId,
    peer_identity: PeerIdentity,
    validator_link: ValidatorLink,
    cert: QuicPeerCert,
    allowed_certs: AllowedCertSet,
    store: PeerStore,
    config_version: u64,
    registry: PeerRegistry,
    gossip: GossipEngine,
    delivered_ids: Vec<String>,
    delivered_envelopes: BTreeMap<String, SignedEnvelope>,
    /// Active QUIC connections indexed by remote `PeerId` so live revocation closes them.
    active_conns: BTreeMap<PeerId, (Connection, [u8; 32])>,
    /// Optional allow-list of remote `validator_id`s reachable under simulated partition.
    reachable: Option<BTreeSet<String>>,
    /// Map remote `validator_id` -> `PeerId` learned via authenticated handshake.
    peer_by_vid: BTreeMap<String, PeerId>,
    /// Map remote `validator_id` -> `quic_addr` for outbound direct dial.
    addr_by_vid: BTreeMap<String, SocketAddr>,
}

type SharedNode = Arc<Mutex<NodeState>>;

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum CtlCmd {
    Status,
    Allow { cert_hash_hex: String },
    Revoke { cert_hash_hex: String },
    SetReachable { vids: Option<Vec<String>> },
    Connect { vid: String, addr: String },
    Broadcast { nonce: u64, epoch_id: u64, payload: String },
    SyncFrom { addr: String },
}

#[derive(Serialize)]
struct CtlResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

fn ok_resp(data: serde_json::Value) -> CtlResp {
    CtlResp {
        ok: true,
        error: None,
        data: Some(data),
    }
}

fn err_resp(msg: impl Into<String>) -> CtlResp {
    CtlResp {
        ok: false,
        error: Some(msg.into()),
        data: None,
    }
}

fn handle_inbound_envelope(
    shared: &SharedNode,
    from_pid: PeerId,
    from_vid: &str,
    env: SignedEnvelope,
) -> Result<bool, String> {
    let mut st = shared.lock().unwrap();
    if let Some(ref reach) = st.reachable {
        if !reach.contains(from_vid) {
            return Ok(false);
        }
    }
    let active_epoch = st.epoch_id;
    let reg = &st.registry;
    let msg_id_res = MessageId::from_envelope(&env);
    let Ok(msg_id) = msg_id_res else {
        return Err("invalid envelope id".into());
    };
    let id_hex = hex_encode(&msg_id.0);
    if st.delivered_envelopes.contains_key(&id_hex) {
        return Ok(false);
    }
    if env.verify(active_epoch).is_err() {
        return Err("envelope verification failed".into());
    }
    // Check transport auth + dedup via gossip (clone registry ref via helper scope).
    if !reg.is_authenticated(&from_pid) {
        return Err("unauthenticated peer".into());
    }
    let res = st
        .gossip
        .dedup
        .check_and_record(&env)
        .map_err(|e| e.to_string());
    if res.is_err() {
        return Ok(false);
    }
    st.gossip.sync_buffer.mark_verified(msg_id);
    st.delivered_ids.push(id_hex.clone());
    st.delivered_envelopes.insert(id_hex, env);
    println!("[{}] accepted envelope from {} (total={})", st.id, from_vid, st.delivered_ids.len());
    Ok(true)
}

async fn run_quic_accept_loop(ep: Endpoint, shared: SharedNode) {
    while let Some(incoming) = ep.accept().await {
        let shared_c = shared.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                return;
            };
            let (local_peer, local_link, local_cert, epoch_id, auth) = {
                let st = shared_c.lock().unwrap();
                (
                    PeerIdentity::from_seed(peer_seed_from_id(&st.id)),
                    st.validator_link.clone(),
                    QuicPeerCert {
                        cert_der: st.cert.cert_der.clone(),
                        key_der: st.cert.key_der.clone_key(),
                        cert_hash: st.cert.cert_hash,
                    },
                    st.epoch_id,
                    st.registry.authorized_validators().clone(),
                )
            };
            let remote_cert = match networking::remote_cert_hash(&conn) {
                Ok(h) => h,
                Err(_) => {
                    conn.close(1u32.into(), b"missing cert");
                    return;
                }
            };
            let Ok((remote_pid, remote_link)) = quic_server_handshake(
                &conn,
                &mut send,
                &mut recv,
                &local_peer,
                &local_link,
                &local_cert,
                epoch_id,
                &auth,
                Duration::from_secs(3),
            )
            .await
            else {
                conn.close(2u32.into(), b"handshake failed");
                return;
            };
            let remote_vid = remote_link.payload.validator_id.clone();
            {
                let mut st = shared_c.lock().unwrap();
                if st.registry.register_authenticated(&remote_link).is_err() {
                    conn.close(3u32.into(), b"peer rejected");
                    return;
                }
                st.peer_by_vid.insert(remote_vid.clone(), remote_pid);
                st.active_conns.insert(remote_pid, (conn.clone(), remote_cert));
                st.gossip.add_neighbor(remote_pid);
            }

            // Read subsequent framed envelopes or sync requests until closed.
            loop {
                match quic_recv_envelope(&mut recv, epoch_id).await {
                    Ok(env) => {
                        if env.payload.kind == NetworkMessageKind::Proposal
                            && env.payload.payload_bytes == b"__SYNC_REQ__"
                        {
                            // Respond with all locally verified envelopes as signed frames.
                            let to_send: Vec<SignedEnvelope> = {
                                let st = shared_c.lock().unwrap();
                                st.delivered_envelopes.values().cloned().collect()
                            };
                            for e in to_send {
                                if quic_send_envelope(&mut send, &e).await.is_err() {
                                    break;
                                }
                            }
                            let _ = send.finish();
                            let _ = tokio::time::timeout(
                                Duration::from_millis(300),
                                send.stopped(),
                            )
                            .await;
                            break;
                        }
                        let _ = handle_inbound_envelope(&shared_c, remote_pid, &remote_vid, env);
                    }
                    Err(_) => break,
                }
            }
            let _ = shared_c.lock().unwrap().active_conns.remove(&remote_pid);
        });
    }
}

fn peer_seed_from_id(id: &str) -> [u8; 32] {
    let idx: u8 = id.trim_start_matches('V').parse().unwrap_or(1);
    [200u8 + idx; 32]
}

async fn process_ctl(cmd: CtlCmd, ep: &Endpoint, shared: &SharedNode) -> CtlResp {
    match cmd {
        CtlCmd::Status => {
            let st = shared.lock().unwrap();
            let snap = st.store.load_snapshot().ok().flatten();
            let revoked_count = snap.map(|s| s.revoked_peers.len()).unwrap_or(0);
            ok_resp(serde_json::json!({
                "id": st.id,
                "peer_id": hex_encode(st.peer_id.as_bytes()),
                "cert_hash_hex": hex_encode(&st.cert.cert_hash),
                "epoch_id": st.epoch_id,
                "config_version": st.config_version,
                "delivered_count": st.delivered_ids.len(),
                "delivered_ids": st.delivered_ids,
                "revoked_count": revoked_count,
                "active_peers": st.active_conns.len(),
            }))
        }
        CtlCmd::Allow { cert_hash_hex } => match hex_decode_32(&cert_hash_hex) {
            Ok(h) => {
                shared.lock().unwrap().allowed_certs.allow(h);
                ok_resp(serde_json::json!({"allowed": cert_hash_hex}))
            }
            Err(e) => err_resp(e),
        },
        CtlCmd::Revoke { cert_hash_hex } => {
            let Ok(h) = hex_decode_32(&cert_hash_hex) else {
                return err_resp("invalid cert hash hex");
            };
            let mut st = shared.lock().unwrap();
            st.allowed_certs.revoke(&h);
            // Immediately close any ALREADY-OPEN QUIC connection using this certificate!
            let mut closed_pids = Vec::new();
            for (pid, (conn, ch)) in &st.active_conns {
                if *ch == h {
                    conn.close(9u32.into(), b"certificate revoked");
                    closed_pids.push(*pid);
                }
            }
            for pid in &closed_pids {
                st.active_conns.remove(pid);
                st.registry.mark_disconnected(pid);
                st.gossip.remove_neighbor(pid);
            }
            ok_resp(serde_json::json!({
                "revoked": cert_hash_hex,
                "closed_active_connections": closed_pids.len()
            }))
        }
        CtlCmd::SetReachable { vids } => {
            let mut st = shared.lock().unwrap();
            st.reachable = vids.map(|v| v.into_iter().collect());
            ok_resp(serde_json::json!({"updated": true}))
        }
        CtlCmd::Connect { vid, addr } => {
            let Ok(sock) = addr.parse::<SocketAddr>() else {
                return err_resp("invalid socket addr");
            };
            let (local_peer, local_link, local_cert, epoch_id, auth) = {
                let mut st = shared.lock().unwrap();
                st.addr_by_vid.insert(vid.clone(), sock);
                (
                    PeerIdentity::from_seed(peer_seed_from_id(&st.id)),
                    st.validator_link.clone(),
                    QuicPeerCert {
                        cert_der: st.cert.cert_der.clone(),
                        key_der: st.cert.key_der.clone_key(),
                        cert_hash: st.cert.cert_hash,
                    },
                    st.epoch_id,
                    st.registry.authorized_validators().clone(),
                )
            };
            let conn = match ep.connect(sock, "localhost") {
                Ok(c) => match tokio::time::timeout(Duration::from_secs(3), c).await {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => return err_resp(format!("QUIC connect failed: {e}")),
                    Err(_) => return err_resp("QUIC connect timeout"),
                },
                Err(e) => return err_resp(format!("QUIC connect init failed: {e}")),
            };
            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                return err_resp("open_bi failed");
            };
            let remote_cert = match networking::remote_cert_hash(&conn) {
                Ok(h) => h,
                Err(e) => return err_resp(e.to_string()),
            };
            match quic_client_handshake(
                &conn,
                &mut send,
                &mut recv,
                &local_peer,
                &local_link,
                &local_cert,
                epoch_id,
                &auth,
                Duration::from_secs(3),
            )
            .await
            {
                Ok((rpid, rlink)) => {
                    let mut st = shared.lock().unwrap();
                    let _ = st.registry.register_authenticated(&rlink);
                    st.peer_by_vid.insert(vid.clone(), rpid);
                    st.active_conns.insert(rpid, (conn, remote_cert));
                    st.gossip.add_neighbor(rpid);
                    ok_resp(serde_json::json!({
                        "connected": vid,
                        "remote_peer_id": hex_encode(rpid.as_bytes())
                    }))
                }
                Err(e) => {
                    conn.close(4u32.into(), b"handshake failed");
                    err_resp(e.to_string())
                }
            }
        }
        CtlCmd::Broadcast {
            nonce,
            epoch_id,
            payload,
        } => {
            let env = {
                let st = shared.lock().unwrap();
                match SignedEnvelope::sign(
                    &st.peer_identity,
                    epoch_id,
                    nonce,
                    now_ms() / 1000,
                    NetworkMessageKind::Vote,
                    payload.into_bytes(),
                ) {
                    Ok(e) => e,
                    Err(err) => return err_resp(err.to_string()),
                }
            };
            // Record locally only if epoch matches active epoch.
            let (active_epoch, targets) = {
                let mut st = shared.lock().unwrap();
                let active = st.epoch_id;
                if epoch_id == active {
                    if let Ok(mid) = MessageId::from_envelope(&env) {
                        let id_hex = hex_encode(&mid.0);
                        if !st.delivered_envelopes.contains_key(&id_hex)
                            && st.gossip.dedup.check_and_record(&env).is_ok()
                        {
                            st.gossip.sync_buffer.mark_verified(mid);
                            st.delivered_ids.push(id_hex.clone());
                            st.delivered_envelopes.insert(id_hex, env.clone());
                        }
                    }
                }
                let t: Vec<(String, SocketAddr)> = st
                    .addr_by_vid
                    .iter()
                    .filter(|(vid, _)| {
                        st.reachable
                            .as_ref()
                            .map(|r| r.contains(*vid))
                            .unwrap_or(true)
                    })
                    .map(|(v, a)| (v.clone(), *a))
                    .collect();
                (active, t)
            };

            let mut sent = 0usize;
            for (vid, sock) in targets {
                let (local_peer, local_link, local_cert, auth) = {
                    let st = shared.lock().unwrap();
                    (
                        PeerIdentity::from_seed(peer_seed_from_id(&st.id)),
                        st.validator_link.clone(),
                        QuicPeerCert {
                            cert_der: st.cert.cert_der.clone(),
                            key_der: st.cert.key_der.clone_key(),
                            cert_hash: st.cert.cert_hash,
                        },
                        st.registry.authorized_validators().clone(),
                    )
                };
                if let Ok(c) = ep.connect(sock, "localhost") {
                    if let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(2), c).await {
                        if let Ok((mut send, mut recv)) = conn.open_bi().await {
                            if quic_client_handshake(
                                &conn,
                                &mut send,
                                &mut recv,
                                &local_peer,
                                &local_link,
                                &local_cert,
                                active_epoch,
                                &auth,
                                Duration::from_secs(2),
                            )
                            .await
                            .is_ok()
                                && quic_send_envelope(&mut send, &env).await.is_ok()
                            {
                                let _ = send.finish();
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(300),
                                    send.stopped(),
                                )
                                .await;
                                sent += 1;
                                let _ = vid;
                            }
                        }
                    }
                }
            }
            ok_resp(serde_json::json!({"sent_to": sent}))
        }
        CtlCmd::SyncFrom { addr } => {
            let Ok(sock) = addr.parse::<SocketAddr>() else {
                return err_resp("invalid socket addr");
            };
            let (local_peer, local_link, local_cert, epoch_id, auth) = {
                let st = shared.lock().unwrap();
                (
                    PeerIdentity::from_seed(peer_seed_from_id(&st.id)),
                    st.validator_link.clone(),
                    QuicPeerCert {
                        cert_der: st.cert.cert_der.clone(),
                        key_der: st.cert.key_der.clone_key(),
                        cert_hash: st.cert.cert_hash,
                    },
                    st.epoch_id,
                    st.registry.authorized_validators().clone(),
                )
            };
            let conn = match ep.connect(sock, "localhost") {
                Ok(c) => match tokio::time::timeout(Duration::from_secs(2), c).await {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(e)) => return err_resp(e.to_string()),
                    Err(_) => return err_resp("sync connect timeout"),
                },
                Err(e) => return err_resp(e.to_string()),
            };
            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                return err_resp("sync open_bi failed");
            };
            let Ok((rpid, rlink)) = quic_client_handshake(
                &conn,
                &mut send,
                &mut recv,
                &local_peer,
                &local_link,
                &local_cert,
                epoch_id,
                &auth,
                Duration::from_secs(2),
            )
            .await
            else {
                return err_resp("sync handshake failed");
            };
            let _ = shared.lock().unwrap().registry.register_authenticated(&rlink);
            let req_env = SignedEnvelope::sign(
                &local_peer,
                epoch_id,
                now_ms(),
                now_ms() / 1000,
                NetworkMessageKind::Proposal,
                b"__SYNC_REQ__".to_vec(),
            )
            .unwrap();
            if quic_send_envelope(&mut send, &req_env).await.is_err() {
                return err_resp("sync req send failed");
            }
            let _ = send.finish();

            let mut recovered = 0usize;
            while let Ok(env) = tokio::time::timeout(
                Duration::from_millis(800),
                quic_recv_envelope(&mut recv, epoch_id),
            )
            .await
            {
                match env {
                    Ok(e) => {
                        if let Ok(true) =
                            handle_inbound_envelope(shared, rpid, &rlink.payload.validator_id, e)
                        {
                            recovered += 1;
                        }
                    }
                    Err(_) => break,
                }
            }
            ok_resp(serde_json::json!({"recovered": recovered}))
        }
    }
}

#[tokio::main]
async fn main() {
    let id = parse_arg("--id", "V1");
    let val_seed: u8 = parse_arg("--val-seed", "11").parse().expect("val-seed");
    let peer_seed: u8 = parse_arg("--peer-seed", "201").parse().expect("peer-seed");
    let epoch_id: u64 = parse_arg("--epoch", "0").parse().expect("epoch");
    let quic_addr: SocketAddr = parse_arg("--addr", "127.0.0.1:19301")
        .parse()
        .expect("quic addr");
    let ctl_addr: SocketAddr = parse_arg("--ctl-addr", "127.0.0.1:19401")
        .parse()
        .expect("ctl addr");
    let db_path = PathBuf::from(parse_arg("--db", &format!("peer_{id}.db")));

    let authorized = committee_authorized();
    let (vsk, vpk) = keypair_from_seed([val_seed; 32]);
    let peer_identity = PeerIdentity::from_seed([peer_seed; 32]);
    let peer_id = peer_identity.peer_id;
    let validator_link = ValidatorLink::create(id.clone(), &vsk, vpk, &peer_identity, epoch_id)
        .expect("create ValidatorLink");
    let cert = QuicPeerCert::generate_self_signed("localhost").expect("self-signed cert");
    let allowed_certs = AllowedCertSet::new([cert.cert_hash]);

    let (store, snap) =
        PeerStore::open_or_init(&db_path, epoch_id, authorized.clone()).expect("open PeerStore");
    let config_version = snap.config_version;
    let registry = PeerRegistry::new(epoch_id, authorized, 16);
    let gossip = GossipEngine::new(
        peer_id,
        epoch_id,
        &ResourceLimits::default(),
        PropagationPolicy::default(),
    );

    let ep = bind_quic_endpoint(quic_addr, &cert, &allowed_certs).expect("bind QUIC endpoint");
    let shared: SharedNode = Arc::new(Mutex::new(NodeState {
        id: id.clone(),
        epoch_id,
        peer_id,
        peer_identity,
        validator_link,
        cert,
        allowed_certs,
        store,
        config_version,
        registry,
        gossip,
        delivered_ids: Vec::new(),
        delivered_envelopes: BTreeMap::new(),
        active_conns: BTreeMap::new(),
        reachable: None,
        peer_by_vid: BTreeMap::new(),
        addr_by_vid: BTreeMap::new(),
    }));

    tokio::spawn(run_quic_accept_loop(ep.clone(), shared.clone()));

    let ctl_listener = TcpListener::bind(ctl_addr).await.expect("bind ctl addr");
    println!("[{id}] QUIC listening on {quic_addr}, ctl on {ctl_addr}");

    loop {
        let Ok((stream, _)) = ctl_listener.accept().await else {
            continue;
        };
        let ep_c = ep.clone();
        let sh_c = shared.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<CtlCmd>(&line) {
                    Ok(cmd) => process_ctl(cmd, &ep_c, &sh_c).await,
                    Err(e) => err_resp(format!("bad cmd: {e}")),
                };
                let out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".into());
                if writer.write_all(format!("{out}\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}
