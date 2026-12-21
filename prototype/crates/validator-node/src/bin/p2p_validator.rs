//! Standalone OS process running a full `P2pConsensusEngine` over QUIC + mTLS 1.3 (`NEXUS v0.9`).
//!
//! Each process owns:
//! - Its own SQLite consensus database (`--db`)
//! - Its own SQLite `PeerStore` database (`--peer-db`)
//! - Its own Ed25519 consensus key, transport `PeerIdentity`, and self-signed TLS 1.3 cert
//! - Its own local `vote_pool`, `timeout_pool`, `locks`, `current_round`, `highest_qc`
//! - Its own QUIC + mTLS 1.3 endpoint (`--quic-addr`)
//!
//! The loopback control socket (`--ctl-addr`) strictly triggers local actions / reads status
//! and NEVER forms QCs, TCs, or decides commits.

use crypto::{keypair_from_seed, PublicKeyBytes};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use networking::{
    bind_quic_endpoint, quic_client_handshake, quic_recv_envelope, quic_send_envelope,
    quic_server_handshake, remote_cert_hash, AllowedCertSet, NetworkMessageKind, PeerId,
    PeerIdentity, PeerRegistry, PeerStore, QuicPeerCert, SignedEnvelope, ValidatorLink,
};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use storage::SqliteStore;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use validator_node::p2p_consensus::{P2pConsensusEngine, P2pConsensusMessage};
use certificates::ValidatorNode;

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

fn msg_kind(msg: &P2pConsensusMessage) -> NetworkMessageKind {
    match msg {
        P2pConsensusMessage::Proposal { .. } => NetworkMessageKind::Proposal,
        P2pConsensusMessage::Vote { .. } => NetworkMessageKind::Vote,
        P2pConsensusMessage::Commit { .. } => NetworkMessageKind::QuorumCertificate,
        P2pConsensusMessage::Timeout { .. } => NetworkMessageKind::Timeout,
        P2pConsensusMessage::ViewChange { .. } => NetworkMessageKind::TimeoutCertificate,
        P2pConsensusMessage::EpochTransitionProposal { .. } => {
            NetworkMessageKind::EpochTransitionProposal
        }
        P2pConsensusMessage::EpochTransitionVote { .. } => NetworkMessageKind::EpochTransitionVote,
        P2pConsensusMessage::EpochTransitionCommit { .. } => {
            NetworkMessageKind::EpochTransitionCommit
        }
        P2pConsensusMessage::EpochSyncRequest { .. } => NetworkMessageKind::EpochSyncRequest,
        P2pConsensusMessage::EpochSyncResponse { .. } => NetworkMessageKind::EpochSyncResponse,
    }
}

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

fn genesis_wallets() -> BTreeMap<String, ObjectState> {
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct Runtime {
    id: String,
    peer_seed: [u8; 32],
    validator_link: ValidatorLink,
    cert: QuicPeerCert,
    allowed_certs: AllowedCertSet,
    _peer_store: PeerStore,
    registry: PeerRegistry,
    engine: P2pConsensusEngine,
    peers: BTreeMap<String, SocketAddr>,
    reachable: Option<BTreeSet<String>>,
    active_conns: BTreeMap<PeerId, (Connection, [u8; 32])>,
    env_nonce: u64,
}

type SharedRt = Arc<Mutex<Runtime>>;

async fn broadcast_messages(ep: Endpoint, shared: SharedRt, msgs: Vec<P2pConsensusMessage>) {
    for msg in msgs {
        let (targets, peer_seed, local_link, local_cert, epoch_id, auth, env) = {
            let mut rt = shared.lock().unwrap();
            let peer_seed = rt.peer_seed;
            let local_peer = PeerIdentity::from_seed(peer_seed);
            rt.env_nonce += 1;
            let nonce = rt.env_nonce;
            let payload = match serde_json::to_vec(&msg) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let Ok(env) = SignedEnvelope::sign(
                &local_peer,
                rt.engine.epoch_id,
                nonce,
                now_secs(),
                msg_kind(&msg),
                payload,
            ) else {
                continue;
            };
            let targets: Vec<SocketAddr> = rt
                .peers
                .iter()
                .filter(|(vid, _)| {
                    rt.reachable
                        .as_ref()
                        .map(|r| r.contains(*vid))
                        .unwrap_or(true)
                })
                .map(|(_, addr)| *addr)
                .collect();
            (
                targets,
                peer_seed,
                rt.validator_link.clone(),
                QuicPeerCert {
                    cert_der: rt.cert.cert_der.clone(),
                    key_der: rt.cert.key_der.clone_key(),
                    cert_hash: rt.cert.cert_hash,
                },
                rt.engine.epoch_id,
                rt.registry.authorized_validators().clone(),
                env,
            )
        };

        for sock in targets {
            let ep_c = ep.clone();
            let link_c = local_link.clone();
            let cert_c = QuicPeerCert {
                cert_der: local_cert.cert_der.clone(),
                key_der: local_cert.key_der.clone_key(),
                cert_hash: local_cert.cert_hash,
            };
            let auth_c = auth.clone();
            let env_c = env.clone();
            tokio::spawn(async move {
                let local_peer = PeerIdentity::from_seed(peer_seed);
                if let Ok(c) = ep_c.connect(sock, "localhost") {
                    if let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_millis(900), c).await {
                        if let Ok((mut s, mut r)) = conn.open_bi().await {
                            if quic_client_handshake(
                                &conn,
                                &mut s,
                                &mut r,
                                &local_peer,
                                &link_c,
                                &cert_c,
                                epoch_id,
                                &auth_c,
                                Duration::from_secs(2),
                            )
                            .await
                            .is_ok()
                                && quic_send_envelope(&mut s, &env_c).await.is_ok()
                            {
                                let _ = s.finish();
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(250),
                                    s.stopped(),
                                )
                                .await;
                            }
                        }
                    }
                }
            });
        }
    }
}

async fn run_accept_loop(ep: Endpoint, shared: SharedRt) {
    while let Some(incoming) = ep.accept().await {
        let ep_c = ep.clone();
        let sh = shared.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else {
                return;
            };
            let Ok((mut s, mut r)) = conn.accept_bi().await else {
                return;
            };
            let (peer_seed, local_link, local_cert, epoch_id, auth) = {
                let rt = sh.lock().unwrap();
                (
                    rt.peer_seed,
                    rt.validator_link.clone(),
                    QuicPeerCert {
                        cert_der: rt.cert.cert_der.clone(),
                        key_der: rt.cert.key_der.clone_key(),
                        cert_hash: rt.cert.cert_hash,
                    },
                    rt.engine.epoch_id,
                    rt.registry.authorized_validators().clone(),
                )
            };
            let local_peer = PeerIdentity::from_seed(peer_seed);
            let Ok(obs_cert) = remote_cert_hash(&conn) else {
                conn.close(1u32.into(), b"no cert");
                return;
            };
            let Ok((rpid, rlink)) = quic_server_handshake(
                &conn,
                &mut s,
                &mut r,
                &local_peer,
                &local_link,
                &local_cert,
                epoch_id,
                &auth,
                Duration::from_secs(2),
            )
            .await
            else {
                conn.close(2u32.into(), b"handshake failed");
                return;
            };
            let remote_vid = rlink.payload.validator_id.clone();
            {
                let mut rt = sh.lock().unwrap();
                if rt.registry.register_authenticated(&rlink).is_err() {
                    conn.close(3u32.into(), b"unauthorized");
                    return;
                }
                rt.active_conns.insert(rpid, (conn.clone(), obs_cert));
            }

            while let Ok(env) = quic_recv_envelope(&mut r, epoch_id).await {
                let outbound = {
                    let mut rt = sh.lock().unwrap();
                    if let Some(ref reach) = rt.reachable {
                        if !reach.contains(&remote_vid) {
                            continue;
                        }
                    }
                    let Ok(msg) =
                        serde_json::from_slice::<P2pConsensusMessage>(&env.payload.payload_bytes)
                    else {
                        continue;
                    };
                    let res = match msg {
                        P2pConsensusMessage::Proposal {
                            signed_proposal,
                            event,
                            prev_qc,
                            human_approval_sig,
                        } => rt
                            .engine
                            .on_proposal(signed_proposal, event, prev_qc, human_approval_sig),
                        P2pConsensusMessage::Vote { vote } => rt.engine.on_vote(vote),
                        P2pConsensusMessage::Commit {
                            event,
                            qc,
                            human_approval_sig,
                        } => rt
                            .engine
                            .on_commit(event, qc, human_approval_sig)
                            .map(|_| vec![]),
                        P2pConsensusMessage::Timeout { timeout_vote } => {
                            rt.engine.on_timeout(timeout_vote)
                        }
                        P2pConsensusMessage::ViewChange { tc } => {
                            rt.engine.on_view_change(&tc).map(|_| vec![])
                        }
                        P2pConsensusMessage::EpochTransitionProposal { .. }
                        | P2pConsensusMessage::EpochTransitionVote { .. }
                        | P2pConsensusMessage::EpochTransitionCommit { .. }
                        | P2pConsensusMessage::EpochSyncRequest { .. }
                        | P2pConsensusMessage::EpochSyncResponse { .. } => Ok(vec![]),
                    };
                    res.unwrap_or_default()
                };
                if !outbound.is_empty() {
                    broadcast_messages(ep_c.clone(), sh.clone(), outbound).await;
                }
            }
            sh.lock().unwrap().active_conns.remove(&rpid);
        });
    }
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum CtlCmd {
    Status,
    Allow { cert_hash_hex: String },
    Revoke { cert_hash_hex: String },
    SetPeers { peers: BTreeMap<String, String> },
    SetReachable { vids: Option<Vec<String>> },
    Propose { nonce: u64, amount: u64 },
    Timeout,
}

#[derive(Serialize)]
struct CtlResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

fn ok_json(data: serde_json::Value) -> CtlResp {
    CtlResp {
        ok: true,
        error: None,
        data: Some(data),
    }
}

fn err_json(msg: impl Into<String>) -> CtlResp {
    CtlResp {
        ok: false,
        error: Some(msg.into()),
        data: None,
    }
}

fn sign_event(w: &ObjectState, p: &AgentPolicy, nonce: u64, amount: u64) -> SignedEvent {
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
        causal_references: w.last_event_id.into_iter().collect(),
        payload_commitment: pc,
        policy_id: p.policy_id.clone(),
        policy_commitment: plc,
        nonce,
        timestamp_hint_unix: 1_797_786_000,
    }
    .sign(&sk_a)
    .unwrap()
}

async fn handle_ctl(cmd: CtlCmd, ep: &Endpoint, shared: &SharedRt) -> CtlResp {
    match cmd {
        CtlCmd::Status => {
            let rt = shared.lock().unwrap();
            let wa = &rt.engine.wallets["wallet:agent-A"];
            let wb = &rt.engine.wallets["wallet:agent-B"];
            ok_json(serde_json::json!({
                "id": rt.id,
                "cert_hash_hex": hex_encode(&rt.cert.cert_hash),
                "epoch_id": rt.engine.epoch_id,
                "current_round": rt.engine.current_round,
                "src_balance": wa.balance_minor,
                "dst_balance": wb.balance_minor,
                "version": wa.version,
                "has_highest_qc": rt.engine.highest_qc.is_some(),
                "locks": rt.engine.node.export_locks().len(),
            }))
        }
        CtlCmd::Allow { cert_hash_hex } => match hex_decode_32(&cert_hash_hex) {
            Ok(h) => {
                shared.lock().unwrap().allowed_certs.allow(h);
                ok_json(serde_json::json!({"allowed": true}))
            }
            Err(e) => err_json(e),
        },
        CtlCmd::Revoke { cert_hash_hex } => match hex_decode_32(&cert_hash_hex) {
            Ok(h) => {
                let mut rt = shared.lock().unwrap();
                rt.allowed_certs.revoke(&h);
                let mut closed = Vec::new();
                for (pid, (conn, ch)) in &rt.active_conns {
                    if *ch == h {
                        conn.close(9u32.into(), b"revoked");
                        closed.push(*pid);
                    }
                }
                for pid in closed {
                    rt.active_conns.remove(&pid);
                    rt.registry.mark_disconnected(&pid);
                }
                ok_json(serde_json::json!({"revoked": true}))
            }
            Err(e) => err_json(e),
        },
        CtlCmd::SetPeers { peers } => {
            let mut rt = shared.lock().unwrap();
            rt.peers.clear();
            for (vid, addr) in peers {
                if let Ok(sock) = addr.parse::<SocketAddr>() {
                    rt.peers.insert(vid, sock);
                }
            }
            ok_json(serde_json::json!({"peers": rt.peers.len()}))
        }
        CtlCmd::SetReachable { vids } => {
            shared.lock().unwrap().reachable = vids.map(|v| v.into_iter().collect());
            ok_json(serde_json::json!({"updated": true}))
        }
        CtlCmd::Propose { nonce, amount } => {
            let res = {
                let mut rt = shared.lock().unwrap();
                let ev = sign_event(&rt.engine.wallets["wallet:agent-A"], &rt.engine.policy, nonce, amount);
                let prev_qc = rt.engine.highest_qc.clone();
                rt.engine.propose_local(ev, prev_qc, None)
            };
            match res {
                Ok(outbound) => {
                    broadcast_messages(ep.clone(), shared.clone(), outbound).await;
                    ok_json(serde_json::json!({"proposed": true}))
                }
                Err(e) => err_json(e),
            }
        }
        CtlCmd::Timeout => {
            let res = shared.lock().unwrap().engine.send_timeout_local();
            match res {
                Ok(outbound) => {
                    let round = shared.lock().unwrap().engine.current_round;
                    broadcast_messages(ep.clone(), shared.clone(), outbound).await;
                    ok_json(serde_json::json!({"timed_out": true, "current_round": round}))
                }
                Err(e) => err_json(e),
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let id = parse_arg("--id", "V1");
    let val_seed: u8 = parse_arg("--val-seed", "11").parse().expect("val-seed");
    let peer_seed_b: u8 = parse_arg("--peer-seed", "201").parse().expect("peer-seed");
    let epoch_id: u64 = parse_arg("--epoch", "0").parse().expect("epoch");
    let quic_addr: SocketAddr = parse_arg("--quic-addr", "127.0.0.1:19601")
        .parse()
        .expect("quic-addr");
    let ctl_addr: SocketAddr = parse_arg("--ctl-addr", "127.0.0.1:19701")
        .parse()
        .expect("ctl-addr");
    let db_path = PathBuf::from(parse_arg("--db", &format!("p2p_val_{id}.db")));
    let peer_db_path = PathBuf::from(parse_arg("--peer-db", &format!("p2p_peer_{id}.db")));

    let (keys, ids) = committee();
    let (vsk, vpk) = keypair_from_seed([val_seed; 32]);
    let peer_seed = [peer_seed_b; 32];
    let peer_identity = PeerIdentity::from_seed(peer_seed);
    let validator_link =
        ValidatorLink::create(id.clone(), &vsk, vpk, &peer_identity, epoch_id).expect("link");
    let cert = QuicPeerCert::generate_self_signed("localhost").expect("cert");
    let allowed_certs = AllowedCertSet::new([cert.cert_hash]);
    let (peer_store, _) =
        PeerStore::open_or_init(&peer_db_path, epoch_id, keys.clone()).expect("peer store");
    let registry = PeerRegistry::new(epoch_id, keys.clone(), 16);

    let store = SqliteStore::open(&db_path).expect("consensus db");
    store.verify_integrity().expect("integrity check");
    let mut wallets = genesis_wallets();
    for (oid, obj) in wallets.iter_mut() {
        match store.load_object(oid).expect("load obj") {
            Some(existing) => *obj = existing,
            None => store.save_object(obj).expect("save genesis"),
        }
    }
    let mut node = ValidatorNode::new(id.clone(), [val_seed; 32]);
    node.load_locks(store.load_validator_locks(&id).expect("load locks"));
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);
    let engine = P2pConsensusEngine::new(
        node,
        store,
        wallets,
        make_policy(),
        keys,
        ids,
        approver_pk,
        epoch_id,
    );

    let ep = bind_quic_endpoint(quic_addr, &cert, &allowed_certs).expect("bind QUIC");
    let shared: SharedRt = Arc::new(Mutex::new(Runtime {
        id: id.clone(),
        peer_seed,
        validator_link,
        cert,
        allowed_certs,
        _peer_store: peer_store,
        registry,
        engine,
        peers: BTreeMap::new(),
        reachable: None,
        active_conns: BTreeMap::new(),
        env_nonce: 0,
    }));

    tokio::spawn(run_accept_loop(ep.clone(), shared.clone()));

    let listener = TcpListener::bind(ctl_addr).await.expect("bind ctl");
    println!("[{id}] p2p_validator QUIC={quic_addr} ctl={ctl_addr}");

    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let ep_c = ep.clone();
        let sh_c = shared.clone();
        tokio::spawn(async move {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<CtlCmd>(&line) {
                    Ok(cmd) => handle_ctl(cmd, &ep_c, &sh_c).await,
                    Err(e) => err_json(e.to_string()),
                };
                let out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".into());
                if writer.write_all(format!("{out}\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}
