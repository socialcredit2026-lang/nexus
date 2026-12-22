//! Standalone OS process running a live Threshold BLS12-381 Beacon validator
//! over QUIC + mTLS 1.3 (`NEXUS v0.21`).
//!
//! Each process owns:
//!   - Its own SQLite DB (`--db`) persisting anti-replay signing locks
//!     `(epoch, committee, session, round) -> message_hash` BEFORE signing,
//!     plus finalized `BlsSignatureCertificate`s
//!   - Its own BLS12-381 secret share derived via dealerless Feldman DKG
//!   - Its own self-signed mTLS 1.3 cert pinned in `AllowedCertSet`
//!   - Its own QUIC endpoint (`--quic-addr`) exchanging typed `BlsWireMessage`s
//!   - ZERO shared memory and ZERO trusted combiner

use threshold_bls::bls12_381::{G2Projective, Scalar};
use crypto::Digest;
use networking::{
    bind_quic_endpoint, AllowedCertSet, QuicPeerCert, FRAME_HEADER_LEN, MAX_FRAME_BYTES,
};
use quinn::{Endpoint, RecvStream};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage::SqliteStore;
use threshold_bls::{
    aggregate_group_public_keys, combine_context_certificate, feldman_deal_participant,
    scalar_from_seed, sign_context_partial, verify_bls_certificate, verify_context_partial,
    BeaconContext, BlsSignatureCertificate, BlsWireMessage, GroupPublicKeys,
};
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

/// Deterministically initialize the 4-party dealerless Feldman DKG key material
/// for `(epoch, committee_hash, dkg_seed)`. Every node derives the exact same
/// `group_pk` and `PK_j`, and extracts ONLY its own `secret_share`.
fn init_feldman_dkg(
    epoch: u64,
    committee_hash: Digest,
    dkg_seed: u8,
    my_index: u64,
) -> (GroupPublicKeys, Scalar) {
    let indices = [1u64, 2, 3, 4];
    let threshold = 3usize;
    let mut commits = Vec::new();
    let mut my_share = Scalar::from(0u64);
    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..threshold)
            .map(|k| scalar_from_seed(&[dkg_seed; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, shares) = feldman_deal_participant(epoch, committee_hash, dealer, &coeffs, 4);
        my_share += shares[&my_index];
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let group =
        aggregate_group_public_keys(epoch, committee_hash, threshold, &indices, &commits, &qual)
            .expect("valid Feldman DKG");
    (group, my_share)
}

async fn send_wire(ep: &Endpoint, addr: SocketAddr, msg: &BlsWireMessage) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = payload.len() as u32;
    let conn = tokio::time::timeout(
        Duration::from_millis(900),
        ep.connect(addr, "localhost").map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;
    let mut s = conn.open_uni().await.map_err(|e| e.to_string())?;
    s.write_all(&len.to_be_bytes()).await.map_err(|e| e.to_string())?;
    s.write_all(&payload).await.map_err(|e| e.to_string())?;
    let _ = s.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), s.stopped()).await;
    Ok(())
}

async fn recv_wire(r: &mut RecvStream) -> Result<BlsWireMessage, String> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    r.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err("invalid frame len".into());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

struct BlsNodeState {
    id: String,
    index: u64,
    epoch_id: u64,
    committee_hash: Digest,
    dkg_session_id: Digest,
    group: GroupPublicKeys,
    secret_share: Scalar,
    cert: QuicPeerCert,
    allowed_certs: AllowedCertSet,
    store: SqliteStore,
    peers: BTreeMap<String, SocketAddr>,
    reachable: Option<BTreeSet<String>>,
    /// Durable anti-replay signing locks: `slot_key -> message_hash_hex`.
    sign_locks: BTreeMap<String, String>,
    /// Verified partial signatures collected per `slot_key`.
    partials: BTreeMap<String, BTreeMap<u64, G2Projective>>,
    /// Finalized certificates persisted per `slot_key`.
    certs: BTreeMap<String, BlsSignatureCertificate>,
    crash_after_sign_lock: bool,
}

impl BlsNodeState {
    fn persist_locks(&self) -> Result<(), String> {
        self.store
            .save_consensus_meta("bls_sign_locks", &self.sign_locks)
            .map_err(|e| e.to_string())
    }

    fn persist_certs(&self) -> Result<(), String> {
        self.store
            .save_consensus_meta("bls_finalized_certs", &self.certs)
            .map_err(|e| e.to_string())
    }

    fn check_context(&self, ctx: &BeaconContext) -> Result<(), String> {
        if ctx.epoch_id != self.epoch_id
            || ctx.committee_hash != self.committee_hash
            || ctx.dkg_session_id != self.dkg_session_id
        {
            return Err("context mismatch (cross-epoch / cross-committee / cross-session)".into());
        }
        Ok(())
    }

    fn sign_local(&mut self, ctx: BeaconContext) -> Result<Vec<BlsWireMessage>, String> {
        self.check_context(&ctx)?;
        let slot = ctx.slot_key();
        let mh_hex = hex_encode(&ctx.message_hash);

        if let Some(existing) = self.sign_locks.get(&slot) {
            if *existing != mh_hex {
                return Err(format!(
                    "anti-replay violation: slot already locked to {existing} != {mh_hex}"
                ));
            }
            // Idempotent replay of exact same (context): return no new conflicting signature.
            return Ok(vec![]);
        }

        // Persist lock atomically BEFORE producing the partial signature!
        self.sign_locks.insert(slot, mh_hex);
        self.persist_locks()?;

        if self.crash_after_sign_lock {
            std::process::exit(137);
        }

        let sig_bytes =
            sign_context_partial(&ctx, self.secret_share).map_err(|e| e.to_string())?;
        let mut out = vec![BlsWireMessage::PartialBlsSignature {
            context: ctx.clone(),
            share_index: self.index,
            sig_bytes: sig_bytes.clone(),
        }];
        out.extend(self.on_partial_share(ctx, self.index, sig_bytes)?);
        Ok(out)
    }

    fn on_partial_share(
        &mut self,
        ctx: BeaconContext,
        share_index: u64,
        sig_bytes: Vec<u8>,
    ) -> Result<Vec<BlsWireMessage>, String> {
        self.check_context(&ctx)?;
        let pk_j = self
            .group
            .pk_shares
            .get(&share_index)
            .ok_or_else(|| format!("unknown signer index {share_index}"))?;
        let sig_pt = verify_context_partial(pk_j, &ctx, &sig_bytes)
            .map_err(|e| format!("invalid partial signature from {share_index}: {e}"))?;

        let slot = ctx.slot_key();
        let pool = self.partials.entry(slot.clone()).or_default();
        if pool.contains_key(&share_index) {
            return Err(format!("duplicate partial share from index {share_index}"));
        }
        pool.insert(share_index, sig_pt);

        if pool.len() < self.group.threshold || self.certs.contains_key(&slot) {
            return Ok(vec![]);
        }

        let cert = combine_context_certificate(&self.group, &ctx, pool)
            .map_err(|e| format!("threshold combine failed: {e}"))?;
        let newly = self.on_certificate(cert.clone())?;
        if newly {
            Ok(vec![BlsWireMessage::BlsSignatureCertificate { cert }])
        } else {
            Ok(vec![])
        }
    }

    fn on_certificate(&mut self, cert: BlsSignatureCertificate) -> Result<bool, String> {
        verify_bls_certificate(
            &cert,
            &self.group.group_pk,
            self.epoch_id,
            &self.committee_hash,
            &self.dkg_session_id,
            self.group.threshold,
        )
        .map_err(|e| format!("invalid BlsSignatureCertificate: {e}"))?;

        let slot = cert.context.slot_key();
        if let Some(existing) = self.certs.get(&slot) {
            if existing.beacon_output == cert.beacon_output {
                return Ok(false); // idempotent
            }
            return Err("conflicting BlsSignatureCertificate rejected".into());
        }
        self.certs.insert(slot, cert);
        self.persist_certs()?;
        Ok(true)
    }
}

type SharedBls = Arc<Mutex<BlsNodeState>>;

async fn broadcast(ep: Endpoint, sh: SharedBls, msgs: Vec<BlsWireMessage>) {
    for msg in msgs {
        let targets: Vec<SocketAddr> = {
            let st = sh.lock().unwrap();
            st.peers
                .iter()
                .filter(|(vid, _)| st.reachable.as_ref().map(|r| r.contains(*vid)).unwrap_or(true))
                .map(|(_, a)| *a)
                .collect()
        };
        for addr in targets {
            let ep_c = ep.clone();
            let m = msg.clone();
            tokio::spawn(async move {
                let _ = send_wire(&ep_c, addr, &m).await;
            });
        }
    }
}

async fn run_accept(ep: Endpoint, sh: SharedBls) {
    while let Some(inc) = ep.accept().await {
        let ep_c = ep.clone();
        let sh_c = sh.clone();
        tokio::spawn(async move {
            let Ok(conn) = inc.await else { return };
            while let Ok(mut uni_r) = conn.accept_uni().await {
                let Ok(msg) = recv_wire(&mut uni_r).await else { continue };
                let out = {
                    let mut st = sh_c.lock().unwrap();
                    let res = match msg {
                        BlsWireMessage::BlsSessionInit { .. } => Ok(vec![]),
                        BlsWireMessage::PartialBlsSignature {
                            context,
                            share_index,
                            sig_bytes,
                        } => st.on_partial_share(context, share_index, sig_bytes),
                        BlsWireMessage::BlsSignatureCertificate { cert } => {
                            st.on_certificate(cert).map(|_| vec![])
                        }
                        BlsWireMessage::PartialBlsSignatureResponse { .. }
                        | BlsWireMessage::BlsSessionStatus { .. } => Ok(vec![]),
                    };
                    res.unwrap_or_default()
                };
                if !out.is_empty() {
                    broadcast(ep_c.clone(), sh_c.clone(), out).await;
                }
            }
        });
    }
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum CtlCmd {
    Status,
    Allow { cert_hash_hex: String },
    SetPeers { peers: BTreeMap<String, String> },
    SetReachable { vids: Option<Vec<String>> },
    SetCrashAfterSignLock { enabled: bool },
    Sign { context: BeaconContext },
    InjectPartial {
        context: BeaconContext,
        share_index: u64,
        sig_bytes: Vec<u8>,
    },
    InjectCert { cert: BlsSignatureCertificate },
}

#[derive(Serialize)]
struct CtlResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

fn ok_j(data: serde_json::Value) -> CtlResp {
    CtlResp { ok: true, error: None, data: Some(data) }
}
fn err_j(e: impl Into<String>) -> CtlResp {
    CtlResp { ok: false, error: Some(e.into()), data: None }
}

async fn handle_ctl(cmd: CtlCmd, ep: &Endpoint, sh: &SharedBls) -> CtlResp {
    match cmd {
        CtlCmd::Status => {
            let st = sh.lock().unwrap();
            let cert_outputs: BTreeMap<String, String> = st
                .certs
                .iter()
                .map(|(k, v)| (k.clone(), hex_encode(&v.beacon_output)))
                .collect();
            let cert_sigs: BTreeMap<String, String> = st
                .certs
                .iter()
                .map(|(k, v)| (k.clone(), hex_encode(&v.signature_bytes)))
                .collect();
            ok_j(serde_json::json!({
                "id": st.id,
                "index": st.index,
                "epoch_id": st.epoch_id,
                "cert_hash_hex": hex_encode(&st.cert.cert_hash),
                "locks": st.sign_locks,
                "cert_outputs": cert_outputs,
                "cert_sigs": cert_sigs,
            }))
        }
        CtlCmd::Allow { cert_hash_hex } => match hex_decode_32(&cert_hash_hex) {
            Ok(h) => { sh.lock().unwrap().allowed_certs.allow(h); ok_j(serde_json::json!({"ok": true})) }
            Err(e) => err_j(e),
        },
        CtlCmd::SetPeers { peers } => {
            let mut st = sh.lock().unwrap();
            st.peers.clear();
            for (k, v) in peers {
                if let Ok(sock) = v.parse::<SocketAddr>() {
                    st.peers.insert(k, sock);
                }
            }
            ok_j(serde_json::json!({"peers": st.peers.len()}))
        }
        CtlCmd::SetReachable { vids } => {
            sh.lock().unwrap().reachable = vids.map(|v| v.into_iter().collect());
            ok_j(serde_json::json!({"ok": true}))
        }
        CtlCmd::SetCrashAfterSignLock { enabled } => {
            sh.lock().unwrap().crash_after_sign_lock = enabled;
            ok_j(serde_json::json!({"ok": true}))
        }
        CtlCmd::Sign { context } => {
            let res = sh.lock().unwrap().sign_local(context);
            match res {
                Ok(out) => {
                    let emitted = !out.is_empty();
                    broadcast(ep.clone(), sh.clone(), out).await;
                    ok_j(serde_json::json!({"emitted": emitted}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::InjectPartial { context, share_index, sig_bytes } => {
            let res = sh.lock().unwrap().on_partial_share(context, share_index, sig_bytes);
            match res {
                Ok(out) => {
                    broadcast(ep.clone(), sh.clone(), out).await;
                    ok_j(serde_json::json!({"accepted": true}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::InjectCert { cert } => {
            let res = sh.lock().unwrap().on_certificate(cert);
            match res {
                Ok(newly) => ok_j(serde_json::json!({"newly_applied": newly})),
                Err(e) => err_j(e),
            }
        }
    }
}

#[tokio::main]
async fn main() {
    let id = parse_arg("--id", "V1");
    let index: u64 = parse_arg("--index", "1").parse().expect("index");
    let epoch_id: u64 = parse_arg("--epoch", "1").parse().expect("epoch");
    let dkg_seed: u8 = parse_arg("--dkg-seed", "42").parse().expect("dkg-seed");
    eprintln!(
        "[SECURITY WARNING SEC-08] bls_node is running with deterministic --dkg-seed={dkg_seed} (TEST HARNESS ONLY — NOT safe for production dealerless deployment)"
    );
    let ch_hex = parse_arg("--committee-hash", &"11".repeat(32));
    let sid_hex = parse_arg("--session-id", &"aa".repeat(32));
    let committee_hash = hex_decode_32(&ch_hex).expect("committee-hash");
    let dkg_session_id = hex_decode_32(&sid_hex).expect("session-id");
    let quic_addr: SocketAddr = parse_arg("--quic-addr", "127.0.0.1:22101").parse().unwrap();
    let ctl_addr: SocketAddr = parse_arg("--ctl-addr", "127.0.0.1:22201").parse().unwrap();
    let db_path = PathBuf::from(parse_arg("--db", &format!("bls_{id}.db")));

    let (group, secret_share) = init_feldman_dkg(epoch_id, committee_hash, dkg_seed, index);
    let store = SqliteStore::open(&db_path).expect("db");
    let sign_locks: BTreeMap<String, String> = store
        .load_consensus_meta("bls_sign_locks")
        .ok()
        .flatten()
        .unwrap_or_default();
    let certs: BTreeMap<String, BlsSignatureCertificate> = store
        .load_consensus_meta("bls_finalized_certs")
        .ok()
        .flatten()
        .unwrap_or_default();

    let cert = QuicPeerCert::generate_self_signed("localhost").expect("cert");
    let allowed = AllowedCertSet::new([cert.cert_hash]);
    let ep = bind_quic_endpoint(quic_addr, &cert, &allowed).expect("bind QUIC");

    let sh: SharedBls = Arc::new(Mutex::new(BlsNodeState {
        id,
        index,
        epoch_id,
        committee_hash,
        dkg_session_id,
        group,
        secret_share,
        cert,
        allowed_certs: allowed,
        store,
        peers: BTreeMap::new(),
        reachable: None,
        sign_locks,
        partials: BTreeMap::new(),
        certs,
        crash_after_sign_lock: false,
    }));

    tokio::spawn(run_accept(ep.clone(), sh.clone()));
    let listener = TcpListener::bind(ctl_addr).await.expect("bind ctl");
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let ep_c = ep.clone();
        let sh_c = sh.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<CtlCmd>(&line) {
                    Ok(cmd) => handle_ctl(cmd, &ep_c, &sh_c).await,
                    Err(e) => err_j(e.to_string()),
                };
                let out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".into());
                if w.write_all(format!("{out}\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}
