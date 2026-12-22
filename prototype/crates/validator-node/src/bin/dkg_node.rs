//! Standalone OS process running a dealerless DKG & `QUAL` certification node
//! over QUIC + mTLS 1.3 (`NEXUS v0.19`).
//!
//! Each process owns:
//!   - Its own SQLite DB (`--db`) persisting durable `QUAL` vote locks and certificates
//!   - Its own Ed25519 signing key (`--val-seed`) and mTLS 1.3 cert
//!   - Its own QUIC endpoint (`--quic-addr`) broadcasting & receiving canonical DKG messages
//!   - ZERO shared memory and ZERO central coordinator

use admission::{
    derive_dkg_qual_result, verify_dkg_qual_certificate, DkgCommitment, DkgComplaint,
    DkgQualCertificate, DkgQualVote, DkgSessionResult,
};
use canonical_encoding::encode_canonical;
use certificates::committee_hash;
use crypto::{keypair_from_seed, verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use networking::{
    bind_quic_endpoint, AllowedCertSet, QuicPeerCert, FRAME_HEADER_LEN, MAX_FRAME_BYTES,
};
use quinn::{Connection, Endpoint, RecvStream};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage::SqliteStore;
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

fn committee() -> BTreeMap<String, PublicKeyBytes> {
    let mut map = BTreeMap::new();
    for (i, s) in [11u8, 12, 13, 14].iter().enumerate() {
        map.insert(format!("V{}", i + 1), keypair_from_seed([*s; 32]).1);
    }
    map
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum DkgWireMsg {
    Commitment { commit: DkgCommitment },
    Complaint { complaint: DkgComplaint },
    QualVote { vote: DkgQualVote },
    QualCert { cert: DkgQualCertificate },
}

async fn send_wire(ep: &Endpoint, addr: SocketAddr, msg: &DkgWireMsg) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = payload.len() as u32;
    let conn = tokio::time::timeout(
        Duration::from_millis(900),
        ep.connect(addr, "localhost").map_err(|e| e.to_string())?,
    )
    .await
    .map_err(|_| "connect timeout".to_string())?
    .map_err(|e| e.to_string())?;
    send_on_conn(&conn, len, &payload).await
}

async fn send_on_conn(conn: &Connection, len: u32, payload: &[u8]) -> Result<(), String> {
    let mut s = conn.open_uni().await.map_err(|e| e.to_string())?;
    s.write_all(&len.to_be_bytes()).await.map_err(|e| e.to_string())?;
    s.write_all(payload).await.map_err(|e| e.to_string())?;
    let _ = s.finish();
    let _ = tokio::time::timeout(Duration::from_millis(250), s.stopped()).await;
    Ok(())
}

async fn recv_wire(r: &mut RecvStream) -> Result<DkgWireMsg, String> {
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

struct DkgNodeState {
    id: String,
    val_seed: [u8; 32],
    epoch_id: u64,
    committee_keys: BTreeMap<String, PublicKeyBytes>,
    committee_hash: Digest,
    threshold: usize,
    cert: QuicPeerCert,
    allowed_certs: AllowedCertSet,
    store: SqliteStore,
    peers: BTreeMap<String, SocketAddr>,
    reachable: Option<BTreeSet<String>>,
    commits: BTreeMap<String, DkgCommitment>,
    complaints: BTreeMap<(String, String, u64), DkgComplaint>,
    /// Durable non-equivocation lock: `session_id_hex -> qual_hash_hex`.
    qual_vote_locks: BTreeMap<String, String>,
    /// Aggregated `DkgQualVote`s per `(session_id, qual_hash)`.
    qual_votes: BTreeMap<(Digest, Digest), BTreeMap<String, DkgQualVote>>,
    /// Finalized certificate per `session_id` (first-seen wins; never overwritten).
    finalized_certs: BTreeMap<Digest, DkgQualCertificate>,
    crash_after_vote_lock: bool,
}

impl DkgNodeState {
    fn lock_key(epoch_id: u64, session_id: &Digest) -> String {
        format!("{epoch_id}:{}", hex_encode(session_id))
    }

    fn persist_locks(&self) -> Result<(), String> {
        self.store
            .save_consensus_meta("dkg_qual_vote_locks", &self.qual_vote_locks)
            .map_err(|e| e.to_string())
    }

    fn persist_certs(&self) -> Result<(), String> {
        let map: BTreeMap<String, DkgQualCertificate> = self
            .finalized_certs
            .iter()
            .map(|(k, v)| (hex_encode(k), v.clone()))
            .collect();
        self.store
            .save_consensus_meta("dkg_finalized_certs", &map)
            .map_err(|e| e.to_string())
    }

    fn on_commit(&mut self, c: DkgCommitment) -> Result<(), String> {
        c.verify(self.epoch_id, &self.committee_hash, &self.committee_keys)
            .map_err(|e| e.to_string())?;
        self.commits
            .entry(c.payload.participant_id.clone())
            .or_insert(c);
        Ok(())
    }

    fn on_complaint(&mut self, comp: DkgComplaint) -> Result<(), String> {
        comp.verify(self.epoch_id, &self.committee_hash, &self.committee_keys)
            .map_err(|e| e.to_string())?;
        let key = (
            comp.payload.complainant_id.clone(),
            comp.payload.accused_id.clone(),
            comp.payload.share_index,
        );
        self.complaints.entry(key).or_insert(comp);
        Ok(())
    }

    fn vote_qual_local(&mut self, session_id: Digest) -> Result<Vec<DkgWireMsg>, String> {
        let commits_vec: Vec<_> = self.commits.values().cloned().collect();
        let comps_vec: Vec<_> = self.complaints.values().cloned().collect();
        let res = derive_dkg_qual_result(
            self.epoch_id,
            self.committee_hash,
            session_id,
            self.threshold,
            &self.committee_keys,
            &commits_vec,
            &comps_vec,
        )
        .map_err(|e| e.to_string())?;

        self.lock_and_sign_qual(res)
    }

    fn lock_and_sign_qual(&mut self, res: DkgSessionResult) -> Result<Vec<DkgWireMsg>, String> {
        // v0.19.1 hardening: fully verify epoch, committee_hash, qual_hash, and threshold
        // BEFORE checking or occupying `qual_vote_locks`. An invalid first-seen result
        // MUST NEVER occupy the lock or block a subsequent valid session result.
        if res.epoch_id != self.epoch_id || res.committee_hash != self.committee_hash {
            return Err("invalid QUAL result: epoch or committee_hash mismatch".into());
        }
        if res.qual_set.len() < self.threshold {
            return Err(format!(
                "invalid QUAL result: |QUAL|={} < threshold={}",
                res.qual_set.len(),
                self.threshold
            ));
        }
        let recomputed_qh =
            admission::compute_qual_hash(&res.qual_set).map_err(|e| e.to_string())?;
        if recomputed_qh != res.qual_hash {
            return Err("invalid QUAL result: qual_hash mismatch".into());
        }
        for id in &res.qual_set {
            if !self.committee_keys.contains_key(id) {
                return Err(format!("invalid QUAL result: unknown member {id}"));
            }
        }

        let lk = Self::lock_key(res.epoch_id, &res.dkg_session_id);
        let qh_hex = hex_encode(&res.qual_hash);
        if let Some(existing) = self.qual_vote_locks.get(&lk) {
            if *existing != qh_hex {
                return Err(format!(
                    "equivocation refused: already locked on qual_hash {existing} != {qh_hex}"
                ));
            }
        }
        // Durably persist lock BEFORE signing/broadcasting!
        self.qual_vote_locks.insert(lk, qh_hex);
        self.persist_locks()?;

        if self.crash_after_vote_lock {
            std::process::exit(137);
        }

        let (sk, _) = keypair_from_seed(self.val_seed);
        let vote = DkgQualVote::sign(self.id.clone(), res, &sk).map_err(|e| e.to_string())?;
        let mut out = vec![DkgWireMsg::QualVote { vote: vote.clone() }];
        out.extend(self.on_qual_vote(vote)?);
        Ok(out)
    }

    fn on_qual_vote(&mut self, vote: DkgQualVote) -> Result<Vec<DkgWireMsg>, String> {
        let r = &vote.result;
        if r.epoch_id != self.epoch_id || r.committee_hash != self.committee_hash {
            return Err("cross-epoch or cross-committee QUAL vote rejected".into());
        }
        let Some(pk) = self.committee_keys.get(&vote.validator_id) else {
            return Err(format!("unknown QUAL voter {}", vote.validator_id));
        };
        let bytes = encode_canonical(r).map_err(|e| e.to_string())?;
        let sig: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid QUAL vote sig len".to_string())?;
        verify_domain(pk, admission::dkg::DKG_QUAL_CERT_DOMAIN, &bytes, &sig)
            .map_err(|_| "invalid QUAL vote signature".to_string())?;

        // Track per-voter equivocation: ignore a second conflicting vote from the same signer
        // for the same session!
        let already_voted_other = self
            .qual_votes
            .iter()
            .any(|((sid, qh), pool)| *sid == r.dkg_session_id && *qh != r.qual_hash && pool.contains_key(&vote.validator_id));
        if already_voted_other {
            return Err(format!("conflicting QUAL vote from {} rejected", vote.validator_id));
        }

        let key = (r.dkg_session_id, r.qual_hash);
        let pool = self.qual_votes.entry(key).or_default();
        pool.entry(vote.validator_id.clone()).or_insert(vote.clone());

        if pool.len() < self.threshold {
            return Ok(vec![]);
        }

        let votes: Vec<DkgQualVote> = pool.values().take(self.threshold).cloned().collect();
        let cert = DkgQualCertificate {
            result: r.clone(),
            quorum_threshold: self.threshold,
            votes,
        };
        let newly = self.on_qual_cert(cert.clone())?;
        if newly {
            Ok(vec![DkgWireMsg::QualCert { cert }])
        } else {
            Ok(vec![])
        }
    }

    fn on_qual_cert(&mut self, cert: DkgQualCertificate) -> Result<bool, String> {
        verify_dkg_qual_certificate(
            &cert,
            self.epoch_id,
            &self.committee_hash,
            &cert.result.dkg_session_id,
            &self.committee_keys,
        )
        .map_err(|e| e.to_string())?;

        let sid = cert.result.dkg_session_id;
        if let Some(existing) = self.finalized_certs.get(&sid) {
            if existing.result.qual_hash == cert.result.qual_hash {
                return Ok(false); // idempotent replay
            }
            return Err("conflicting QUAL certificate refused (first-seen wins)".into());
        }
        self.finalized_certs.insert(sid, cert);
        self.persist_certs()?;
        Ok(true)
    }
}

type SharedDkg = Arc<Mutex<DkgNodeState>>;

async fn broadcast(ep: Endpoint, sh: SharedDkg, msgs: Vec<DkgWireMsg>) {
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

async fn run_accept(ep: Endpoint, sh: SharedDkg) {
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
                        DkgWireMsg::Commitment { commit } => st.on_commit(commit).map(|_| vec![]),
                        DkgWireMsg::Complaint { complaint } => st.on_complaint(complaint).map(|_| vec![]),
                        DkgWireMsg::QualVote { vote } => st.on_qual_vote(vote),
                        DkgWireMsg::QualCert { cert } => st.on_qual_cert(cert).map(|_| vec![]),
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
    SetCrashAfterVoteLock { enabled: bool },
    SubmitCommitment { commit: serde_json::Value },
    SubmitComplaint { complaint: Box<DkgComplaint> },
    VoteQual { session_id_hex: String },
    VoteQualExplicit { result: Box<DkgSessionResult> },
    ApplyQualVote { vote: Box<DkgQualVote> },
    ApplyQualCert { cert: Box<DkgQualCertificate> },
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

async fn handle_ctl(cmd: CtlCmd, ep: &Endpoint, sh: &SharedDkg) -> CtlResp {
    match cmd {
        CtlCmd::Status => {
            let st = sh.lock().unwrap();
            let certs: BTreeMap<String, String> = st
                .finalized_certs
                .iter()
                .map(|(k, v)| (hex_encode(k), hex_encode(&v.result.qual_hash)))
                .collect();
            ok_j(serde_json::json!({
                "id": st.id,
                "epoch_id": st.epoch_id,
                "cert_hash_hex": hex_encode(&st.cert.cert_hash),
                "commits": st.commits.len(),
                "complaints": st.complaints.len(),
                "locks": st.qual_vote_locks,
                "finalized_certs": certs,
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
        CtlCmd::SetCrashAfterVoteLock { enabled } => {
            sh.lock().unwrap().crash_after_vote_lock = enabled;
            ok_j(serde_json::json!({"ok": true}))
        }
        CtlCmd::SubmitCommitment { commit } => {
            let parsed: DkgCommitment = match serde_json::from_value(commit) {
                Ok(c) => c,
                Err(e) => return err_j(e.to_string()),
            };
            let res = sh.lock().unwrap().on_commit(parsed.clone());
            match res {
                Ok(()) => {
                    broadcast(ep.clone(), sh.clone(), vec![DkgWireMsg::Commitment { commit: parsed }]).await;
                    ok_j(serde_json::json!({"accepted": true}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::SubmitComplaint { complaint } => {
            let res = sh.lock().unwrap().on_complaint(*complaint.clone());
            match res {
                Ok(()) => {
                    broadcast(ep.clone(), sh.clone(), vec![DkgWireMsg::Complaint { complaint: *complaint }]).await;
                    ok_j(serde_json::json!({"accepted": true}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::VoteQual { session_id_hex } => match hex_decode_32(&session_id_hex) {
            Ok(sid) => {
                let res = sh.lock().unwrap().vote_qual_local(sid);
                match res {
                    Ok(out) => {
                        broadcast(ep.clone(), sh.clone(), out).await;
                        ok_j(serde_json::json!({"voted": true}))
                    }
                    Err(e) => err_j(e),
                }
            }
            Err(e) => err_j(e),
        },
        CtlCmd::VoteQualExplicit { result } => {
            let res = sh.lock().unwrap().lock_and_sign_qual(*result);
            match res {
                Ok(out) => {
                    broadcast(ep.clone(), sh.clone(), out).await;
                    ok_j(serde_json::json!({"voted": true}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::ApplyQualVote { vote } => {
            let res = sh.lock().unwrap().on_qual_vote(*vote);
            match res {
                Ok(out) => {
                    broadcast(ep.clone(), sh.clone(), out).await;
                    ok_j(serde_json::json!({"accepted": true}))
                }
                Err(e) => err_j(e),
            }
        }
        CtlCmd::ApplyQualCert { cert } => {
            let res = sh.lock().unwrap().on_qual_cert(*cert);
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
    let val_seed_b: u8 = parse_arg("--val-seed", "11").parse().expect("val-seed");
    let epoch_id: u64 = parse_arg("--epoch", "1").parse().expect("epoch");
    let quic_addr: SocketAddr = parse_arg("--quic-addr", "127.0.0.1:21101").parse().unwrap();
    let ctl_addr: SocketAddr = parse_arg("--ctl-addr", "127.0.0.1:21201").parse().unwrap();
    let db_path = PathBuf::from(parse_arg("--db", &format!("dkg_{id}.db")));

    let keys = committee();
    let ch = committee_hash(&keys).expect("committee hash");
    let store = SqliteStore::open(&db_path).expect("db");
    let locks: BTreeMap<String, String> = store
        .load_consensus_meta("dkg_qual_vote_locks")
        .ok()
        .flatten()
        .unwrap_or_default();
    let persisted_certs: BTreeMap<String, DkgQualCertificate> = store
        .load_consensus_meta("dkg_finalized_certs")
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut finalized_certs = BTreeMap::new();
    for (k, v) in persisted_certs {
        if let Ok(sid) = hex_decode_32(&k) {
            finalized_certs.insert(sid, v);
        }
    }

    let cert = QuicPeerCert::generate_self_signed("localhost").expect("cert");
    let allowed = AllowedCertSet::new([cert.cert_hash]);
    let ep = bind_quic_endpoint(quic_addr, &cert, &allowed).expect("bind QUIC");

    let sh: SharedDkg = Arc::new(Mutex::new(DkgNodeState {
        id: id.clone(),
        val_seed: [val_seed_b; 32],
        epoch_id,
        committee_keys: keys,
        committee_hash: ch,
        threshold: 3,
        cert,
        allowed_certs: allowed,
        store,
        peers: BTreeMap::new(),
        reachable: None,
        commits: BTreeMap::new(),
        complaints: BTreeMap::new(),
        qual_vote_locks: locks,
        qual_votes: BTreeMap::new(),
        finalized_certs,
        crash_after_vote_lock: false,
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
