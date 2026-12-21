//! Local HTTP/JSON Agent API for NEXUS Core v0.1 (`crates/agent-api`).
//! Includes SQLite persistence (`nexus_core.db`) and atomic multi-object commits
//! (`wallet:agent-A` -> `wallet:agent-B` / `wallet:agent-C`).
//!
//! DEMO ONLY: Uses deterministic local test keys. Do NOT expose publicly.

use axum::{
    extract::State,
    http::{header, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use certificates::{verify_certificate, LocalCommittee, QuorumCertificate, ReceiptStatus, ValidatorNode};
use crypto::{keypair_from_seed, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use event_model::{EventBody, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use storage::{EventRecord, SqliteStore};

const POLICY_EXPIRES_UNIX: u64 = 1_893_455_999; // 2029-12-31
const APPROVAL_DOMAIN: &str = "NEXUS:APPROVAL:v1";

struct NodeRuntime {
    db_path: String,
    store: SqliteStore,
    agent_a_sk: SigningKey,
    approver_pk: PublicKeyBytes,
    wallet_a: ObjectState,
    wallet_b: ObjectState,
    wallet_c: ObjectState,
    policy: AgentPolicy,
    committee: LocalCommittee,
}

impl NodeRuntime {
    fn open_or_init(db_path: String) -> Self {
        let store = SqliteStore::open(&db_path).expect("open SQLite store");
        let (agent_a_sk, agent_a_pk) = keypair_from_seed([1u8; 32]);
        let (_, approver_pk) = keypair_from_seed([99u8; 32]);
        let (_, agent_b_pk) = keypair_from_seed([2u8; 32]);
        let (_, agent_c_pk) = keypair_from_seed([3u8; 32]);

        let wallet_a = match store.load_object("wallet:agent-A").expect("load wallet A") {
            Some(w) => w,
            None => {
                let w = ObjectState::new("wallet:agent-A", agent_a_pk, "TEST-USD", 10_000);
                store.save_object(&w).expect("save wallet A");
                w
            }
        };
        let wallet_b = match store.load_object("wallet:agent-B").expect("load wallet B") {
            Some(w) => w,
            None => {
                let w = ObjectState::new("wallet:agent-B", agent_b_pk, "TEST-USD", 0);
                store.save_object(&w).expect("save wallet B");
                w
            }
        };
        let wallet_c = match store.load_object("wallet:agent-C").expect("load wallet C") {
            Some(w) => w,
            None => {
                let w = ObjectState::new("wallet:agent-C", agent_c_pk, "TEST-USD", 0);
                store.save_object(&w).expect("save wallet C");
                w
            }
        };

        let policy = AgentPolicy {
            policy_id: "policy:v1".into(),
            asset: "TEST-USD".into(),
            daily_limit_minor: 10_000,
            per_transaction_limit_minor: 2_000,
            allowed_categories: ["data", "compute", "api"].into_iter().map(String::from).collect(),
            allow_unknown_recipients: false,
            allowed_recipients: BTreeSet::from(["agent-B".to_string(), "agent-C".to_string()]),
            human_approval_above_minor: 1_000,
            expires_at_unix: POLICY_EXPIRES_UNIX,
        };

        let mut validators = vec![
            ValidatorNode::new("V1", [11u8; 32]),
            ValidatorNode::new("V2", [12u8; 32]),
            ValidatorNode::new("V3", [13u8; 32]),
            ValidatorNode::new("V4", [14u8; 32]),
        ];
        // Restore persisted equivocation locks across restarts.
        for v in &mut validators {
            let locks = store.load_validator_locks(&v.id).expect("load validator locks");
            v.load_locks(locks);
        }
        let committee = LocalCommittee::new(validators, 1);

        Self {
            db_path,
            store,
            agent_a_sk,
            approver_pk,
            wallet_a,
            wallet_b,
            wallet_c,
            policy,
            committee,
        }
    }

    fn reset(&mut self) {
        self.store.reset_all().expect("reset SQLite store");
        let db_path = self.db_path.clone();
        *self = Self::open_or_init(db_path);
    }
}

type SharedState = Arc<Mutex<NodeRuntime>>;

#[derive(Deserialize)]
struct TransferRequest {
    recipient: String,
    amount_minor: u64,
    category: String,
    nonce: u64,
    /// Optional hex-encoded Ed25519 signature by the human approver over `event_id`
    /// with domain separation `NEXUS:APPROVAL:v1`. Boolean flags are no longer accepted.
    human_approval_sig_hex: Option<String>,
    expected_state_version: Option<u64>,
}

#[derive(Serialize)]
struct WalletSummary {
    object_id: String,
    version: u64,
    balance_minor: u64,
    state_commitment: String,
}

#[derive(Serialize)]
struct QcSummary {
    valid: bool,
    votes: usize,
    committee_size: usize,
    threshold: usize,
    certificate: QuorumCertificate,
}

#[derive(Serialize)]
struct TransferResponse {
    event_id: String,
    status: &'static str,
    reason: Option<String>,
    object_id: String,
    dest_object_id: String,
    atomic_commit: bool,
    new_version: Option<u64>,
    dest_new_version: Option<u64>,
    balance_minor: u64,
    spent_today_minor: u64,
    state_commitment: String,
    qc: Option<QcSummary>,
}

#[derive(Serialize)]
struct StateResponse {
    object_id: String,
    asset: String,
    version: u64,
    balance_minor: u64,
    spent_today_minor: u64,
    state_commitment: String,
    used_nonces: Vec<u64>,
    wallets: Vec<WalletSummary>,
    total_supply_minor: u64,
    event_count: usize,
    db_path: String,
    policy: AgentPolicy,
}

#[derive(Serialize)]
struct VerifyResponse {
    valid: bool,
    error: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_797_786_000)
}

fn wallet_summary(w: &ObjectState) -> WalletSummary {
    WalletSummary {
        object_id: w.object_id.clone(),
        version: w.version,
        balance_minor: w.balance_minor,
        state_commitment: w.commitment().map(hex::encode).unwrap_or_default(),
    }
}

async fn cors_layer(req: axum::extract::Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
                (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type"),
            ],
        )
            .into_response();
    }
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".parse().unwrap());
    res
}

const DASHBOARD_HTML: &str = r#"<!DOCTYPE html>
<html lang="it">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NEXUS Core v0.1 — SQLite &amp; Atomic Multi-Object Console</title>
  <style>
    :root { --bg:#080a0e; --surface:#11151d; --border:rgba(255,255,255,0.1); --text:#eef1f6; --muted:#8e98a8; --cyan:#38bdf8; --teal:#2dd4bf; --amber:#f59e0b; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); padding:2rem 1rem; }
    .wrap { max-width:1020px; margin:0 auto; display:grid; gap:1.25rem; }
    h1 { margin:0; font-size:1.5rem; letter-spacing:-0.02em; }
    .sub { color:var(--muted); font-size:.9rem; margin-top:.25rem; }
    .card { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:1.25rem; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(290px,1fr)); gap:1.25rem; }
    .wallets { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:.85rem; margin-top:.75rem; }
    .stat { background:#0c0f15; border:1px solid var(--border); border-radius:8px; padding:.85rem; }
    .stat span { display:block; font-size:.72rem; color:var(--muted); text-transform:uppercase; font-family:ui-monospace,Consolas,monospace; }
    .stat strong { display:block; font-family:ui-monospace,Consolas,monospace; font-size:1.25rem; color:var(--teal); margin-top:.2rem; }
    .stat small { display:block; font-family:ui-monospace,Consolas,monospace; font-size:.72rem; color:var(--muted); margin-top:.3rem; word-break:break-all; }
    label { display:block; font-size:.82rem; color:var(--muted); margin:.65rem 0 .25rem; }
    input, select { width:100%; padding:.55rem .7rem; border-radius:6px; border:1px solid var(--border); background:#0c0f15; color:var(--text); font-size:.9rem; }
    .row { display:flex; gap:.5rem; flex-wrap:wrap; margin-top:1rem; }
    button { border:1px solid transparent; border-radius:6px; padding:.6rem 1rem; font-weight:600; cursor:pointer; font-size:.88rem; }
    .btn-primary { background:var(--text); color:#07090d; }
    .btn-warn { background:rgba(245,158,11,.15); color:var(--amber); border-color:rgba(245,158,11,.4); }
    .btn-ghost { background:#0c0f15; color:var(--text); border-color:var(--border); }
    pre { margin:0; padding:1rem; background:#07090d; border:1px solid var(--border); border-radius:8px; overflow:auto; font-size:.78rem; line-height:1.5; color:#dbe4f2; max-height:330px; }
    .tag { display:inline-block; font-family:ui-monospace,Consolas,monospace; font-size:.7rem; padding:.18rem .45rem; border-radius:4px; background:rgba(45,212,191,.14); color:var(--teal); margin-left:.4rem; }
    table { width:100%; border-collapse:collapse; font-size:.82rem; margin-top:.6rem; }
    th, td { text-align:left; padding:.5rem .6rem; border-bottom:1px solid var(--border); font-family:ui-monospace,Consolas,monospace; }
    th { color:var(--muted); font-size:.72rem; text-transform:uppercase; }
  </style>
</head>
<body>
  <div class="wrap">
    <div style="display:flex;justify-content:space-between;align-items:flex-end;flex-wrap:wrap;gap:1rem;">
      <div>
        <h1>NEXUS Core v0.1 <span class="tag">SQLITE + ATOMIC</span></h1>
        <p class="sub">Commit atomico multi-oggetto (wallet:agent-A &rarr; B / C) con comitato BFT locale (n=4, q=3).</p>
      </div>
      <div class="row" style="margin:0;">
        <button class="btn-ghost" onclick="loadAll()">Aggiorna</button>
        <button class="btn-ghost" onclick="resetDemo()">Reset DB</button>
      </div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:.5rem;font-size:.82rem;color:var(--muted);">
        <span>Oggetti persistiti su <strong id="db-path" style="color:var(--text);">nexus_core.db</strong></span>
        <span>Supply invariante: <strong id="total-supply" style="color:var(--cyan);">100.00 TEST-USD</strong> · Eventi: <strong id="ev-count" style="color:var(--text);">0</strong></span>
      </div>
      <div class="wallets" id="wallets-grid"></div>
    </div>

    <div class="grid">
      <div class="card">
        <h2 style="margin:0 0 .5rem;font-size:1.05rem;">Trasferimento atomico firmato</h2>
        <label for="recipient">Destinatario</label>
        <select id="recipient">
          <option value="agent-B">wallet:agent-B (autorizzato)</option>
          <option value="agent-C">wallet:agent-C (autorizzato)</option>
          <option value="unknown-X">unknown-X (rifiutato da policy)</option>
        </select>
        <label for="amount">Importo (centesimi, es. 500 = 5.00 TEST-USD)</label>
        <input id="amount" type="number" value="500" min="0" />
        <label for="category">Categoria</label>
        <select id="category">
          <option value="api">api</option>
          <option value="compute">compute</option>
          <option value="data">data</option>
          <option value="gambling">gambling (rifiutata)</option>
        </select>
        <label for="nonce">Nonce (univoco su A)</label>
        <input id="nonce" type="number" value="1" min="0" />
        <label for="human-sig">Firma approvazione umana hex (opzionale, &gt; 10.00 TEST-USD)</label>
        <input id="human-sig" type="text" placeholder="Ed25519 NEXUS:APPROVAL:v1 hex..." />
        <div class="row">
          <button class="btn-primary" onclick="sendTx()">Firma &amp; Commit Atomico</button>
          <button class="btn-warn" onclick="testDoubleSpend()">Simula doppia spesa</button>
        </div>
      </div>

      <div class="card">
        <h2 style="margin:0 0 .5rem;font-size:1.05rem;">Ultima ricevuta / QC</h2>
        <pre id="out">Pronto. Ogni commit aggiorna debitore e destinatario in un'unica transazione SQLite.</pre>
      </div>
    </div>

    <div class="card">
      <h2 style="margin:0;font-size:1.05rem;">Storico eventi persistiti (SQLite)</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>Stato</th><th>Da &rarr; A</th><th>Importo</th><th>Versioni</th><th>Motivo</th></tr></thead>
          <tbody id="events-tbody"><tr><td colspan="5" style="color:var(--muted);">Nessun evento registrato.</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>

  <script>
    const fmt = m => (m / 100).toFixed(2) + " TEST-USD";
    async function loadAll() {
      const s = await (await fetch("/state")).json();
      document.getElementById("db-path").textContent = s.db_path;
      document.getElementById("total-supply").textContent = fmt(s.total_supply_minor);
      document.getElementById("ev-count").textContent = s.event_count;
      document.getElementById("wallets-grid").innerHTML = s.wallets.map(w => `
        <div class="stat">
          <span>${w.object_id} · v${w.version}</span>
          <strong>${fmt(w.balance_minor)}</strong>
          <small>commit: ${w.state_commitment.slice(0,14)}…</small>
        </div>`).join("");

      const evs = await (await fetch("/events")).json();
      const tbody = document.getElementById("events-tbody");
      tbody.innerHTML = evs.length ? evs.map(e => `
        <tr>
          <td style="color:${e.status==='committed'?'var(--teal)':e.status==='conflicted'?'var(--amber)':'#f87171'}">${e.status}</td>
          <td>${e.source_object_id} &rarr; ${e.dest_object_id}</td>
          <td>${fmt(e.amount_minor)}</td>
          <td>${e.source_new_version!==null ? 'A:v'+e.source_new_version+' / B:v'+e.dest_new_version : '—'}</td>
          <td style="color:var(--muted)">${e.reason || 'QC verified'}</td>
        </tr>`).join("") : '<tr><td colspan="5" style="color:var(--muted);">Nessun evento registrato.</td></tr>';
      return s;
    }
    async function sendTx() {
      const payload = {
        recipient: document.getElementById("recipient").value,
        amount_minor: Number(document.getElementById("amount").value),
        category: document.getElementById("category").value,
        nonce: Number(document.getElementById("nonce").value),
        human_approval_sig_hex: document.getElementById("human-sig").value.trim() || null
      };
      const r = await fetch("/transfer", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(payload) });
      const d = await r.json();
      document.getElementById("out").textContent = `HTTP ${r.status}\n` + JSON.stringify(d, null, 2);
      if (d.status === "committed") document.getElementById("nonce").value = payload.nonce + 1;
      await loadAll();
    }
    async function testDoubleSpend() {
      const s = await loadAll();
      const base = s.version;
      const n = Math.floor(Math.random() * 10000) + 100;
      const r1 = await fetch("/transfer", { method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({ recipient:"agent-B", amount_minor:400, category:"api", nonce:n, expected_state_version:base }) });
      const d1 = await r1.json();
      const r2 = await fetch("/transfer", { method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({ recipient:"agent-C", amount_minor:400, category:"data", nonce:n+1, expected_state_version:base }) });
      const d2 = await r2.json();
      document.getElementById("out").textContent =
        `Race su versione v${base}:\n\n[tx1 -> B] HTTP ${r1.status} -> ${d1.status}\n[tx2 -> C] HTTP ${r2.status} -> ${d2.status}\n${d2.reason ? "Motivo: " + d2.reason : ""}`;
      await loadAll();
    }
    async function resetDemo() {
      const d = await (await fetch("/reset", { method:"POST" })).json();
      document.getElementById("out").textContent = JSON.stringify(d, null, 2);
      document.getElementById("nonce").value = 1;
      await loadAll();
    }
    loadAll();
  </script>
</body>
</html>
"#;

async fn dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn health(State(shared): State<SharedState>) -> Json<serde_json::Value> {
    let rt = shared.lock().unwrap();
    Json(serde_json::json!({
        "service": "nexus-agent-api",
        "version": "0.1.0",
        "protocol_version": PROTOCOL_VERSION,
        "storage": "sqlite-wal",
        "db_path": rt.db_path,
        "committee": {
            "n": rt.committee.validators.len(),
            "f": rt.committee.f,
            "quorum": rt.committee.quorum_threshold(),
        },
        "demo_only": true
    }))
}

async fn get_state(State(shared): State<SharedState>) -> Json<StateResponse> {
    let rt = shared.lock().unwrap();
    let wallets = vec![
        wallet_summary(&rt.wallet_a),
        wallet_summary(&rt.wallet_b),
        wallet_summary(&rt.wallet_c),
    ];
    let total_supply_minor =
        rt.wallet_a.balance_minor + rt.wallet_b.balance_minor + rt.wallet_c.balance_minor;
    let event_count = rt.store.list_events(1000).map(|v| v.len()).unwrap_or(0);

    Json(StateResponse {
        object_id: rt.wallet_a.object_id.clone(),
        asset: rt.wallet_a.asset.clone(),
        version: rt.wallet_a.version,
        balance_minor: rt.wallet_a.balance_minor,
        spent_today_minor: rt.wallet_a.spent_today_minor,
        state_commitment: rt.wallet_a.commitment().map(hex::encode).unwrap_or_default(),
        used_nonces: rt.wallet_a.used_nonces.iter().copied().collect(),
        wallets,
        total_supply_minor,
        event_count,
        db_path: rt.db_path.clone(),
        policy: rt.policy.clone(),
    })
}

async fn get_events(State(shared): State<SharedState>) -> Json<Vec<EventRecord>> {
    let rt = shared.lock().unwrap();
    Json(rt.store.list_events(50).unwrap_or_default())
}

async fn submit_transfer(
    State(shared): State<SharedState>,
    Json(req): Json<TransferRequest>,
) -> (StatusCode, Json<TransferResponse>) {
    let mut rt = shared.lock().unwrap();
    let pk = rt.agent_a_sk.verifying_key().to_bytes();
    let prev_commitment = rt.wallet_a.commitment().expect("state commitment");
    let expected_version = req.expected_state_version.unwrap_or(rt.wallet_a.version);
    let dest_object_id = format!("wallet:{}", req.recipient);
    let operation = TransferOp {
        recipient: req.recipient.clone(),
        asset: "TEST-USD".into(),
        amount_minor: req.amount_minor,
        category: req.category.clone(),
    };
    let payload_commitment = operation.commitment().expect("payload commitment");
    let policy_commitment = rt.policy.commitment().expect("policy commitment");

    let event = EventBody {
        protocol_version: PROTOCOL_VERSION,
        object_id: rt.wallet_a.object_id.clone(),
        actor_public_key: pk,
        operation,
        expected_state_version: expected_version,
        previous_state_commitment: prev_commitment,
        causal_references: rt.wallet_a.last_event_id.into_iter().collect(),
        payload_commitment,
        policy_id: rt.policy.policy_id.clone(),
        policy_commitment,
        nonce: req.nonce,
        timestamp_hint_unix: now_unix(),
    }
    .sign(&rt.agent_a_sk)
    .expect("sign demo event");

    let keys = rt.committee.public_keys();
    let policy = rt.policy.clone();
    let now = now_unix();
    let mut next_wallet_a = rt.wallet_a.clone();
    let human_approved = req
        .human_approval_sig_hex
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|bytes| SignatureBytes::try_from(bytes.as_slice()).ok())
        .map(|sig| verify_domain(&rt.approver_pk, APPROVAL_DOMAIN, &event.event_id, &sig).is_ok())
        .unwrap_or(false);

    let receipt =
        rt.committee
            .process_event(&mut next_wallet_a, &event, &policy, now, human_approved);
    let event_id_hex = hex::encode(receipt.event_id);

    match receipt.status {
        ReceiptStatus::Committed => {
            let qc = receipt.certificate.expect("committed must have QC");
            // SECURITY: Fail closed. Never persist or apply state unless the QC passes
            // full independent verification against trusted committee keys.
            if let Err(err) = verify_certificate(&qc, &keys) {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(TransferResponse {
                        event_id: event_id_hex,
                        status: "rejected",
                        reason: Some(format!("certificate verification failed (fail-closed): {err}")),
                        object_id: rt.wallet_a.object_id.clone(),
                        dest_object_id,
                        atomic_commit: false,
                        new_version: None,
                        dest_new_version: None,
                        balance_minor: rt.wallet_a.balance_minor,
                        spent_today_minor: rt.wallet_a.spent_today_minor,
                        state_commitment: rt.wallet_a.commitment().map(hex::encode).unwrap_or_default(),
                        qc: None,
                    }),
                );
            }
            let valid = true;

            // Prepare destination wallet update
            let mut next_dest = if req.recipient == "agent-B" {
                rt.wallet_b.clone()
            } else {
                rt.wallet_c.clone()
            };
            next_dest.balance_minor += req.amount_minor;
            next_dest.version += 1;
            next_dest.last_event_id = Some(receipt.event_id);

            let commit_res = {
                let NodeRuntime {
                    store, committee, ..
                } = &mut *rt;
                let lock_refs: Vec<(&str, &BTreeMap<(String, u64), Digest>)> = committee
                    .validators
                    .iter()
                    .map(|v| (v.id.as_str(), v.export_locks()))
                    .collect();

                // Atomic SQLite transaction: debit A + credit B/C + save event/QC + locks
                store.commit_atomic_transfer(
                    &next_wallet_a,
                    &next_dest,
                    &event_id_hex,
                    req.amount_minor,
                    &req.category,
                    &qc,
                    &lock_refs,
                    now,
                )
            };

            if let Err(err) = commit_res {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(TransferResponse {
                        event_id: event_id_hex,
                        status: "unavailable",
                        reason: Some(format!("atomic commit failed & rolled back: {err}")),
                        object_id: rt.wallet_a.object_id.clone(),
                        dest_object_id,
                        atomic_commit: false,
                        new_version: None,
                        dest_new_version: None,
                        balance_minor: rt.wallet_a.balance_minor,
                        spent_today_minor: rt.wallet_a.spent_today_minor,
                        state_commitment: rt.wallet_a.commitment().map(hex::encode).unwrap_or_default(),
                        qc: None,
                    }),
                );
            }

            // Update in-memory mirrors only after SQLite commit succeeded
            rt.wallet_a = next_wallet_a;
            let dest_new_version = next_dest.version;
            if req.recipient == "agent-B" {
                rt.wallet_b = next_dest;
            } else {
                rt.wallet_c = next_dest;
            }

            (
                StatusCode::OK,
                Json(TransferResponse {
                    event_id: event_id_hex,
                    status: "committed",
                    reason: None,
                    object_id: rt.wallet_a.object_id.clone(),
                    dest_object_id,
                    atomic_commit: true,
                    new_version: Some(rt.wallet_a.version),
                    dest_new_version: Some(dest_new_version),
                    balance_minor: rt.wallet_a.balance_minor,
                    spent_today_minor: rt.wallet_a.spent_today_minor,
                    state_commitment: rt.wallet_a.commitment().map(hex::encode).unwrap_or_default(),
                    qc: Some(QcSummary {
                        valid,
                        votes: qc.votes.len(),
                        committee_size: qc.committee_size,
                        threshold: qc.quorum_threshold,
                        certificate: qc,
                    }),
                }),
            )
        }
        other => {
            let (http_status, status_str, reason) = match other {
                ReceiptStatus::Rejected(msg) => (StatusCode::BAD_REQUEST, "rejected", msg),
                ReceiptStatus::Conflicted(msg) => (StatusCode::CONFLICT, "conflicted", msg),
                ReceiptStatus::Unavailable(msg) => {
                    (StatusCode::SERVICE_UNAVAILABLE, "unavailable", msg)
                }
                _ => (StatusCode::ACCEPTED, "pending", "pending".to_string()),
            };
            let _ = rt.store.record_non_committed_event(
                &event_id_hex,
                &rt.wallet_a.object_id,
                &dest_object_id,
                req.amount_minor,
                &req.category,
                status_str,
                &reason,
                now,
            );
            (
                http_status,
                Json(TransferResponse {
                    event_id: event_id_hex,
                    status: status_str,
                    reason: Some(reason),
                    object_id: rt.wallet_a.object_id.clone(),
                    dest_object_id,
                    atomic_commit: false,
                    new_version: None,
                    dest_new_version: None,
                    balance_minor: rt.wallet_a.balance_minor,
                    spent_today_minor: rt.wallet_a.spent_today_minor,
                    state_commitment: rt.wallet_a.commitment().map(hex::encode).unwrap_or_default(),
                    qc: None,
                }),
            )
        }
    }
}

async fn verify_qc(
    State(shared): State<SharedState>,
    Json(qc): Json<QuorumCertificate>,
) -> (StatusCode, Json<VerifyResponse>) {
    let rt = shared.lock().unwrap();
    let keys = rt.committee.public_keys();
    match verify_certificate(&qc, &keys) {
        Ok(()) => (
            StatusCode::OK,
            Json(VerifyResponse {
                valid: true,
                error: None,
            }),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(VerifyResponse {
                valid: false,
                error: Some(err.to_string()),
            }),
        ),
    }
}

async fn reset_demo(State(shared): State<SharedState>) -> Json<serde_json::Value> {
    let mut rt = shared.lock().unwrap();
    rt.reset();
    Json(serde_json::json!({
        "status": "reset",
        "db_path": rt.db_path,
        "wallets": [
            wallet_summary(&rt.wallet_a),
            wallet_summary(&rt.wallet_b),
            wallet_summary(&rt.wallet_c),
        ]
    }))
}

#[tokio::main]
async fn main() {
    let addr = std::env::var("NEXUS_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let db_path = std::env::var("NEXUS_DB").unwrap_or_else(|_| "nexus_core.db".to_string());
    let shared: SharedState = Arc::new(Mutex::new(NodeRuntime::open_or_init(db_path.clone())));

    let app = Router::new()
        .route("/", get(dashboard))
        .route("/health", get(health))
        .route("/state", get(get_state))
        .route("/events", get(get_events))
        .route("/transfer", post(submit_transfer))
        .route("/verify", post(verify_qc))
        .route("/reset", post(reset_demo))
        .layer(middleware::from_fn(cors_layer))
        .with_state(shared);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind local address");

    println!("=============================================================");
    println!("  NEXUS Core v0.1 — Local Agent API (SQLite + Atomic Commit)");
    println!("  Open in browser: http://{addr}/");
    println!("  SQLite DB      : {db_path}");
    println!("  Routes: GET / | /health | /state | /events | POST /transfer | /verify | /reset");
    println!("=============================================================");

    axum::serve(listener, app).await.expect("serve HTTP API");
}
