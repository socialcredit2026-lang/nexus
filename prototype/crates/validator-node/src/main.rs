//! Standalone NEXUS BFT Validator Node process (`validator-node`) — Polished Phase 2–4.
//!
//! Each validator independently owns:
//! - Its own Ed25519 signing key & trusted committee public keys (`V1..V4`)
//! - Its own authoritative `AgentPolicy` & local system clock
//! - Replicated SQLite state for ALL wallets (`wallet:agent-A`, `B`, `C`)
//! - Persisted `current_round` and `highest_qc` across restarts
//! - Atomic multi-object `VotePayload` certifying BOTH debit AND credit commitments
//! - Durable equivocation locks (`try_lock_vote` before returning any vote)
//! - Header-authenticated `/admin/*` routes (`x-nexus-admin-token`)

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use admission::{
    verify_verified_epoch_transition, CommitteeConfig, VerifiedEpochTransition,
};
use certificates::{
    committee_hash, highest_qc_from_tc, leader_for_round, verify_certificate_for_scope,
    verify_epoch_transition_certificate, verify_proposal, verify_qc_for_active_epoch,
    verify_tc_for_active_epoch, verify_timeout_certificate_for_epoch, EpochQcDisposition,
    EpochTransitionCertificate, EpochTransitionVote, LockedVoteRef, QuorumCertificate,
    ReceiptStatus, SignedProposal, TimeoutCertificate, ValidatorNode, Vote,
};
use crypto::{keypair_from_seed, verify_domain, PublicKeyBytes, SignatureBytes};
use event_model::SignedEvent;
use object_state::{validate_transition, ObjectState};
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use storage::{EpochTransitionApplyResult, SqliteStore, StorageError};

pub const APPROVAL_DOMAIN: &str = "NEXUS:APPROVAL:v1";

struct ValidatorRuntime {
    node: ValidatorNode,
    store: SqliteStore,
    wallets: BTreeMap<String, ObjectState>,
    policy: AgentPolicy,
    committee_keys: BTreeMap<String, PublicKeyBytes>,
    committee_ids: Vec<String>,
    prev_committee_keys: Option<BTreeMap<String, PublicKeyBytes>>,
    signed_epoch_votes: BTreeMap<u64, crypto::Digest>,
    epoch_history: Vec<EpochTransitionCertificate>,
    approver_public_key: PublicKeyBytes,
    admin_token: String,
    epoch_id: u64,
    current_round: u64,
    highest_qc: Option<QuorumCertificate>,
    last_lock: Option<LockedVoteRef>,
    offline: bool,
    /// When true (`--p2p-only` / `NEXUS_P2P_ONLY=1`), legacy HTTP consensus mutation
    /// endpoints (`/vote`, `/commit`, `/timeout`) return 403 Forbidden to prevent bypass.
    p2p_only: bool,
}

type SharedValidator = Arc<Mutex<ValidatorRuntime>>;

#[derive(Deserialize)]
struct VoteRequest {
    event: SignedEvent,
    round: u64,
    /// Mandatory cryptographically signed leader proposal envelope.
    signed_proposal: SignedProposal,
    prev_qc: Option<QuorumCertificate>,
    /// Required when advancing `round > current_round` without a matching `prev_qc`.
    timeout_cert: Option<TimeoutCertificate>,
    human_approval_sig: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct VoteResponse {
    validator_id: String,
    vote: Option<Vote>,
    round: u64,
    status: &'static str,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct CommitRequest {
    event: SignedEvent,
    qc: QuorumCertificate,
    human_approval_sig: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct CommitResponse {
    validator_id: String,
    status: &'static str,
    version: u64,
    balance_minor: u64,
    dest_object_id: String,
    dest_version: u64,
    dest_balance_minor: u64,
    state_commitment: String,
    current_round: u64,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct FaultRequest {
    offline: bool,
}

#[derive(Deserialize)]
struct ViewChangeRequest {
    tc: TimeoutCertificate,
}

#[derive(Deserialize)]
struct EpochVoteRequest {
    to_committee_keys: BTreeMap<String, PublicKeyBytes>,
}

#[derive(Serialize)]
struct EpochVoteResponse {
    validator_id: String,
    from_epoch: u64,
    vote: Option<EpochTransitionVote>,
    status: &'static str,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct EpochTransitionRequest {
    etc: EpochTransitionCertificate,
    to_committee_keys: BTreeMap<String, PublicKeyBytes>,
}

#[derive(Deserialize)]
struct InspectQcRequest {
    qc: QuorumCertificate,
    expected_object_id: String,
}

#[derive(Deserialize)]
struct InspectTcRequest {
    tc: TimeoutCertificate,
}

fn authoritative_policy() -> AgentPolicy {
    AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["data", "compute", "api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string(), "agent-C".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 1_893_455_999,
    }
}

fn trusted_committee() -> (BTreeMap<String, PublicKeyBytes>, Vec<String>) {
    let specs = [("V1", 11u8), ("V2", 12u8), ("V3", 13u8), ("V4", 14u8)];
    let mut keys = BTreeMap::new();
    let mut ids = Vec::new();
    for (id, seed) in specs {
        let (_, pk) = keypair_from_seed([seed; 32]);
        keys.insert(id.to_string(), pk);
        ids.push(id.to_string());
    }
    (keys, ids)
}

fn genesis_wallets() -> BTreeMap<String, ObjectState> {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let (_, pk_c) = keypair_from_seed([3u8; 32]);
    let mut map = BTreeMap::new();
    map.insert(
        "wallet:agent-A".into(),
        ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000),
    );
    map.insert(
        "wallet:agent-B".into(),
        ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0),
    );
    map.insert(
        "wallet:agent-C".into(),
        ObjectState::new("wallet:agent-C", pk_c, "TEST-USD", 0),
    );
    map
}

fn local_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

fn verify_human_approval(
    approver_pk: &PublicKeyBytes,
    event_id: &[u8; 32],
    sig_opt: Option<&[u8]>,
) -> bool {
    let Some(sig_slice) = sig_opt else {
        return false;
    };
    let Ok(sig_bytes) = SignatureBytes::try_from(sig_slice) else {
        return false;
    };
    verify_domain(approver_pk, APPROVAL_DOMAIN, event_id, &sig_bytes).is_ok()
}

fn check_admin_auth(headers: &HeaderMap, expected: &str) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let provided = headers
        .get("x-nexus-admin-token")
        .and_then(|v| v.to_str().ok());
    if provided == Some(expected) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "unauthorized: missing or invalid x-nexus-admin-token header"
            })),
        ))
    }
}

fn parse_env_or_arg(flag: &str, env_key: &str, default: &str) -> String {
    let args: Vec<String> = std::env::args().collect();
    if let Some(idx) = args.iter().position(|a| a == flag) {
        if let Some(val) = args.get(idx + 1) {
            return val.clone();
        }
    }
    std::env::var(env_key).unwrap_or_else(|_| default.to_string())
}

async fn health(State(shared): State<SharedValidator>) -> (StatusCode, Json<serde_json::Value>) {
    let rt = shared.lock().unwrap();
    let code = if rt.offline {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let src = rt.wallets.get("wallet:agent-A").expect("wallet A");
    let c_hash = committee_hash(&rt.committee_keys).map(hex::encode).unwrap_or_default();
    (
        code,
        Json(serde_json::json!({
            "id": rt.node.id,
            "public_key": hex::encode(rt.node.public_key),
            "policy_id": rt.policy.policy_id,
            "status": if rt.offline { "offline" } else { "online" },
            "epoch_id": rt.epoch_id,
            "committee_hash": c_hash,
            "version": src.version,
            "current_round": rt.current_round,
            "leader": leader_for_round(rt.current_round, &rt.committee_ids),
            "locked_count": rt.node.export_locks().len()
        })),
    )
}

async fn get_state(State(shared): State<SharedValidator>) -> Json<serde_json::Value> {
    let rt = shared.lock().unwrap();
    let wallets_json: Vec<serde_json::Value> = rt
        .wallets
        .values()
        .map(|w| {
            serde_json::json!({
                "object_id": w.object_id,
                "version": w.version,
                "balance_minor": w.balance_minor,
                "state_commitment": w.commitment().map(hex::encode).unwrap_or_default(),
            })
        })
        .collect();
    let c_hash = committee_hash(&rt.committee_keys).map(hex::encode).unwrap_or_default();
    Json(serde_json::json!({
        "validator_id": rt.node.id,
        "epoch_id": rt.epoch_id,
        "committee_hash": c_hash,
        "current_round": rt.current_round,
        "leader": leader_for_round(rt.current_round, &rt.committee_ids),
        "wallets": wallets_json,
    }))
}

async fn vote_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<VoteRequest>,
) -> (StatusCode, Json<VoteResponse>) {
    let mut rt = shared.lock().unwrap();
    let id = rt.node.id.clone();

    if rt.p2p_only {
        return (
            StatusCode::FORBIDDEN,
            Json(VoteResponse {
                validator_id: id,
                vote: None,
                round: rt.current_round,
                status: "rejected",
                reason: Some("HTTP /vote disabled in --p2p-only mode".into()),
            }),
        );
    }

    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(VoteResponse {
                validator_id: id,
                vote: None,
                round: rt.current_round,
                status: "unavailable",
                reason: Some("validator is simulated offline / partitioned".into()),
            }),
        );
    }

    if req.round < rt.current_round {
        return (
            StatusCode::CONFLICT,
            Json(VoteResponse {
                validator_id: id,
                vote: None,
                round: rt.current_round,
                status: "conflicted",
                reason: Some(format!(
                    "stale round {}: validator is at round {}",
                    req.round, rt.current_round
                )),
            }),
        );
    }

    // 1. Verify mandatory signed leader proposal for (epoch_id, round) BEFORE mutating any state or DB.
    if let Err(err) = verify_proposal(
        &req.signed_proposal,
        rt.epoch_id,
        req.round,
        &req.event.event_id,
        &rt.committee_keys,
        &rt.committee_ids,
    ) {
        return (
            StatusCode::BAD_REQUEST,
            Json(VoteResponse {
                validator_id: id,
                vote: None,
                round: req.round,
                status: "rejected",
                reason: Some(format!("invalid signed_proposal: {err}")),
            }),
        );
    }

    // 2. Validate TC and safe-node unlock condition WITHOUT mutating round or locks yet.
    let mut unlock_deadlocked = false;
    if req.round > rt.current_round {
        let Some(tc) = &req.timeout_cert else {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: rt.current_round,
                    status: "rejected",
                    reason: Some(format!(
                        "advancing round {} -> {} requires a verified TimeoutCertificate",
                        rt.current_round, req.round
                    )),
                }),
            );
        };
        if let Err(err) = verify_timeout_certificate_for_epoch(tc, &rt.committee_keys, rt.epoch_id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: rt.current_round,
                    status: "rejected",
                    reason: Some(format!("invalid TimeoutCertificate: {err}")),
                }),
            );
        }
        if tc.payload.next_round != req.round {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: rt.current_round,
                    status: "rejected",
                    reason: Some("TimeoutCertificate next_round does not match request round".into()),
                }),
            );
        }

        let expected_next_ver = req.event.body.expected_state_version.saturating_add(1);
        let tc_high_qc = match highest_qc_from_tc(tc) {
            Ok(q) => q,
            Err(err) => {
                return (
                    StatusCode::CONFLICT,
                    Json(VoteResponse {
                        validator_id: id,
                        vote: None,
                        round: req.round,
                        status: "conflicted",
                        reason: Some(format!("conflicting QCs in TimeoutCertificate: {err}")),
                    }),
                );
            }
        };

        for known_qc in [tc_high_qc, rt.highest_qc.as_ref()].into_iter().flatten() {
            if known_qc.payload.state_version == expected_next_ver
                && known_qc.payload.event_id != req.event.event_id
            {
                return (
                    StatusCode::CONFLICT,
                    Json(VoteResponse {
                        validator_id: id,
                        vote: None,
                        round: req.round,
                        status: "conflicted",
                        reason: Some(format!(
                            "safe-node rule violation: QC already exists for v{expected_next_ver} with a different event_id"
                        )),
                    }),
                );
            }
        }

        unlock_deadlocked = tc_high_qc
            .map(|q| q.payload.state_version < expected_next_ver)
            .unwrap_or(true);
    }

    let src = match rt.wallets.get(&req.event.body.object_id) {
        Some(w) => w.clone(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "rejected",
                    reason: Some(format!("unknown source object {}", req.event.body.object_id)),
                }),
            );
        }
    };
    let dest_id = format!("wallet:{}", req.event.body.operation.recipient);
    let dest = match rt.wallets.get(&dest_id) {
        Some(w) => w.clone(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "rejected",
                    reason: Some(format!("unknown destination object {dest_id}")),
                }),
            );
        }
    };

    let mut parent_qc_commitment = None;
    if src.version > 0 {
        let Some(prev_qc) = &req.prev_qc else {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "rejected",
                    reason: Some("missing prev_qc for non-genesis state transition".into()),
                }),
            );
        };
        if let Err(err) = verify_certificate_for_scope(prev_qc, &rt.committee_keys, &src.object_id, rt.epoch_id) {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "rejected",
                    reason: Some(format!("invalid prev_qc: {err}")),
                }),
            );
        }
        let local_commit = src.commitment().unwrap_or([0u8; 32]);
        if prev_qc.payload.state_version != src.version
            || prev_qc.payload.next_state_commitment != local_commit
        {
            return (
                StatusCode::CONFLICT,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "conflicted",
                    reason: Some("prev_qc does not match validator local replicated state".into()),
                }),
            );
        }
        parent_qc_commitment = prev_qc.commitment().ok();
    }

    let human_approved = verify_human_approval(
        &rt.approver_public_key,
        &req.event.event_id,
        req.human_approval_sig.as_deref(),
    );

    let (vote, _next_src, _next_dst) = match rt.node.prepare_atomic_vote_for_round(
        &src,
        &dest,
        &req.event,
        &rt.policy,
        rt.epoch_id,
        req.round,
        parent_qc_commitment,
        local_now_unix(),
        human_approved,
        unlock_deadlocked,
    ) {
        Ok(res) => res,
        Err(ReceiptStatus::Conflicted(msg)) => {
            return (
                StatusCode::CONFLICT,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "conflicted",
                    reason: Some(msg),
                }),
            );
        }
        Err(ReceiptStatus::Rejected(msg)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "rejected",
                    reason: Some(msg),
                }),
            );
        }
        Err(other) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(VoteResponse {
                    validator_id: id,
                    vote: None,
                    round: req.round,
                    status: "unavailable",
                    reason: Some(format!("{other:?}")),
                }),
            );
        }
    };

    // Single atomic SQLite transaction: (optional unlock) + lock + last_lock + current_round.
    // Fail closed: zero memory mutation and zero returned vote if SQLite fails or conflicts.
    let lock_ref = LockedVoteRef {
        state_version: req.event.body.expected_state_version.saturating_add(1),
        round: req.round,
        event_id: req.event.event_id,
    };
    let next_round = rt.current_round.max(req.round);

    match rt.store.commit_vote_atomic(
        &id,
        &req.event.body.object_id,
        req.event.body.expected_state_version,
        &req.event.event_id,
        &lock_ref,
        next_round,
        unlock_deadlocked,
    ) {
        Ok(()) => {
            if unlock_deadlocked {
                rt.node
                    .release_lock(&req.event.body.object_id, req.event.body.expected_state_version);
            }
            rt.node.commit_lock(
                req.event.body.object_id.clone(),
                req.event.body.expected_state_version,
                req.event.event_id,
            );
            rt.current_round = next_round;
            rt.last_lock = Some(lock_ref);
            (
                StatusCode::OK,
                Json(VoteResponse {
                    validator_id: id,
                    vote: Some(vote),
                    round: req.round,
                    status: "voted",
                    reason: None,
                }),
            )
        }
        Err(StorageError::ConflictingLock { .. }) => (
            StatusCode::CONFLICT,
            Json(VoteResponse {
                validator_id: id.clone(),
                vote: None,
                round: req.round,
                status: "conflicted",
                reason: Some(format!(
                    "durable lock conflict for {id} at {}@v{}",
                    req.event.body.object_id, req.event.body.expected_state_version
                )),
            }),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(VoteResponse {
                validator_id: id,
                vote: None,
                round: req.round,
                status: "unavailable",
                reason: Some(format!("failed to persist vote lock (fail-closed): {err}")),
            }),
        ),
    }
}

async fn commit_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<CommitRequest>,
) -> (StatusCode, Json<CommitResponse>) {
    let mut rt = shared.lock().unwrap();
    let id = rt.node.id.clone();

    if rt.p2p_only {
        return (
            StatusCode::FORBIDDEN,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: 0,
                balance_minor: 0,
                dest_object_id: String::new(),
                dest_version: 0,
                dest_balance_minor: 0,
                state_commitment: String::new(),
                current_round: rt.current_round,
                reason: Some("HTTP /commit disabled in --p2p-only mode".into()),
            }),
        );
    }

    let dest_id = format!("wallet:{}", req.event.body.operation.recipient);
    let Some(src) = rt.wallets.get(&req.event.body.object_id).cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: 0,
                balance_minor: 0,
                dest_object_id: dest_id,
                dest_version: 0,
                dest_balance_minor: 0,
                state_commitment: String::new(),
                current_round: rt.current_round,
                reason: Some(format!("unknown source object {}", req.event.body.object_id)),
            }),
        );
    };
    let Some(dest) = rt.wallets.get(&dest_id).cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest_id.clone(),
                dest_version: 0,
                dest_balance_minor: 0,
                state_commitment: src.commitment().map(hex::encode).unwrap_or_default(),
                current_round: rt.current_round,
                reason: Some(format!("unknown destination object {dest_id}")),
            }),
        );
    };
    let local_src_commit = src.commitment().unwrap_or([0u8; 32]);

    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(CommitResponse {
                validator_id: id,
                status: "unavailable",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: Some("validator is simulated offline / partitioned".into()),
            }),
        );
    }

    // 1. Fail-closed verification of the QC against trusted committee keys, object_id, AND epoch_id.
    if let Err(err) = verify_certificate_for_scope(&req.qc, &rt.committee_keys, &src.object_id, rt.epoch_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: Some(format!("invalid QC (fail-closed): {err}")),
            }),
        );
    }

    // 2. Idempotent check if BOTH source & destination commitments are already committed.
    let local_dst_commit = dest.commitment().unwrap_or([0u8; 32]);
    if req.qc.payload.state_version == src.version
        && req.qc.payload.next_state_commitment == local_src_commit
        && req.qc.payload.dest_next_state_commitment == Some(local_dst_commit)
    {
        return (
            StatusCode::OK,
            Json(CommitResponse {
                validator_id: id,
                status: "already_committed",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: None,
            }),
        );
    }

    // 3. Re-execute BOTH source debit and destination credit deterministically.
    let human_approved = verify_human_approval(
        &rt.approver_public_key,
        &req.event.event_id,
        req.human_approval_sig.as_deref(),
    );
    let next_src = match validate_transition(&src, &req.event, &rt.policy, local_now_unix(), human_approved) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::CONFLICT,
                Json(CommitResponse {
                    validator_id: id,
                    status: "rejected",
                    version: src.version,
                    balance_minor: src.balance_minor,
                    dest_object_id: dest.object_id,
                    dest_version: dest.version,
                    dest_balance_minor: dest.balance_minor,
                    state_commitment: hex::encode(local_src_commit),
                    current_round: rt.current_round,
                    reason: Some(format!("commit transition rejected locally: {err}")),
                }),
            );
        }
    };
    let mut next_dest = dest.clone();
    next_dest.balance_minor += req.event.body.operation.amount_minor;
    next_dest.version += 1;
    next_dest.last_event_id = Some(req.event.event_id);

    let next_src_commit = next_src.commitment().expect("next src commit");
    let next_dst_commit = next_dest.commitment().expect("next dst commit");

    if req.qc.payload.event_id != req.event.event_id
        || req.qc.payload.state_version != next_src.version
        || req.qc.payload.next_state_commitment != next_src_commit
        || req.qc.payload.dest_object_id.as_deref() != Some(next_dest.object_id.as_str())
        || req.qc.payload.dest_state_version != Some(next_dest.version)
        || req.qc.payload.dest_next_state_commitment != Some(next_dst_commit)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: Some("multi-object QC payload does not match local transitions".into()),
            }),
        );
    }

    // Enforce parent_qc_commitment causal ancestry on commit.
    let expected_parent_qc = if src.version == 0 {
        None
    } else {
        rt.highest_qc.as_ref().and_then(|q| q.commitment().ok())
    };
    if src.version > 0 && req.qc.payload.parent_qc_commitment != expected_parent_qc {
        return (
            StatusCode::CONFLICT,
            Json(CommitResponse {
                validator_id: id,
                status: "rejected",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: Some("parent_qc_commitment ancestry mismatch".into()),
            }),
        );
    }

    // 4. Atomically persist BOTH wallets + current_round + highest_qc in SQLite.
    let next_round = rt.current_round.max(req.qc.payload.round.saturating_add(1));
    if let Err(err) = rt
        .store
        .commit_replicated_pair(&next_src, &next_dest, next_round, &req.qc)
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(CommitResponse {
                validator_id: id,
                status: "unavailable",
                version: src.version,
                balance_minor: src.balance_minor,
                dest_object_id: dest.object_id,
                dest_version: dest.version,
                dest_balance_minor: dest.balance_minor,
                state_commitment: hex::encode(local_src_commit),
                current_round: rt.current_round,
                reason: Some(format!("failed to persist atomic pair: {err}")),
            }),
        );
    }

    let out_src_ver = next_src.version;
    let out_src_bal = next_src.balance_minor;
    let out_dst_id = next_dest.object_id.clone();
    let out_dst_ver = next_dest.version;
    let out_dst_bal = next_dest.balance_minor;

    rt.wallets.insert(next_src.object_id.clone(), next_src);
    rt.wallets.insert(next_dest.object_id.clone(), next_dest);
    rt.current_round = next_round;
    rt.highest_qc = Some(req.qc);

    (
        StatusCode::OK,
        Json(CommitResponse {
            validator_id: id,
            status: "committed",
            version: out_src_ver,
            balance_minor: out_src_bal,
            dest_object_id: out_dst_id,
            dest_version: out_dst_ver,
            dest_balance_minor: out_dst_bal,
            state_commitment: hex::encode(next_src_commit),
            current_round: rt.current_round,
            reason: None,
        }),
    )
}

/// Atomic timeout endpoint matching TLC `SendTimeout`:
/// 1. Reports BOTH `highest_qc` AND `last_lock` (closes TLC Bug #1).
/// 2. Atomically persists `current_round := timed_out_round + 1` in SQLite
///    BEFORE returning the signed `TimeoutVote` (closes TLC Bug #3).
async fn timeout_handler(
    State(shared): State<SharedValidator>,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut rt = shared.lock().unwrap();
    if rt.p2p_only {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "status": "rejected",
                "reason": "HTTP /timeout disabled in --p2p-only mode"
            })),
        );
    }
    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "status": "unavailable",
                "reason": "validator is simulated offline / partitioned"
            })),
        );
    }

    let timed_out_round = rt.current_round;
    let next_round = timed_out_round.saturating_add(1);
    let tv = match rt.node.sign_timeout_vote_with_lock(
        rt.epoch_id,
        timed_out_round,
        rt.highest_qc.as_ref(),
        rt.last_lock.as_ref(),
    ) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            );
        }
    };

    // Fail closed: durably persist the advanced round BEFORE returning the timeout vote!
    if let Err(err) = rt.store.save_consensus_meta("current_round", &next_round) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "status": "unavailable",
                "reason": format!("failed to persist timeout round advance: {err}")
            })),
        );
    }
    rt.current_round = next_round;

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "validator_id": rt.node.id,
            "current_round": rt.current_round,
            "timeout_vote": tv
        })),
    )
}

async fn view_change(
    State(shared): State<SharedValidator>,
    headers: HeaderMap,
    Json(req): Json<ViewChangeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mut rt = shared.lock().unwrap();
    check_admin_auth(&headers, &rt.admin_token)?;
    if let Err(err) = verify_tc_for_active_epoch(&req.tc, rt.epoch_id, &rt.committee_keys) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("invalid TimeoutCertificate: {err}")
            })),
        ));
    }
    if req.tc.payload.next_round > rt.current_round {
        rt.current_round = req.tc.payload.next_round;
        let _ = rt.store.save_consensus_meta("current_round", &rt.current_round);
    }
    Ok(Json(serde_json::json!({
        "id": rt.node.id,
        "current_round": rt.current_round,
        "leader": leader_for_round(rt.current_round, &rt.committee_ids),
    })))
}

/// Phase 1 (Propose/Vote): sign an `EpochTransitionVote` for `epoch_id -> epoch_id + 1`.
/// Rejects conflicting target committees if this node already signed a transition vote
/// for a different `to_committee_hash` at the same `from_epoch`.
async fn epoch_vote_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<EpochVoteRequest>,
) -> (StatusCode, Json<EpochVoteResponse>) {
    let mut rt = shared.lock().unwrap();
    let id = rt.node.id.clone();

    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(EpochVoteResponse {
                validator_id: id,
                from_epoch: rt.epoch_id,
                vote: None,
                status: "unavailable",
                reason: Some("validator is simulated offline / partitioned".into()),
            }),
        );
    }

    let from_hash = match committee_hash(&rt.committee_keys) {
        Ok(h) => h,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(EpochVoteResponse {
                    validator_id: id,
                    from_epoch: rt.epoch_id,
                    vote: None,
                    status: "rejected",
                    reason: Some(err.to_string()),
                }),
            );
        }
    };
    let to_hash = match committee_hash(&req.to_committee_keys) {
        Ok(h) => h,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(EpochVoteResponse {
                    validator_id: id,
                    from_epoch: rt.epoch_id,
                    vote: None,
                    status: "rejected",
                    reason: Some(format!("invalid target committee: {err}")),
                }),
            );
        }
    };

    if let Some(prev_hash) = rt.signed_epoch_votes.get(&rt.epoch_id) {
        if *prev_hash != to_hash {
            return (
                StatusCode::CONFLICT,
                Json(EpochVoteResponse {
                    validator_id: id,
                    from_epoch: rt.epoch_id,
                    vote: None,
                    status: "conflicted",
                    reason: Some(
                        "already signed an epoch transition vote for a different target committee"
                            .into(),
                    ),
                }),
            );
        }
    }

    let vote = match rt.node.sign_epoch_transition(rt.epoch_id, from_hash, to_hash) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(EpochVoteResponse {
                    validator_id: id,
                    from_epoch: rt.epoch_id,
                    vote: None,
                    status: "rejected",
                    reason: Some(err.to_string()),
                }),
            );
        }
    };

    let current_epoch = rt.epoch_id;
    let mut updated_votes = rt.signed_epoch_votes.clone();
    updated_votes.insert(current_epoch, to_hash);
    if let Err(err) = rt
        .store
        .save_consensus_meta("signed_epoch_votes", &updated_votes)
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(EpochVoteResponse {
                validator_id: id,
                from_epoch: current_epoch,
                vote: None,
                status: "unavailable",
                reason: Some(format!("failed to persist epoch vote lock: {err}")),
            }),
        );
    }
    rt.signed_epoch_votes = updated_votes;

    (
        StatusCode::OK,
        Json(EpochVoteResponse {
            validator_id: id,
            from_epoch: current_epoch,
            vote: Some(vote),
            status: "voted",
            reason: None,
        }),
    )
}

/// Phase 2–4 (Verify -> Atomic Apply -> Activate):
/// Verifies the full `EpochTransitionCertificate`, persists `epoch_id`, resets `current_round = 0`,
/// saves `active_committee_keys`, `prev_committee_keys`, and `epoch_history` durably,
/// and ONLY THEN activates the new epoch in memory.
async fn epoch_transition_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<EpochTransitionRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut rt = shared.lock().unwrap();
    let id = rt.node.id.clone();

    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "unavailable",
                "reason": "validator is simulated offline / partitioned"
            })),
        );
    }

    let from_epoch = req.etc.payload.from_epoch;
    let to_epoch = req.etc.payload.to_epoch;
    let to_hash_hex = hex::encode(req.etc.payload.to_committee_hash);
    let etc_json = match serde_json::to_string(&req.etc) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "rejected",
                    "reason": err.to_string()
                })),
            );
        }
    };

    // 1. Idempotency check: if the exact same ETC is replayed right after activation,
    //    return 200 OK `already_applied` without touching state or advancing further.
    if to_epoch == rt.epoch_id {
        if let Some(last) = rt.epoch_history.last() {
            if *last == req.etc {
                let current_hash = committee_hash(&rt.committee_keys)
                    .map(hex::encode)
                    .unwrap_or_default();
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "validator_id": id,
                        "status": "already_applied",
                        "epoch_id": rt.epoch_id,
                        "committee_hash": current_hash,
                        "current_round": rt.current_round,
                        "leader": leader_for_round(rt.current_round, &rt.committee_ids),
                    })),
                );
            }
        }
    }

    // 2. Require exact match on current active epoch (rejects stale/rollback/jump).
    if from_epoch != rt.epoch_id {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "rejected",
                "current_epoch": rt.epoch_id,
                "reason": format!(
                    "epoch mismatch: ETC from_epoch={} != node current_epoch={}",
                    from_epoch, rt.epoch_id
                )
            })),
        );
    }

    // 3. Cryptographically verify quorum, signatures, committee hashes, and consecutive step.
    if let Err(err) =
        verify_epoch_transition_certificate(&req.etc, &rt.committee_keys, &req.to_committee_keys)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "rejected",
                "reason": format!("invalid EpochTransitionCertificate: {err}")
            })),
        );
    }

    // 4. Single indivisible SQLite BEGIN IMMEDIATE transaction for ALL epoch & committee state.
    let current_keys_snapshot = rt.committee_keys.clone();
    let apply_res = rt.store.apply_epoch_transition_atomic(
        from_epoch,
        to_epoch,
        &current_keys_snapshot,
        &req.to_committee_keys,
        &to_hash_hex,
        &req.etc,
        &etc_json,
    );
    match apply_res {
        Ok(EpochTransitionApplyResult::AlreadyApplied) => {
            let current_hash = committee_hash(&rt.committee_keys)
                .map(hex::encode)
                .unwrap_or_default();
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "already_applied",
                    "epoch_id": rt.epoch_id,
                    "committee_hash": current_hash,
                    "current_round": rt.current_round,
                    "leader": leader_for_round(rt.current_round, &rt.committee_ids),
                })),
            );
        }
        Ok(EpochTransitionApplyResult::Applied) => {}
        Err(err) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "rejected",
                    "reason": format!("atomic epoch persistence failed (rolled back): {err}")
                })),
            );
        }
    }

    // 5. Activate new epoch in memory ONLY after the single atomic SQLite commit succeeded.
    let new_ids: Vec<String> = req.to_committee_keys.keys().cloned().collect();
    rt.prev_committee_keys = Some(current_keys_snapshot);
    rt.committee_keys = req.to_committee_keys;
    rt.committee_ids = new_ids;
    rt.epoch_id = to_epoch;
    rt.current_round = 0;
    rt.highest_qc = None;
    rt.epoch_history.push(req.etc);

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "validator_id": id,
            "status": "transitioned",
            "epoch_id": rt.epoch_id,
            "committee_hash": to_hash_hex,
            "current_round": rt.current_round,
            "leader": leader_for_round(rt.current_round, &rt.committee_ids),
        })),
    )
}

/// Dual-proof atomic epoch rotation (`POST /epoch/verified-transition`).
///
/// Accepts ONLY a `VerifiedEpochTransition` (never a separate caller-supplied
/// `to_committee_keys`). Independently verifies BOTH:
///   1. Incoming committee legitimacy via `ElectionProof`
///   2. Outgoing committee authorization via `EpochTransitionCertificate`
/// and applies the transition atomically via `apply_epoch_transition_atomic`.
async fn verified_epoch_transition_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<VerifiedEpochTransition>,
) -> (StatusCode, Json<serde_json::Value>) {
    let mut rt = shared.lock().unwrap();
    let id = rt.node.id.clone();

    if rt.offline {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "unavailable",
                "reason": "validator is simulated offline / partitioned"
            })),
        );
    }

    let from_epoch = req.etc.payload.from_epoch;
    let to_epoch = req.etc.payload.to_epoch;
    let etc_json = match serde_json::to_string(&req.etc) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "rejected",
                    "reason": err.to_string()
                })),
            );
        }
    };

    // 1. Idempotency check: exact same ETC already applied at current epoch.
    if to_epoch == rt.epoch_id {
        if let Some(last) = rt.epoch_history.last() {
            if *last == req.etc {
                let current_hash = committee_hash(&rt.committee_keys)
                    .map(hex::encode)
                    .unwrap_or_default();
                return (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "validator_id": id,
                        "status": "already_applied",
                        "epoch_id": rt.epoch_id,
                        "committee_hash": current_hash,
                        "current_round": rt.current_round,
                        "leader": leader_for_round(rt.current_round, &rt.committee_ids),
                    })),
                );
            }
        }
    }

    // 2. Reject stale replays, rollbacks, and epoch jumps.
    if from_epoch != rt.epoch_id {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "rejected",
                "current_epoch": rt.epoch_id,
                "reason": format!(
                    "epoch mismatch: ETC from_epoch={} != node current_epoch={}",
                    from_epoch, rt.epoch_id
                )
            })),
        );
    }

    // 3. Load authoritative outgoing committee config from local runtime state.
    let current_keys_snapshot = rt.committee_keys.clone();
    let max_churn = current_keys_snapshot.len().saturating_sub(1) / 3;
    let prev_committee =
        match CommitteeConfig::new(rt.epoch_id, current_keys_snapshot.clone(), max_churn.max(1)) {
            Ok(c) => c,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "validator_id": id,
                        "status": "rejected",
                        "reason": format!("invalid local committee config: {err}")
                    })),
                );
            }
        };

    // 4. Independent dual-proof verification (ElectionProof + ETC + cross-binding).
    if let Err(err) = verify_verified_epoch_transition(&req, &prev_committee) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "validator_id": id,
                "status": "rejected",
                "reason": format!("verified epoch transition rejected: {err}")
            })),
        );
    }

    let new_committee_keys = req.election_proof.result.elected_committee.members.clone();
    let to_hash_hex = hex::encode(req.election_proof.result.committee_hash);

    // 5. Single indivisible SQLite BEGIN IMMEDIATE transaction.
    match rt.store.apply_epoch_transition_atomic(
        from_epoch,
        to_epoch,
        &current_keys_snapshot,
        &new_committee_keys,
        &to_hash_hex,
        &req.etc,
        &etc_json,
    ) {
        Ok(EpochTransitionApplyResult::AlreadyApplied) => {
            let current_hash = committee_hash(&rt.committee_keys)
                .map(hex::encode)
                .unwrap_or_default();
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "already_applied",
                    "epoch_id": rt.epoch_id,
                    "committee_hash": current_hash,
                    "current_round": rt.current_round,
                    "leader": leader_for_round(rt.current_round, &rt.committee_ids),
                })),
            );
        }
        Ok(EpochTransitionApplyResult::Applied) => {}
        Err(err) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "validator_id": id,
                    "status": "rejected",
                    "reason": format!("atomic epoch persistence failed (rolled back): {err}")
                })),
            );
        }
    }

    // 6. Activate new epoch in memory ONLY after durable SQLite commit succeeded.
    let new_ids: Vec<String> = new_committee_keys.keys().cloned().collect();
    rt.prev_committee_keys = Some(current_keys_snapshot);
    rt.committee_keys = new_committee_keys;
    rt.committee_ids = new_ids;
    rt.epoch_id = to_epoch;
    rt.current_round = 0;
    rt.highest_qc = None;
    rt.epoch_history.push(req.etc);

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "validator_id": id,
            "status": "transitioned",
            "epoch_id": rt.epoch_id,
            "committee_hash": to_hash_hex,
            "replaced_seats": req.election_proof.result.replaced_seats,
            "current_round": rt.current_round,
            "leader": leader_for_round(rt.current_round, &rt.committee_ids),
        })),
    )
}

async fn epoch_history_handler(State(shared): State<SharedValidator>) -> Json<serde_json::Value> {
    let rt = shared.lock().unwrap();
    let active_hash = committee_hash(&rt.committee_keys)
        .map(hex::encode)
        .unwrap_or_default();
    let prev_hash = rt
        .prev_committee_keys
        .as_ref()
        .and_then(|k| committee_hash(k).ok())
        .map(hex::encode);
    Json(serde_json::json!({
        "validator_id": rt.node.id,
        "epoch_id": rt.epoch_id,
        "committee_hash": active_hash,
        "prev_committee_hash": prev_hash,
        "history": rt.epoch_history,
    }))
}

async fn inspect_qc_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<InspectQcRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let rt = shared.lock().unwrap();
    match verify_qc_for_active_epoch(
        &req.qc,
        rt.epoch_id,
        &rt.committee_keys,
        rt.prev_committee_keys.as_ref(),
        &req.expected_object_id,
    ) {
        Ok(EpochQcDisposition::ActiveEpoch) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "disposition": "active_epoch",
                "epoch_id": req.qc.epoch_id,
            })),
        ),
        Ok(EpochQcDisposition::HistoricalOnly { epoch_id }) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "disposition": "historical_only",
                "epoch_id": epoch_id,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "disposition": "rejected",
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn inspect_tc_handler(
    State(shared): State<SharedValidator>,
    Json(req): Json<InspectTcRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let rt = shared.lock().unwrap();
    match verify_tc_for_active_epoch(&req.tc, rt.epoch_id, &rt.committee_keys) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "accepted": true,
                "epoch_id": req.tc.epoch_id,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "validator_id": rt.node.id,
                "accepted": false,
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn set_fault(
    State(shared): State<SharedValidator>,
    headers: HeaderMap,
    Json(req): Json<FaultRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mut rt = shared.lock().unwrap();
    check_admin_auth(&headers, &rt.admin_token)?;
    rt.offline = req.offline;
    Ok(Json(serde_json::json!({
        "id": rt.node.id,
        "status": if rt.offline { "offline" } else { "online" }
    })))
}

async fn reset_locks(
    State(shared): State<SharedValidator>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let mut rt = shared.lock().unwrap();
    check_admin_auth(&headers, &rt.admin_token)?;
    rt.store.reset_all().expect("reset validator db");
    let wallets = genesis_wallets();
    for w in wallets.values() {
        rt.store.save_object(w).expect("save genesis wallet");
    }
    rt.wallets = wallets;
    rt.node.load_locks(BTreeMap::new());
    let (default_keys, default_ids) = trusted_committee();
    rt.committee_keys = default_keys;
    rt.committee_ids = default_ids;
    rt.prev_committee_keys = None;
    rt.signed_epoch_votes.clear();
    rt.epoch_history.clear();
    rt.epoch_id = 0;
    rt.current_round = 0;
    rt.highest_qc = None;
    rt.last_lock = None;
    rt.offline = false;
    let _ = rt.store.save_consensus_meta("epoch_id", &0u64);
    Ok(Json(serde_json::json!({
        "id": rt.node.id,
        "status": "reset"
    })))
}

#[tokio::main]
async fn main() {
    let id = parse_env_or_arg("--id", "VALIDATOR_ID", "V1");
    let addr = parse_env_or_arg("--addr", "VALIDATOR_ADDR", "127.0.0.1:9001");
    let seed_byte: u8 = parse_env_or_arg("--seed", "VALIDATOR_SEED", "11")
        .parse()
        .expect("VALIDATOR_SEED must be 0..=255");
    let default_db = format!("locks_{id}.db");
    let db_path = parse_env_or_arg("--db", "VALIDATOR_DB", &default_db);
    let epoch_id: u64 = parse_env_or_arg("--epoch", "NEXUS_EPOCH", "0")
        .parse()
        .expect("NEXUS_EPOCH must be a u64");
    let env_mode = std::env::var("NEXUS_ENV").unwrap_or_else(|_| "dev".to_string());
    let admin_token = match std::env::var("NEXUS_ADMIN_TOKEN") {
        Ok(tok) if env_mode != "production" || tok != "nexus-local-admin-dev" => tok,
        _ if env_mode == "production" => {
            panic!("NEXUS_ADMIN_TOKEN must be explicitly set to a non-default secret in production");
        }
        _ => "nexus-local-admin-dev".to_string(),
    };

    let store = SqliteStore::open(&db_path).expect("open validator db");
    // Verify structural DB integrity and contiguous epoch_history chain on EVERY startup.
    store
        .verify_integrity()
        .expect("SQLite PRAGMA integrity_check failed on startup");
    store
        .verify_epoch_history_chain()
        .expect("epoch_history chain integrity check failed on startup");
    // Enforce epoch persistence consistency: refuse to start if stored epoch differs
    // from NEXUS_EPOCH without an explicit epoch transition procedure.
    match store.load_consensus_meta::<u64>("epoch_id").expect("load epoch_id") {
        Some(stored_epoch) if stored_epoch != epoch_id => {
            panic!(
                "EPOCH MISMATCH on startup: SQLite stores epoch {stored_epoch}, but node started with epoch {epoch_id}. Explicit epoch transition required."
            );
        }
        Some(_) => {}
        None => {
            store
                .save_consensus_meta("epoch_id", &epoch_id)
                .expect("persist initial epoch_id");
        }
    }
    let mut wallets = genesis_wallets();
    for (oid, default_obj) in wallets.iter_mut() {
        match store.load_object(oid).expect("load wallet") {
            Some(existing) => *default_obj = existing,
            None => store.save_object(default_obj).expect("save genesis wallet"),
        }
    }

    let current_round: u64 = store
        .load_consensus_meta("current_round")
        .expect("load current_round")
        .unwrap_or(0);
    let highest_qc: Option<QuorumCertificate> = store
        .load_consensus_meta("highest_qc")
        .expect("load highest_qc");
    let last_lock: Option<LockedVoteRef> = store
        .load_consensus_meta("last_lock")
        .expect("load last_lock");

    let mut node = ValidatorNode::new(&id, [seed_byte; 32]);
    let locks = store.load_validator_locks(&id).expect("load validator locks");
    node.load_locks(locks);

    let (default_keys, default_ids) = trusted_committee();
    let committee_keys: BTreeMap<String, PublicKeyBytes> = store
        .load_consensus_meta("active_committee_keys")
        .expect("load active_committee_keys")
        .unwrap_or(default_keys);
    let committee_ids: Vec<String> = if committee_keys.is_empty() {
        default_ids
    } else {
        committee_keys.keys().cloned().collect()
    };
    let prev_committee_keys: Option<BTreeMap<String, PublicKeyBytes>> = store
        .load_consensus_meta("prev_committee_keys")
        .expect("load prev_committee_keys");
    let signed_epoch_votes: BTreeMap<u64, crypto::Digest> = store
        .load_consensus_meta("signed_epoch_votes")
        .expect("load signed_epoch_votes")
        .unwrap_or_default();
    let epoch_history: Vec<EpochTransitionCertificate> = store
        .load_consensus_meta("epoch_history")
        .expect("load epoch_history")
        .unwrap_or_default();
    let (_, approver_public_key) = keypair_from_seed([99u8; 32]);

    let p2p_only = parse_env_or_arg("--p2p-only", "NEXUS_P2P_ONLY", "0") == "1"
        || std::env::args().any(|a| a == "--p2p-only");
    let shared: SharedValidator = Arc::new(Mutex::new(ValidatorRuntime {
        node,
        store,
        wallets,
        policy: authoritative_policy(),
        committee_keys,
        committee_ids,
        prev_committee_keys,
        signed_epoch_votes,
        epoch_history,
        approver_public_key,
        admin_token,
        epoch_id,
        current_round,
        highest_qc,
        last_lock,
        offline: false,
        p2p_only,
    }));

    let app = Router::new()
        .route("/health", get(health))
        .route("/state", get(get_state))
        .route("/vote", post(vote_handler))
        .route("/timeout", post(timeout_handler))
        .route("/commit", post(commit_handler))
        .route("/epoch/vote", post(epoch_vote_handler))
        .route("/epoch/transition", post(epoch_transition_handler))
        .route("/epoch/verified-transition", post(verified_epoch_transition_handler))
        .route("/epoch/history", get(epoch_history_handler))
        .route("/qc/inspect", post(inspect_qc_handler))
        .route("/tc/inspect", post(inspect_tc_handler))
        .route("/admin/view-change", post(view_change))
        .route("/admin/fault", post(set_fault))
        .route("/admin/reset", post(reset_locks))
        .with_state(shared);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind validator address");

    println!("[{id}] listening on http://{addr} (db: {db_path}, round: {current_round})");
    axum::serve(listener, app).await.expect("serve validator");
}
