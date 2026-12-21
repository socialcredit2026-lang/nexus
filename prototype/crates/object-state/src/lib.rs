//! Object-centric state machine and deterministic transition validation
//! (Whitepaper IT Sec. 2.3 & 12.4).

use canonical_encoding::{encode_canonical, EncodingError};
use crypto::{domain_hash, Digest, PublicKeyBytes};
use event_model::{EventError, SignedEvent};
use policy_engine::{AgentPolicy, PolicyError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const STATE_DOMAIN: &str = "NEXUS:STATE:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectState {
    pub object_id: String,
    pub owner_public_key: PublicKeyBytes,
    pub asset: String,
    pub balance_minor: u64,
    pub spent_today_minor: u64,
    pub version: u64,
    pub last_event_id: Option<Digest>,
    pub used_nonces: BTreeSet<u64>,
}

#[derive(Debug, Error)]
pub enum ValidationError {
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    #[error(transparent)]
    Event(#[from] EventError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error("object id mismatch: expected {expected}, got {got}")]
    ObjectIdMismatch { expected: String, got: String },
    #[error("actor is not the owner of this object")]
    UnauthorizedActor,
    #[error("expected state version {expected}, got {got}")]
    StaleVersion { expected: u64, got: u64 },
    #[error("previous state commitment mismatch")]
    CommitmentMismatch,
    #[error("invalid causal_references: {0}")]
    InvalidCausalReferences(String),
    #[error("replay detected: nonce {0} was already used")]
    ReplayNonce(u64),
    #[error("insufficient balance: available {available}, requested {requested}")]
    InsufficientBalance { available: u64, requested: u64 },
    #[error("transfer amount must be greater than zero")]
    ZeroAmount,
}

impl ObjectState {
    pub fn new(
        object_id: impl Into<String>,
        owner_public_key: PublicKeyBytes,
        asset: impl Into<String>,
        balance_minor: u64,
    ) -> Self {
        Self {
            object_id: object_id.into(),
            owner_public_key,
            asset: asset.into(),
            balance_minor,
            spent_today_minor: 0,
            version: 0,
            last_event_id: None,
            used_nonces: BTreeSet::new(),
        }
    }

    pub fn commitment(&self) -> Result<Digest, EncodingError> {
        let bytes = encode_canonical(self)?;
        Ok(domain_hash(STATE_DOMAIN, &bytes))
    }
}

/// Deterministic state-transition function matching Whitepaper IT Sec. 12.4.
pub fn validate_transition(
    state: &ObjectState,
    event: &SignedEvent,
    policy: &AgentPolicy,
    now_unix: u64,
    human_approved: bool,
) -> Result<ObjectState, ValidationError> {
    // 1. Canonical encoding + event_id + Ed25519 signature check
    event.verify_structure_and_signature()?;

    // 2. Object identity & authorization
    if event.body.object_id != state.object_id {
        return Err(ValidationError::ObjectIdMismatch {
            expected: state.object_id.clone(),
            got: event.body.object_id.clone(),
        });
    }
    if event.body.actor_public_key != state.owner_public_key {
        return Err(ValidationError::UnauthorizedActor);
    }

    // 3. Policy authorization (external deterministic engine)
    policy.authorize(event, state.spent_today_minor, now_unix, human_approved)?;

    // 4. Replay protection, version, and previous commitment
    if state.used_nonces.contains(&event.body.nonce) {
        return Err(ValidationError::ReplayNonce(event.body.nonce));
    }
    if event.body.expected_state_version != state.version {
        return Err(ValidationError::StaleVersion {
            expected: state.version,
            got: event.body.expected_state_version,
        });
    }
    let current_commitment = state.commitment()?;
    if event.body.previous_state_commitment != current_commitment {
        return Err(ValidationError::CommitmentMismatch);
    }

    // 4b. Causal DAG predecessor validation
    let mut seen_refs = BTreeSet::new();
    for r in &event.body.causal_references {
        if *r == event.event_id {
            return Err(ValidationError::InvalidCausalReferences(
                "event cannot reference itself".into(),
            ));
        }
        if !seen_refs.insert(*r) {
            return Err(ValidationError::InvalidCausalReferences(
                "duplicate causal reference".into(),
            ));
        }
    }
    match state.last_event_id {
        None => {
            if !event.body.causal_references.is_empty() {
                return Err(ValidationError::InvalidCausalReferences(
                    "genesis transition (v0) must have empty causal_references".into(),
                ));
            }
        }
        Some(prev_event_id) => {
            if !seen_refs.contains(&prev_event_id) {
                return Err(ValidationError::InvalidCausalReferences(
                    "missing immediate causal predecessor event_id".into(),
                ));
            }
        }
    }

    // 5. Domain preconditions
    let amount = event.body.operation.amount_minor;
    if amount == 0 {
        return Err(ValidationError::ZeroAmount);
    }
    if state.balance_minor < amount {
        return Err(ValidationError::InsufficientBalance {
            available: state.balance_minor,
            requested: amount,
        });
    }

    // 6. Apply deterministic transition
    let mut next = state.clone();
    next.balance_minor -= amount;
    next.spent_today_minor = next.spent_today_minor.saturating_add(amount);
    next.version += 1;
    next.last_event_id = Some(event.event_id);
    next.used_nonces.insert(event.body.nonce);
    Ok(next)
}
