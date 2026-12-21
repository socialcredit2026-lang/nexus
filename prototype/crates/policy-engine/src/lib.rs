//! Deterministic policy engine external to AI models (Whitepaper IT Sec. 8.2 / EN Sec. 9).

use canonical_encoding::{encode_canonical, EncodingError};
use crypto::{domain_hash, Digest};
use event_model::SignedEvent;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const POLICY_DOMAIN: &str = "NEXUS:POLICY:v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub policy_id: String,
    pub asset: String,
    pub daily_limit_minor: u64,
    pub per_transaction_limit_minor: u64,
    pub allowed_categories: BTreeSet<String>,
    pub allow_unknown_recipients: bool,
    pub allowed_recipients: BTreeSet<String>,
    pub human_approval_above_minor: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy id mismatch: expected {expected}, got {got}")]
    PolicyIdMismatch { expected: String, got: String },
    #[error("policy commitment mismatch: event was not bound to the authoritative policy")]
    PolicyCommitmentMismatch,
    #[error("policy encoding error: {0}")]
    Encoding(String),
    #[error("policy expired at unix {expired_at}, current time {now}")]
    Expired { expired_at: u64, now: u64 },
    #[error("asset not allowed: expected {expected}, got {got}")]
    InvalidAsset { expected: String, got: String },
    #[error("category '{0}' is not allowed by policy")]
    CategoryNotAllowed(String),
    #[error("recipient '{0}' is not permitted by policy")]
    RecipientNotAllowed(String),
    #[error("amount {amount} exceeds per-transaction limit {limit}")]
    PerTxLimitExceeded { amount: u64, limit: u64 },
    #[error("projected daily spend {projected} exceeds daily limit {limit}")]
    DailyLimitExceeded { projected: u64, limit: u64 },
    #[error("amount {amount} requires explicit human approval (threshold {threshold})")]
    HumanApprovalRequired { amount: u64, threshold: u64 },
}

impl AgentPolicy {
    /// Deterministic domain-separated commitment over the canonical policy definition.
    pub fn commitment(&self) -> Result<Digest, EncodingError> {
        let bytes = encode_canonical(self)?;
        Ok(domain_hash(POLICY_DOMAIN, &bytes))
    }

    pub fn authorize(
        &self,
        event: &SignedEvent,
        spent_today_minor: u64,
        now_unix: u64,
        human_approved: bool,
    ) -> Result<(), PolicyError> {
        let op = &event.body.operation;

        if event.body.policy_id != self.policy_id {
            return Err(PolicyError::PolicyIdMismatch {
                expected: self.policy_id.clone(),
                got: event.body.policy_id.clone(),
            });
        }
        let expected_commitment = self
            .commitment()
            .map_err(|e| PolicyError::Encoding(e.to_string()))?;
        if event.body.policy_commitment != expected_commitment {
            return Err(PolicyError::PolicyCommitmentMismatch);
        }
        if now_unix > self.expires_at_unix {
            return Err(PolicyError::Expired {
                expired_at: self.expires_at_unix,
                now: now_unix,
            });
        }
        if op.asset != self.asset {
            return Err(PolicyError::InvalidAsset {
                expected: self.asset.clone(),
                got: op.asset.clone(),
            });
        }
        if !self.allowed_categories.contains(&op.category) {
            return Err(PolicyError::CategoryNotAllowed(op.category.clone()));
        }
        if !self.allow_unknown_recipients && !self.allowed_recipients.contains(&op.recipient) {
            return Err(PolicyError::RecipientNotAllowed(op.recipient.clone()));
        }
        if op.amount_minor > self.per_transaction_limit_minor {
            return Err(PolicyError::PerTxLimitExceeded {
                amount: op.amount_minor,
                limit: self.per_transaction_limit_minor,
            });
        }
        let projected = spent_today_minor.saturating_add(op.amount_minor);
        if projected > self.daily_limit_minor {
            return Err(PolicyError::DailyLimitExceeded {
                projected,
                limit: self.daily_limit_minor,
            });
        }
        if op.amount_minor > self.human_approval_above_minor && !human_approved {
            return Err(PolicyError::HumanApprovalRequired {
                amount: op.amount_minor,
                threshold: self.human_approval_above_minor,
            });
        }
        Ok(())
    }
}
