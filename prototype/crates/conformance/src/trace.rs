//! Canonical, deterministic Rust event trace and state snapshot format.
//!
//! Mirrors the state variables and action vocabulary of
//! `prototype/formal/NexusConsensus_Epoch.tla` so every intermediate step
//! (not only the final state) can be checked differentially.

use canonical_encoding::encode_canonical;
use crypto::{domain_hash, Digest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const TRACE_DOMAIN: &str = "NEXUS:CONFORMANCE_TRACE:v1";

/// Model configuration parameters matching `NexusConsensus_Epoch.tla` constants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelParams {
    pub validators: BTreeSet<String>,
    pub byzantine: BTreeSet<String>,
    pub f: usize,
    pub quorum_size: usize,
    pub events: BTreeSet<String>,
    pub max_epoch: u64,
    pub max_round: u64,
    pub max_version: u64,
}

impl ModelParams {
    pub fn default_4_validators(events: impl IntoIterator<Item = String>) -> Self {
        let validators = ["V1", "V2", "V3", "V4"]
            .into_iter()
            .map(String::from)
            .collect();
        Self {
            validators,
            byzantine: BTreeSet::new(),
            f: 1,
            quorum_size: 3,
            events: events.into_iter().collect(),
            max_epoch: 3,
            max_round: 4,
            max_version: 4,
        }
    }

    pub fn honest(&self) -> BTreeSet<String> {
        self.validators.difference(&self.byzantine).cloned().collect()
    }
}

/// Abstract lock record matching TLA+ `[epoch, ver, r, ev]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LockRef {
    pub epoch: u64,
    pub ver: u64,
    pub r: u64,
    pub ev: String,
}

/// Abstract QC reference matching TLA+ `[epoch, ver, r, ev]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct QcRef {
    pub epoch: u64,
    pub ver: u64,
    pub r: u64,
    pub ev: String,
}

/// Abstract committed transition matching TLA+ `[epoch, ver, ev]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommitRef {
    pub epoch: u64,
    pub ver: u64,
    pub ev: String,
}

/// Normalized per-validator durable/runtime state snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStateSnapshot {
    pub epoch: u64,
    pub round: u64,
    pub committee_hash: u64,
    pub locked: Option<LockRef>,
    pub highest_qc: Option<QcRef>,
    pub committed: BTreeSet<CommitRef>,
}

/// Canonical actions matching `NexusConsensus_Epoch.tla` `Next`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalAction {
    HonestVote {
        validator: String,
        epoch: u64,
        version: u64,
        round: u64,
        event: String,
    },
    ByzantineVote {
        validator: String,
        epoch: u64,
        version: u64,
        round: u64,
        event: String,
    },
    FormQc {
        epoch: u64,
        version: u64,
        round: u64,
        event: String,
        quorum: BTreeSet<String>,
    },
    Commit {
        validator: String,
        epoch: u64,
        version: u64,
        round: u64,
        event: String,
        committee_hash: u64,
    },
    SendEpochTransitionVote {
        validator: String,
        from_epoch: u64,
        to_epoch: u64,
        from_hash: u64,
        to_hash: u64,
    },
    ByzantineEpochTransitionVote {
        validator: String,
        from_epoch: u64,
        to_epoch: u64,
        from_hash: u64,
        to_hash: u64,
    },
    FormEtc {
        from_epoch: u64,
        to_epoch: u64,
        from_hash: u64,
        to_hash: u64,
        quorum: BTreeSet<String>,
    },
    AdvanceEpoch {
        validator: String,
        from_epoch: u64,
        to_epoch: u64,
        from_hash: u64,
        to_hash: u64,
    },
    CrashAndRestart {
        validator: String,
        snapshot: NodeStateSnapshot,
    },
}

/// One recorded runtime transition with optional post-step concrete state snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub seq: u64,
    pub action: CanonicalAction,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub post_snapshots: BTreeMap<String, NodeStateSnapshot>,
}

/// Full ordered canonical trace produced by the Rust runtime or adversarial corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalTrace {
    pub name: String,
    pub params: ModelParams,
    pub steps: Vec<TraceStep>,
}

impl CanonicalTrace {
    pub fn new(name: impl Into<String>, params: ModelParams) -> Self {
        Self {
            name: name.into(),
            params,
            steps: Vec::new(),
        }
    }

    pub fn push(&mut self, action: CanonicalAction) {
        let seq = self.steps.len() as u64;
        self.steps.push(TraceStep {
            seq,
            action,
            post_snapshots: BTreeMap::new(),
        });
    }

    pub fn push_with_snapshot(
        &mut self,
        action: CanonicalAction,
        validator: impl Into<String>,
        snapshot: NodeStateSnapshot,
    ) {
        let seq = self.steps.len() as u64;
        let mut post_snapshots = BTreeMap::new();
        post_snapshots.insert(validator.into(), snapshot);
        self.steps.push(TraceStep {
            seq,
            action,
            post_snapshots,
        });
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deterministic domain-separated digest of the canonical trace.
    pub fn digest(&self) -> Result<Digest, String> {
        let bytes = encode_canonical(self).map_err(|e| e.to_string())?;
        Ok(domain_hash(TRACE_DOMAIN, &bytes))
    }
}
