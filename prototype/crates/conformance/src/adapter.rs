//! Trace adapter normalizing concrete Rust protocol objects into canonical
//! `NexusConsensus_Epoch.tla` actions and snapshots.
//!
//! Security property: unknown or rogue `committee_hash` digests are NEVER
//! silently aliased to `CommitteeHash(e) = e + 100`. They are assigned distinct
//! sentinel IDs (`>= 9000`) so the differential checker catches substitutions.

use crate::trace::{
    CanonicalAction, CanonicalTrace, CommitRef, LockRef, NodeStateSnapshot, QcRef,
};
use admission::VerifiedEpochTransition;
use certificates::{EpochTransitionCertificate, EpochTransitionVote, QuorumCertificate, Vote};
use crypto::Digest;
use std::collections::{BTreeMap, BTreeSet};

pub const ROGUE_HASH_BASE: u64 = 9000;

/// Abstract `CommitteeHash(e) == e + 100` from `NexusConsensus_Epoch.tla`.
pub fn tla_committee_hash(epoch: u64) -> u64 {
    epoch + 100
}

#[derive(Debug, Default)]
pub struct TraceAdapter {
    event_symbols: BTreeMap<Digest, String>,
    committee_hashes: BTreeMap<Digest, u64>,
    next_event_idx: u64,
    next_rogue_hash: u64,
}

impl TraceAdapter {
    pub fn new() -> Self {
        Self {
            event_symbols: BTreeMap::new(),
            committee_hashes: BTreeMap::new(),
            next_event_idx: 1,
            next_rogue_hash: ROGUE_HASH_BASE,
        }
    }

    /// Bind an authentic per-epoch `committee_hash` digest to TLA+ `CommitteeHash(epoch)`.
    pub fn register_epoch_committee_hash(&mut self, epoch: u64, hash: Digest) {
        self.committee_hashes.insert(hash, tla_committee_hash(epoch));
    }

    /// Deterministically intern a 32-byte event digest to `"e1"`, `"e2"`, ...
    pub fn event_symbol(&mut self, event_id: Digest) -> String {
        if let Some(sym) = self.event_symbols.get(&event_id) {
            return sym.clone();
        }
        let sym = format!("e{}", self.next_event_idx);
        self.next_event_idx += 1;
        self.event_symbols.insert(event_id, sym.clone());
        sym
    }

    /// Map a concrete `committee_hash` digest to its TLA+ integer ID.
    /// Unregistered/rogue hashes receive a unique sentinel `>= 9000`.
    pub fn map_committee_hash(&mut self, hash: Digest) -> u64 {
        if let Some(&id) = self.committee_hashes.get(&hash) {
            return id;
        }
        let id = self.next_rogue_hash;
        self.next_rogue_hash += 1;
        self.committee_hashes.insert(hash, id);
        id
    }

    pub fn registered_events(&self) -> BTreeSet<String> {
        self.event_symbols.values().cloned().collect()
    }

    pub fn adapt_vote(&mut self, vote: &Vote, is_byzantine: bool) -> CanonicalAction {
        let ev = self.event_symbol(vote.payload.event_id);
        if is_byzantine {
            CanonicalAction::ByzantineVote {
                validator: vote.validator_id.clone(),
                epoch: vote.payload.epoch_id,
                version: vote.payload.state_version,
                round: vote.payload.round,
                event: ev,
            }
        } else {
            CanonicalAction::HonestVote {
                validator: vote.validator_id.clone(),
                epoch: vote.payload.epoch_id,
                version: vote.payload.state_version,
                round: vote.payload.round,
                event: ev,
            }
        }
    }

    pub fn adapt_qc(&mut self, qc: &QuorumCertificate) -> CanonicalAction {
        let ev = self.event_symbol(qc.payload.event_id);
        let quorum = qc.votes.iter().map(|v| v.validator_id.clone()).collect();
        CanonicalAction::FormQc {
            epoch: qc.epoch_id,
            version: qc.payload.state_version,
            round: qc.payload.round,
            event: ev,
            quorum,
        }
    }

    pub fn adapt_commit(
        &mut self,
        validator: impl Into<String>,
        qc: &QuorumCertificate,
        committee_hash: Digest,
    ) -> CanonicalAction {
        let ev = self.event_symbol(qc.payload.event_id);
        let c_hash = self.map_committee_hash(committee_hash);
        CanonicalAction::Commit {
            validator: validator.into(),
            epoch: qc.epoch_id,
            version: qc.payload.state_version,
            round: qc.payload.round,
            event: ev,
            committee_hash: c_hash,
        }
    }

    pub fn adapt_epoch_transition_vote(
        &mut self,
        vote: &EpochTransitionVote,
        is_byzantine: bool,
    ) -> CanonicalAction {
        let from_hash = self.map_committee_hash(vote.payload.from_committee_hash);
        let to_hash = self.map_committee_hash(vote.payload.to_committee_hash);
        if is_byzantine {
            CanonicalAction::ByzantineEpochTransitionVote {
                validator: vote.validator_id.clone(),
                from_epoch: vote.payload.from_epoch,
                to_epoch: vote.payload.to_epoch,
                from_hash,
                to_hash,
            }
        } else {
            CanonicalAction::SendEpochTransitionVote {
                validator: vote.validator_id.clone(),
                from_epoch: vote.payload.from_epoch,
                to_epoch: vote.payload.to_epoch,
                from_hash,
                to_hash,
            }
        }
    }

    pub fn adapt_etc(&mut self, etc: &EpochTransitionCertificate) -> CanonicalAction {
        let from_hash = self.map_committee_hash(etc.payload.from_committee_hash);
        let to_hash = self.map_committee_hash(etc.payload.to_committee_hash);
        let quorum = etc.votes.iter().map(|v| v.validator_id.clone()).collect();
        CanonicalAction::FormEtc {
            from_epoch: etc.payload.from_epoch,
            to_epoch: etc.payload.to_epoch,
            from_hash,
            to_hash,
            quorum,
        }
    }

    pub fn adapt_advance_epoch(
        &mut self,
        validator: impl Into<String>,
        tx: &VerifiedEpochTransition,
    ) -> CanonicalAction {
        let from_hash = self.map_committee_hash(tx.etc.payload.from_committee_hash);
        let to_hash = self.map_committee_hash(tx.etc.payload.to_committee_hash);
        CanonicalAction::AdvanceEpoch {
            validator: validator.into(),
            from_epoch: tx.etc.payload.from_epoch,
            to_epoch: tx.etc.payload.to_epoch,
            from_hash,
            to_hash,
        }
    }

    pub fn adapt_snapshot(
        &mut self,
        epoch: u64,
        round: u64,
        active_committee_hash: Digest,
        locked: Option<(u64, u64, u64, Digest)>,
        highest_qc: Option<&QuorumCertificate>,
        committed: &[(u64, u64, Digest)],
    ) -> NodeStateSnapshot {
        let c_hash = self.map_committee_hash(active_committee_hash);
        let locked_ref = locked.map(|(le, lv, lr, ev_id)| LockRef {
            epoch: le,
            ver: lv,
            r: lr,
            ev: self.event_symbol(ev_id),
        });
        let hqc_ref = highest_qc.map(|qc| QcRef {
            epoch: qc.epoch_id,
            ver: qc.payload.state_version,
            r: qc.payload.round,
            ev: self.event_symbol(qc.payload.event_id),
        });
        let committed_set = committed
            .iter()
            .map(|(ce, cv, ev_id)| CommitRef {
                epoch: *ce,
                ver: *cv,
                ev: self.event_symbol(*ev_id),
            })
            .collect();
        NodeStateSnapshot {
            epoch,
            round,
            committee_hash: c_hash,
            locked: locked_ref,
            highest_qc: hqc_ref,
            committed: committed_set,
        }
    }
}

/// Export a canonical trace as a human-auditable TLA+ trace comment/module referencing
/// the unmodified `NexusConsensus_Epoch` specification.
pub fn render_tla_trace_module(trace: &CanonicalTrace) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "(* Generated Rust->TLA+ Differential Trace: {} *)\n",
        trace.name
    ));
    out.push_str("(* Reference Model: prototype/formal/NexusConsensus_Epoch.tla (UNMODIFIED) *)\n");
    out.push_str(&format!("(* Steps: {} *)\n", trace.steps.len()));
    for step in &trace.steps {
        let action_str = match &step.action {
            CanonicalAction::HonestVote {
                validator,
                epoch,
                version,
                round,
                event,
            } => format!("HonestVote(\"{validator}\", {epoch}, {version}, {round}, \"{event}\")"),
            CanonicalAction::ByzantineVote {
                validator,
                epoch,
                version,
                round,
                event,
            } => format!("ByzantineVote(\"{validator}\", {epoch}, {version}, {round}, \"{event}\")"),
            CanonicalAction::FormQc {
                epoch,
                version,
                round,
                event,
                quorum,
            } => {
                let q = quorum
                    .iter()
                    .map(|v| format!("\"{v}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("FormQC({epoch}, {version}, {round}, \"{event}\", {{{q}}})")
            }
            CanonicalAction::Commit {
                validator,
                epoch,
                version,
                round,
                event,
                committee_hash,
            } => format!(
                "Commit(\"{validator}\", [epoch |-> {epoch}, ver |-> {version}, r |-> {round}, ev |-> \"{event}\", cHash |-> {committee_hash}])"
            ),
            CanonicalAction::SendEpochTransitionVote {
                validator,
                from_epoch,
                to_epoch,
                ..
            } => format!("SendEpochTransitionVote(\"{validator}\") (* {from_epoch}->{to_epoch} *)"),
            CanonicalAction::ByzantineEpochTransitionVote {
                validator,
                from_epoch,
                to_epoch,
                ..
            } => format!("ByzantineEpochTransitionVote(\"{validator}\", {from_epoch}, {to_epoch})"),
            CanonicalAction::FormEtc {
                from_epoch,
                to_epoch,
                quorum,
                ..
            } => {
                let q = quorum
                    .iter()
                    .map(|v| format!("\"{v}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("FormETC({from_epoch}, {to_epoch}, {{{q}}})")
            }
            CanonicalAction::AdvanceEpoch {
                validator,
                from_epoch,
                to_epoch,
                from_hash,
                to_hash,
            } => format!(
                "AdvanceEpoch(\"{validator}\", [fromEpoch |-> {from_epoch}, toEpoch |-> {to_epoch}, fromHash |-> {from_hash}, toHash |-> {to_hash}])"
            ),
            CanonicalAction::CrashAndRestart { validator, snapshot } => format!(
                "CrashAndRestart(\"{validator}\") (* epoch={}, round={}, hash={} *)",
                snapshot.epoch, snapshot.round, snapshot.committee_hash
            ),
        };
        out.push_str(&format!("Step {}: {}\n", step.seq, action_str));
    }
    out
}
