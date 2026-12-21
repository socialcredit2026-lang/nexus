//! Differential replay engine and safety-invariant checker implementing
//! `prototype/formal/NexusConsensus_Epoch.tla` verbatim.
//!
//! Checks BOTH:
//!   - Every intermediate transition's preconditions (no forbidden Rust transitions)
//!   - All invariants after every single step:
//!       1. `HonestNonEquivocation`
//!       2. `NoEpochJump`
//!       3. `NoCrossEpochCommit`
//!       4. `CommitSafety`
//!       5. `CrashRecoveryEquivalence`
//!   - Explicit `post_snapshots` comparison (intermediate state conformance)

use crate::adapter::tla_committee_hash;
use crate::trace::{
    CanonicalAction, CanonicalTrace, CommitRef, LockRef, ModelParams, NodeStateSnapshot, QcRef,
};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VoteMsg {
    pub from: String,
    pub epoch: u64,
    pub ver: u64,
    pub r: u64,
    pub ev: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EtcVoteMsg {
    pub from: String,
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub from_hash: u64,
    pub to_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct QcMsg {
    pub epoch: u64,
    pub ver: u64,
    pub r: u64,
    pub ev: String,
    pub c_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EtcCert {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub from_hash: u64,
    pub to_hash: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConformanceError {
    #[error("step {seq}: transition rejected by TLA+ precondition: {reason}")]
    TransitionRejected { seq: u64, reason: String },
    #[error("step {seq}: invariant violated [{invariant}]: {detail}")]
    InvariantViolation {
        seq: u64,
        invariant: &'static str,
        detail: String,
    },
    #[error("step {seq}: snapshot mismatch for {validator}: {detail}")]
    SnapshotMismatch {
        seq: u64,
        validator: String,
        detail: String,
    },
    #[error("invalid model parameters: {0}")]
    InvalidParams(String),
}

#[derive(Debug, Clone)]
pub struct CheckReport {
    pub trace_name: String,
    pub steps_checked: usize,
    pub final_epochs: BTreeMap<String, u64>,
    pub final_rounds: BTreeMap<String, u64>,
    pub final_commits: BTreeMap<String, usize>,
    pub explicit_abstraction_notes: Vec<String>,
}

/// Exact in-memory state machine mirroring `NexusConsensus_Epoch.tla`.
#[derive(Debug, Clone)]
pub struct TlaEpochModel {
    pub params: ModelParams,
    pub epoch: BTreeMap<String, u64>,
    pub round: BTreeMap<String, u64>,
    pub locked: BTreeMap<String, Option<LockRef>>,
    pub highest_qc: BTreeMap<String, Option<QcRef>>,
    pub committed: BTreeMap<String, BTreeSet<CommitRef>>,
    pub vote_msgs: BTreeSet<VoteMsg>,
    pub etc_msgs: BTreeSet<EtcVoteMsg>,
    pub qcs: BTreeSet<QcMsg>,
    pub etcs: BTreeSet<EtcCert>,
    pub abstraction_notes: BTreeSet<String>,
}

impl TlaEpochModel {
    pub fn init(params: ModelParams) -> Result<Self, ConformanceError> {
        if !params.byzantine.is_subset(&params.validators) {
            return Err(ConformanceError::InvalidParams(
                "Byzantine must be subset of Validators".into(),
            ));
        }
        if params.validators.len() != 3 * params.f + 1 {
            return Err(ConformanceError::InvalidParams(
                "Cardinality(Validators) must equal 3*F + 1".into(),
            ));
        }
        if params.byzantine.len() > params.f {
            return Err(ConformanceError::InvalidParams(
                "Cardinality(Byzantine) must be <= F".into(),
            ));
        }
        if params.quorum_size != 2 * params.f + 1 {
            return Err(ConformanceError::InvalidParams(
                "QuorumSize must equal 2*F + 1".into(),
            ));
        }

        let mut epoch = BTreeMap::new();
        let mut round = BTreeMap::new();
        let mut locked = BTreeMap::new();
        let mut highest_qc = BTreeMap::new();
        let mut committed = BTreeMap::new();
        for v in &params.validators {
            epoch.insert(v.clone(), 0);
            round.insert(v.clone(), 0);
            locked.insert(v.clone(), None);
            highest_qc.insert(v.clone(), None);
            committed.insert(v.clone(), BTreeSet::new());
        }
        Ok(Self {
            params,
            epoch,
            round,
            locked,
            highest_qc,
            committed,
            vote_msgs: BTreeSet::new(),
            etc_msgs: BTreeSet::new(),
            qcs: BTreeSet::new(),
            etcs: BTreeSet::new(),
            abstraction_notes: BTreeSet::new(),
        })
    }

    fn is_honest(&self, v: &str) -> bool {
        self.params.validators.contains(v) && !self.params.byzantine.contains(v)
    }

    fn is_byzantine(&self, v: &str) -> bool {
        self.params.byzantine.contains(v)
    }

    fn has_voted_at(&self, v: &str, e: u64, ver: u64, r: u64) -> bool {
        self.vote_msgs
            .iter()
            .any(|m| m.from == v && m.epoch == e && m.ver == ver && m.r == r)
    }

    fn safe_to_vote(&self, v: &str, e: u64, ver: u64, r: u64, ev: &str) -> Result<(), String> {
        let cur_e = *self
            .epoch
            .get(v)
            .ok_or_else(|| format!("unknown validator {v}"))?;
        let cur_r = self.round[v];
        if e != cur_e {
            return Err(format!("vote epoch {e} != active epoch {cur_e} for {v}"));
        }
        if r < cur_r {
            return Err(format!("stale round {r} < current round {cur_r} for {v}"));
        }
        if self.has_voted_at(v, e, ver, r) {
            return Err(format!(
                "equivocation: {v} already voted at (epoch={e}, ver={ver}, round={r})"
            ));
        }
        if let Some(ref lock) = self.locked[v] {
            let ok = lock.epoch < e
                || (lock.epoch == e && lock.ver < ver)
                || (lock.epoch == e && lock.ver == ver && lock.ev == ev);
            if !ok {
                return Err(format!(
                    "lock violation for {v}: locked at ({}, {}, {}) != ({e}, {ver}, {ev})",
                    lock.epoch, lock.ver, lock.ev
                ));
            }
        }
        Ok(())
    }

    pub fn apply_step(&mut self, seq: u64, action: &CanonicalAction) -> Result<(), ConformanceError> {
        let rej = |reason: String| ConformanceError::TransitionRejected { seq, reason };
        match action {
            CanonicalAction::HonestVote {
                validator,
                epoch,
                version,
                round,
                event,
            } => {
                if !self.is_honest(validator) {
                    return Err(rej(format!("{validator} is not an honest validator")));
                }
                if *epoch > self.params.max_epoch
                    || *version == 0
                    || *version > self.params.max_version
                    || *round > self.params.max_round
                {
                    return Err(rej("vote parameters out of model bounds".into()));
                }
                self.safe_to_vote(validator, *epoch, *version, *round, event)
                    .map_err(rej)?;
                let msg = VoteMsg {
                    from: validator.clone(),
                    epoch: *epoch,
                    ver: *version,
                    r: *round,
                    ev: event.clone(),
                };
                self.vote_msgs.insert(msg);
                self.locked.insert(
                    validator.clone(),
                    Some(LockRef {
                        epoch: *epoch,
                        ver: *version,
                        r: *round,
                        ev: event.clone(),
                    }),
                );
                self.round.insert(validator.clone(), *round);
            }
            CanonicalAction::ByzantineVote {
                validator,
                epoch,
                version,
                round,
                event,
            } => {
                if !self.is_byzantine(validator) {
                    return Err(rej(format!("{validator} is not declared Byzantine")));
                }
                self.vote_msgs.insert(VoteMsg {
                    from: validator.clone(),
                    epoch: *epoch,
                    ver: *version,
                    r: *round,
                    ev: event.clone(),
                });
            }
            CanonicalAction::FormQc {
                epoch,
                version,
                round,
                event,
                quorum,
            } => {
                if quorum.len() < self.params.quorum_size {
                    return Err(rej(format!(
                        "insufficient QC quorum: got {}, need {}",
                        quorum.len(),
                        self.params.quorum_size
                    )));
                }
                for v in quorum {
                    if !self.params.validators.contains(v) {
                        return Err(rej(format!("unknown QC signer {v}")));
                    }
                    let msg = VoteMsg {
                        from: v.clone(),
                        epoch: *epoch,
                        ver: *version,
                        r: *round,
                        ev: event.clone(),
                    };
                    if !self.vote_msgs.contains(&msg) {
                        return Err(rej(format!(
                            "missing VoteMsg for QC signer {v} at (epoch={epoch}, ver={version}, r={round}, ev={event})"
                        )));
                    }
                }
                self.qcs.insert(QcMsg {
                    epoch: *epoch,
                    ver: *version,
                    r: *round,
                    ev: event.clone(),
                    c_hash: tla_committee_hash(*epoch),
                });
            }
            CanonicalAction::Commit {
                validator,
                epoch,
                version,
                round,
                event,
                committee_hash,
            } => {
                if !self.is_honest(validator) {
                    return Err(rej(format!("{validator} is not an honest validator")));
                }
                let active_e = self.epoch[validator];
                if *epoch != active_e {
                    return Err(rej(format!(
                        "cross-epoch commit rejected: qc_epoch={epoch} != active_epoch={active_e}"
                    )));
                }
                let expected_hash = tla_committee_hash(active_e);
                if *committee_hash != expected_hash {
                    return Err(rej(format!(
                        "committee_hash mismatch on commit: got {committee_hash}, expected {expected_hash}"
                    )));
                }
                let qc = QcMsg {
                    epoch: *epoch,
                    ver: *version,
                    r: *round,
                    ev: event.clone(),
                    c_hash: *committee_hash,
                };
                if !self.qcs.contains(&qc) {
                    return Err(rej("Commit references QC not present in qcs".into()));
                }
                let c_ref = CommitRef {
                    epoch: *epoch,
                    ver: *version,
                    ev: event.clone(),
                };
                self.committed.get_mut(validator).unwrap().insert(c_ref);
                let new_hqc = QcRef {
                    epoch: *epoch,
                    ver: *version,
                    r: *round,
                    ev: event.clone(),
                };
                let replace = match &self.highest_qc[validator] {
                    None => true,
                    Some(cur) => {
                        *epoch > cur.epoch
                            || (*epoch == cur.epoch
                                && (*version > cur.ver
                                    || (*version == cur.ver && *round >= cur.r)))
                    }
                };
                if replace {
                    self.highest_qc.insert(validator.clone(), Some(new_hqc));
                }
            }
            CanonicalAction::SendEpochTransitionVote {
                validator,
                from_epoch,
                to_epoch,
                from_hash,
                to_hash,
            } => {
                if !self.is_honest(validator) {
                    return Err(rej(format!("{validator} is not an honest validator")));
                }
                let active_e = self.epoch[validator];
                if *from_epoch != active_e || *to_epoch != active_e + 1 {
                    return Err(rej(format!(
                        "invalid epoch transition vote {from_epoch}->{to_epoch} from active epoch {active_e}"
                    )));
                }
                if *from_hash != tla_committee_hash(*from_epoch)
                    || *to_hash != tla_committee_hash(*to_epoch)
                {
                    return Err(rej("epoch transition vote committee_hash mismatch".into()));
                }
                self.etc_msgs.insert(EtcVoteMsg {
                    from: validator.clone(),
                    from_epoch: *from_epoch,
                    to_epoch: *to_epoch,
                    from_hash: *from_hash,
                    to_hash: *to_hash,
                });
            }
            CanonicalAction::ByzantineEpochTransitionVote {
                validator,
                from_epoch,
                to_epoch,
                from_hash,
                to_hash,
            } => {
                if !self.is_byzantine(validator) {
                    return Err(rej(format!("{validator} is not declared Byzantine")));
                }
                if from_epoch == to_epoch {
                    return Err(rej("byzantine ETC vote must target a different epoch".into()));
                }
                self.etc_msgs.insert(EtcVoteMsg {
                    from: validator.clone(),
                    from_epoch: *from_epoch,
                    to_epoch: *to_epoch,
                    from_hash: *from_hash,
                    to_hash: *to_hash,
                });
            }
            CanonicalAction::FormEtc {
                from_epoch,
                to_epoch,
                from_hash,
                to_hash,
                quorum,
            } => {
                if *to_epoch != from_epoch + 1 {
                    return Err(rej(format!(
                        "epoch continuity violated in FormETC: {from_epoch}->{to_epoch}"
                    )));
                }
                if *from_hash != tla_committee_hash(*from_epoch)
                    || *to_hash != tla_committee_hash(*to_epoch)
                {
                    return Err(rej(format!(
                        "committee_hash mismatch in FormETC: ({from_hash}, {to_hash})"
                    )));
                }
                if quorum.len() < self.params.quorum_size {
                    return Err(rej(format!(
                        "insufficient ETC quorum: got {}, need {}",
                        quorum.len(),
                        self.params.quorum_size
                    )));
                }
                for v in quorum {
                    let msg = EtcVoteMsg {
                        from: v.clone(),
                        from_epoch: *from_epoch,
                        to_epoch: *to_epoch,
                        from_hash: *from_hash,
                        to_hash: *to_hash,
                    };
                    if !self.etc_msgs.contains(&msg) {
                        return Err(rej(format!("missing ETC vote from {v}")));
                    }
                }
                self.etcs.insert(EtcCert {
                    from_epoch: *from_epoch,
                    to_epoch: *to_epoch,
                    from_hash: *from_hash,
                    to_hash: *to_hash,
                });
            }
            CanonicalAction::AdvanceEpoch {
                validator,
                from_epoch,
                to_epoch,
                from_hash,
                to_hash,
            } => {
                if !self.is_honest(validator) {
                    return Err(rej(format!("{validator} is not an honest validator")));
                }
                let active_e = self.epoch[validator];
                if *from_epoch != active_e || *to_epoch != active_e + 1 {
                    return Err(rej(format!(
                        "AdvanceEpoch discontinuity: got {from_epoch}->{to_epoch}, active={active_e}"
                    )));
                }
                if *from_hash != tla_committee_hash(active_e)
                    || *to_hash != tla_committee_hash(active_e + 1)
                {
                    return Err(rej("AdvanceEpoch committee_hash mismatch".into()));
                }
                let cert = EtcCert {
                    from_epoch: *from_epoch,
                    to_epoch: *to_epoch,
                    from_hash: *from_hash,
                    to_hash: *to_hash,
                };
                if !self.etcs.contains(&cert) {
                    return Err(rej("AdvanceEpoch references ETC not present in etcs".into()));
                }
                self.epoch.insert(validator.clone(), *to_epoch);
                self.round.insert(validator.clone(), 0);
            }
            CanonicalAction::CrashAndRestart {
                validator,
                snapshot,
            } => {
                if !self.is_honest(validator) {
                    return Err(rej(format!("{validator} is not an honest validator")));
                }
                // CrashRecoveryEquivalence: recovered durable state must match model state
                // (never regress epoch, round, committee_hash, or committed set).
                let exp_e = self.epoch[validator];
                let exp_r = self.round[validator];
                let exp_h = tla_committee_hash(exp_e);
                if snapshot.epoch != exp_e {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "CrashRecoveryEquivalence",
                        detail: format!(
                            "recovered epoch {} != durable epoch {exp_e}",
                            snapshot.epoch
                        ),
                    });
                }
                if snapshot.round < exp_r {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "CrashRecoveryEquivalence",
                        detail: format!(
                            "recovered round {} < durable round {exp_r}",
                            snapshot.round
                        ),
                    });
                }
                if snapshot.committee_hash != exp_h {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "CrashRecoveryEquivalence",
                        detail: format!(
                            "recovered committee_hash {} != expected {exp_h}",
                            snapshot.committee_hash
                        ),
                    });
                }
                if snapshot.committed != self.committed[validator] {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "CrashRecoveryEquivalence",
                        detail: "recovered committed set diverges from durable state".into(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Check all `NexusConsensus_Epoch.tla` safety invariants after every step.
    pub fn check_invariants(&self, seq: u64) -> Result<(), ConformanceError> {
        // 1. HonestNonEquivocation
        let mut seen_votes: BTreeMap<(&str, u64, u64, u64), &str> = BTreeMap::new();
        for m in &self.vote_msgs {
            if !self.is_honest(&m.from) {
                continue;
            }
            let key = (m.from.as_str(), m.epoch, m.ver, m.r);
            if let Some(prev_ev) = seen_votes.insert(key, m.ev.as_str()) {
                if prev_ev != m.ev.as_str() {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "HonestNonEquivocation",
                        detail: format!(
                            "{} voted for both {prev_ev} and {} at (e={}, ver={}, r={})",
                            m.from, m.ev, m.epoch, m.ver, m.r
                        ),
                    });
                }
            }
        }

        // 2. NoEpochJump
        for cert in &self.etcs {
            if cert.to_epoch != cert.from_epoch + 1
                || cert.from_hash != tla_committee_hash(cert.from_epoch)
                || cert.to_hash != tla_committee_hash(cert.to_epoch)
            {
                return Err(ConformanceError::InvariantViolation {
                    seq,
                    invariant: "NoEpochJump",
                    detail: format!(
                        "invalid ETC {}->{} ({}->{})",
                        cert.from_epoch, cert.to_epoch, cert.from_hash, cert.to_hash
                    ),
                });
            }
        }

        // 3. NoCrossEpochCommit
        for v in self.params.honest() {
            for c in &self.committed[&v] {
                let backed = self.qcs.iter().any(|qc| {
                    qc.epoch == c.epoch
                        && qc.ver == c.ver
                        && qc.ev == c.ev
                        && qc.c_hash == tla_committee_hash(c.epoch)
                });
                if !backed {
                    return Err(ConformanceError::InvariantViolation {
                        seq,
                        invariant: "NoCrossEpochCommit",
                        detail: format!(
                            "commit ({}, {}, {}) on {v} lacks valid same-epoch QC",
                            c.epoch, c.ver, c.ev
                        ),
                    });
                }
            }
        }

        // 4. CommitSafety
        let mut commits_by_ev: BTreeMap<(u64, u64), &str> = BTreeMap::new();
        for v in self.params.honest() {
            for c in &self.committed[&v] {
                let key = (c.epoch, c.ver);
                if let Some(prev_ev) = commits_by_ev.insert(key, c.ev.as_str()) {
                    if prev_ev != c.ev.as_str() {
                        return Err(ConformanceError::InvariantViolation {
                            seq,
                            invariant: "CommitSafety",
                            detail: format!(
                                "conflicting commits at (epoch={}, ver={}): {prev_ev} vs {}",
                                c.epoch, c.ver, c.ev
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    pub fn verify_snapshot(
        &mut self,
        seq: u64,
        validator: &str,
        snap: &NodeStateSnapshot,
    ) -> Result<(), ConformanceError> {
        let mis = |detail: String| ConformanceError::SnapshotMismatch {
            seq,
            validator: validator.to_string(),
            detail,
        };
        let exp_e = self.epoch[validator];
        let exp_r = self.round[validator];
        let exp_h = tla_committee_hash(exp_e);
        if snap.epoch != exp_e {
            return Err(mis(format!("epoch got {} != model {exp_e}", snap.epoch)));
        }
        if snap.round != exp_r {
            // Explicit abstraction difference (documented, NOT patched in TLA+):
            // Rust `P2pConsensusEngine::on_commit` sets `current_round := max(current_round, qc.round + 1)`,
            // whereas `NexusConsensus_Epoch.tla` `Commit(v, qc)` leaves `round` unchanged.
            if snap.round == exp_r + 1
                && self.highest_qc[validator]
                    .as_ref()
                    .map(|q| q.epoch == exp_e && q.r == exp_r)
                    .unwrap_or(false)
            {
                self.abstraction_notes.insert(
                    "rust_advances_round_on_commit (current_round := qc.round + 1; NexusConsensus_Epoch.tla leaves round unchanged on Commit)"
                        .into(),
                );
            } else {
                return Err(mis(format!("round got {} != model {exp_r}", snap.round)));
            }
        }
        if snap.committee_hash != exp_h {
            return Err(mis(format!(
                "committee_hash got {} != model {exp_h}",
                snap.committee_hash
            )));
        }
        if snap.committed != self.committed[validator] {
            return Err(mis("committed set differs from model".into()));
        }
        // Explicit abstraction difference (documented, NOT patched in TLA+):
        // Rust clears `highest_qc` across epoch boundaries to prevent stale-QC leakage.
        if snap.highest_qc.is_none() && self.highest_qc[validator].is_some() {
            if let Some(ref hqc) = self.highest_qc[validator] {
                if hqc.epoch < exp_e {
                    self.abstraction_notes.insert(
                        "rust_clears_highest_qc_on_epoch_advance (stricter hardening than NexusConsensus_Epoch.tla)"
                            .into(),
                    );
                } else {
                    return Err(mis("same-epoch highest_qc missing in runtime snapshot".into()));
                }
            }
        }
        Ok(())
    }
}

/// Verify trace completeness: every state mutation visible in consecutive
/// `post_snapshots` (epoch change, commit addition, committee_hash change) MUST
/// be backed by an explicit causal action in the trace (prevents omitted-event
/// false conformance).
pub fn verify_trace_completeness(trace: &CanonicalTrace) -> Result<(), ConformanceError> {
    let mut last_snap: BTreeMap<String, &NodeStateSnapshot> = BTreeMap::new();
    let mut actions_since_snap: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();

    for step in &trace.steps {
        let (target_vid, kind): (Option<&str>, &'static str) = match &step.action {
            CanonicalAction::HonestVote { validator, .. } => (Some(validator), "vote"),
            CanonicalAction::ByzantineVote { validator, .. } => (Some(validator), "vote"),
            CanonicalAction::FormQc { .. } => (None, "qc"),
            CanonicalAction::Commit { validator, .. } => (Some(validator), "commit"),
            CanonicalAction::SendEpochTransitionVote { validator, .. } => {
                (Some(validator), "etc_vote")
            }
            CanonicalAction::ByzantineEpochTransitionVote { validator, .. } => {
                (Some(validator), "etc_vote")
            }
            CanonicalAction::FormEtc { .. } => (None, "etc"),
            CanonicalAction::AdvanceEpoch { validator, .. } => (Some(validator), "advance_epoch"),
            CanonicalAction::CrashAndRestart { validator, .. } => (Some(validator), "restart"),
        };
        if let Some(vid) = target_vid {
            actions_since_snap
                .entry(vid.to_string())
                .or_default()
                .insert(kind);
        }

        for (vid, snap) in &step.post_snapshots {
            if let Some(prev) = last_snap.get(vid) {
                let seen = actions_since_snap.get(vid);
                let has = |k: &str| seen.map(|s| s.contains(k)).unwrap_or(false);

                if snap.epoch != prev.epoch && !has("advance_epoch") {
                    return Err(ConformanceError::InvariantViolation {
                        seq: step.seq,
                        invariant: "TraceCompleteness",
                        detail: format!(
                            "{vid} epoch changed {} -> {} without explicit AdvanceEpoch action",
                            prev.epoch, snap.epoch
                        ),
                    });
                }
                if snap.committee_hash != prev.committee_hash && !has("advance_epoch") {
                    return Err(ConformanceError::InvariantViolation {
                        seq: step.seq,
                        invariant: "TraceCompleteness",
                        detail: format!(
                            "{vid} committee_hash changed without explicit AdvanceEpoch action"
                        ),
                    });
                }
                if snap.committed.len() > prev.committed.len() && !has("commit") {
                    return Err(ConformanceError::InvariantViolation {
                        seq: step.seq,
                        invariant: "TraceCompleteness",
                        detail: format!(
                            "{vid} committed set grew without explicit Commit action"
                        ),
                    });
                }
            }
            last_snap.insert(vid.clone(), snap);
            actions_since_snap.remove(vid);
        }
    }
    Ok(())
}

/// Replay a full `CanonicalTrace` step-by-step against `TlaEpochModel`.
pub fn check_trace(trace: &CanonicalTrace) -> Result<CheckReport, ConformanceError> {
    let mut model = TlaEpochModel::init(trace.params.clone())?;
    for step in &trace.steps {
        model.apply_step(step.seq, &step.action)?;
        model.check_invariants(step.seq)?;
        for (vid, snap) in &step.post_snapshots {
            model.verify_snapshot(step.seq, vid, snap)?;
        }
    }
    Ok(CheckReport {
        trace_name: trace.name.clone(),
        steps_checked: trace.steps.len(),
        final_epochs: model.epoch,
        final_rounds: model.round,
        final_commits: model
            .committed
            .into_iter()
            .map(|(k, v)| (k, v.len()))
            .collect(),
        explicit_abstraction_notes: model.abstraction_notes.into_iter().collect(),
    })
}
