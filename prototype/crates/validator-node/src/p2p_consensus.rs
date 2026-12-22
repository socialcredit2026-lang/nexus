//! Decentralized End-to-End P2P Consensus Engine (`NEXUS v0.9`).
//!
//! Runs the full `Proposal -> Vote -> QuorumCertificate -> Commit` lifecycle
//! directly between independent validators over QUIC + mTLS 1.3 with **zero**
//! central coordinator:
//!   - Every validator independently validates `SignedProposal`, `epoch_id`,
//!     `round`, `prev_qc`, `policy`, and Ed25519 human approval.
//!   - Every validator durably persists its vote lock in SQLite BEFORE returning
//!     or broadcasting its signed `Vote`.
//!   - Every validator independently aggregates verified unique votes in its local
//!     `vote_pool` and forms a `QuorumCertificate` as soon as `q = 2f + 1` arrive.
//!   - Every validator independently verifies the `QuorumCertificate`, re-executes
//!     source & destination transitions, and commits atomically via SQLite.

use admission::{
    verify_election_proof, verify_election_proof_strict, verify_verified_epoch_transition,
    CandidateRegistration, CommitteeConfig, ElectionProof, GovernanceApproval,
    GovernanceQuorumVerifier, VerifiedEpochTransition,
};
use canonical_encoding::encode_canonical;
use certificates::{
    committee_hash, leader_for_round, trusted_quorum, verify_certificate_for_scope,
    verify_proposal, verify_timeout_certificate_for_epoch, EpochTransitionCertificate,
    EpochTransitionVote as EtVote, LockedVoteRef, QuorumCertificate, ReceiptStatus, SignedProposal,
    TimeoutCertificate, TimeoutVote, ValidatorNode, Vote, EPOCH_TRANSITION_DOMAIN, VOTE_DOMAIN,
};
use crypto::{verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use event_model::SignedEvent;
use object_state::{validate_transition, ObjectState};
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use storage::{EpochTransitionApplyResult, SqliteStore};

pub const APPROVAL_DOMAIN: &str = "NEXUS:APPROVAL:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpochCrashPoint {
    BeforeSqliteCommit,
    AfterSqliteCommitBeforeMemory,
    DuringQuicClose,
    DuringCatchup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochTransitionOutcome {
    Transitioned,
    AlreadyApplied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcDisposition {
    CurrentEpoch,
    HistoricalOnly { epoch_id: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2pConsensusMessage {
    Proposal {
        signed_proposal: SignedProposal,
        event: SignedEvent,
        prev_qc: Option<QuorumCertificate>,
        human_approval_sig: Option<Vec<u8>>,
    },
    Vote {
        vote: Vote,
    },
    Commit {
        event: SignedEvent,
        qc: QuorumCertificate,
        human_approval_sig: Option<Vec<u8>>,
    },
    Timeout {
        timeout_vote: TimeoutVote,
    },
    ViewChange {
        tc: TimeoutCertificate,
    },
    EpochTransitionProposal {
        from_epoch: u64,
        to_epoch: u64,
        target_committee_hash: Digest,
        election_proof: ElectionProof,
    },
    EpochTransitionVote {
        from_epoch: u64,
        vote: EtVote,
    },
    EpochTransitionCommit {
        from_epoch: u64,
        to_epoch: u64,
        transition: VerifiedEpochTransition,
    },
    EpochSyncRequest {
        from_epoch: u64,
    },
    EpochSyncResponse {
        from_epoch: u64,
        transitions: Vec<VerifiedEpochTransition>,
    },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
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

type VotePoolKey = (u64, u64, u64, Digest); // (epoch_id, state_version, round, event_id)

pub struct P2pConsensusEngine {
    pub node: ValidatorNode,
    pub store: SqliteStore,
    pub wallets: BTreeMap<String, ObjectState>,
    pub policy: AgentPolicy,
    pub committee_keys: BTreeMap<String, PublicKeyBytes>,
    pub committee_ids: Vec<String>,
    pub prev_committee_keys: Option<BTreeMap<String, PublicKeyBytes>>,
    pub committee_hash: Digest,
    pub max_churn: usize,
    pub approver_public_key: PublicKeyBytes,
    pub epoch_id: u64,
    pub current_round: u64,
    pub highest_qc: Option<QuorumCertificate>,
    pub last_lock: Option<LockedVoteRef>,
    /// F1 remediation: persisted `final_seed` from the latest verified epoch transition
    /// (or pinned genesis seed). When `Some`, every next `ElectionProof.prev_epoch_seed`
    /// MUST match this value to prevent seed grinding.
    pub last_epoch_seed: Option<Digest>,
    /// F2 remediation: optional `AdmissionVerifier` enforced on the live P2P epoch path.
    pub admission_verifier: Option<GovernanceQuorumVerifier>,
    pub admission_proofs: BTreeMap<String, (CandidateRegistration, Vec<GovernanceApproval>)>,
    /// F4 remediation: weak-subjectivity checkpoints (`epoch_id -> committee_hash`)
    /// preventing fresh nodes from accepting alternative long-range histories.
    pub weak_subjectivity_checkpoints: BTreeMap<u64, Digest>,
    pub epoch_history: Vec<VerifiedEpochTransition>,
    epoch_committees: BTreeMap<u64, BTreeMap<String, PublicKeyBytes>>,
    vote_pool: BTreeMap<VotePoolKey, BTreeMap<String, Vote>>,
    timeout_pool: BTreeMap<(u64, u64), BTreeMap<String, TimeoutVote>>,
    epoch_vote_pool: BTreeMap<(u64, Digest), BTreeMap<String, EtVote>>,
    pending_elections: BTreeMap<(u64, Digest), ElectionProof>,
    local_epoch_vote: BTreeMap<u64, Digest>,
    events_seen: BTreeMap<Digest, (SignedEvent, Option<Vec<u8>>)>,
    pub crash_point: Option<EpochCrashPoint>,
}

impl P2pConsensusEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node: ValidatorNode,
        store: SqliteStore,
        wallets: BTreeMap<String, ObjectState>,
        policy: AgentPolicy,
        genesis_committee_keys: BTreeMap<String, PublicKeyBytes>,
        _genesis_committee_ids: Vec<String>,
        approver_public_key: PublicKeyBytes,
        expected_epoch_id: u64,
    ) -> Self {
        Self::new_verified(
            node,
            store,
            wallets,
            policy,
            genesis_committee_keys,
            approver_public_key,
            Some(expected_epoch_id),
            1,
        )
        .expect("failed to initialize verified P2pConsensusEngine")
    }

    /// Initialize engine deriving active epoch & committee **exclusively** from
    /// verified transitions persisted in SQLite (replayed from `genesis_committee_keys`).
    /// Never trusts an external env/flag to override the active committee.
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified(
        node: ValidatorNode,
        store: SqliteStore,
        wallets: BTreeMap<String, ObjectState>,
        policy: AgentPolicy,
        genesis_committee_keys: BTreeMap<String, PublicKeyBytes>,
        approver_public_key: PublicKeyBytes,
        expected_epoch_id: Option<u64>,
        max_churn: usize,
    ) -> Result<Self, String> {
        let persisted_epoch = store.load_epoch_id().map_err(|e| e.to_string())?;
        let history: Vec<VerifiedEpochTransition> = store
            .load_consensus_meta("epoch_history")
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        let ws_checkpoints: BTreeMap<u64, Digest> = store
            .load_consensus_meta("ws_checkpoints")
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        let mut last_epoch_seed: Option<Digest> = store
            .load_consensus_meta("last_epoch_seed")
            .map_err(|e| e.to_string())?;

        // Replay and cryptographically verify every persisted transition from genesis.
        let mut active_keys = genesis_committee_keys.clone();
        let mut prev_keys: Option<BTreeMap<String, PublicKeyBytes>> = None;
        let mut epoch_committees = BTreeMap::new();
        epoch_committees.insert(0, genesis_committee_keys);
        let mut verified_epoch: u64 = 0;
        let mut chained_seed: Option<Digest> = None;

        for (idx, tx) in history.iter().enumerate() {
            let expected_from = idx as u64;
            let expected_to = expected_from.saturating_add(1);
            if verified_epoch != expected_from {
                return Err(format!(
                    "non-contiguous persisted epoch_history at index {idx}"
                ));
            }
            // F1: enforce prev_epoch_seed continuity across consecutive persisted epochs.
            if let Some(expected_prev_seed) = chained_seed {
                if tx.election_proof.prev_epoch_seed != expected_prev_seed {
                    return Err(format!(
                        "persisted epoch_history prev_epoch_seed discontinuity at epoch {expected_from}"
                    ));
                }
            }
            let prev_cfg = CommitteeConfig::new(expected_from, active_keys.clone(), max_churn)
                .map_err(|e| format!("invalid committee config at epoch {expected_from}: {e}"))?;
            verify_verified_epoch_transition(tx, &prev_cfg).map_err(|e| {
                format!(
                    "persisted epoch transition {expected_from}->{expected_to} failed verification: {e}"
                )
            })?;
            // F4: enforce weak-subjectivity checkpoints during genesis replay.
            if let Some(cp_hash) = ws_checkpoints.get(&expected_to) {
                if tx.election_proof.result.committee_hash != *cp_hash {
                    return Err(format!(
                        "weak-subjectivity checkpoint mismatch at epoch {expected_to}"
                    ));
                }
            }
            chained_seed = Some(tx.election_proof.seed_outcome.final_seed);
            prev_keys = Some(active_keys);
            active_keys = tx.election_proof.result.elected_committee.members.clone();
            verified_epoch = expected_to;
            epoch_committees.insert(verified_epoch, active_keys.clone());
        }
        if chained_seed.is_some() {
            last_epoch_seed = chained_seed;
        }

        if verified_epoch != persisted_epoch {
            return Err(format!(
                "persisted epoch_id ({persisted_epoch}) disagrees with verified epoch_history ({verified_epoch})"
            ));
        }

        if let Some(exp) = expected_epoch_id {
            if exp != verified_epoch {
                return Err(format!(
                    "startup epoch mismatch: requested {exp}, verified SQLite epoch is {verified_epoch}"
                ));
            }
        }

        let active_hash = committee_hash(&active_keys).map_err(|e| e.to_string())?;
        if let Some(persisted_hash_hex) = store
            .load_consensus_meta::<String>("committee_hash")
            .map_err(|e| e.to_string())?
        {
            let derived_hex = hex::encode(active_hash);
            if persisted_hash_hex != derived_hex {
                return Err(format!(
                    "persisted committee_hash ({persisted_hash_hex}) disagrees with verified committee_hash ({derived_hex})"
                ));
            }
        }

        let committee_ids: Vec<String> = active_keys.keys().cloned().collect();
        let current_round = store
            .load_consensus_meta::<u64>("current_round")
            .ok()
            .flatten()
            .unwrap_or(0);
        let highest_qc = store
            .load_consensus_meta::<QuorumCertificate>("highest_qc")
            .ok()
            .flatten();
        let last_lock = store
            .load_consensus_meta::<LockedVoteRef>("last_lock")
            .ok()
            .flatten();

        Ok(Self {
            node,
            store,
            wallets,
            policy,
            committee_keys: active_keys,
            committee_ids,
            prev_committee_keys: prev_keys,
            committee_hash: active_hash,
            max_churn,
            approver_public_key,
            epoch_id: verified_epoch,
            current_round,
            highest_qc,
            last_lock,
            last_epoch_seed,
            admission_verifier: None,
            admission_proofs: BTreeMap::new(),
            weak_subjectivity_checkpoints: ws_checkpoints,
            epoch_history: history,
            epoch_committees,
            vote_pool: BTreeMap::new(),
            timeout_pool: BTreeMap::new(),
            epoch_vote_pool: BTreeMap::new(),
            pending_elections: BTreeMap::new(),
            local_epoch_vote: BTreeMap::new(),
            events_seen: BTreeMap::new(),
            crash_point: None,
        })
    }

    pub fn committee_config(&self) -> Result<CommitteeConfig, String> {
        CommitteeConfig::new(self.epoch_id, self.committee_keys.clone(), self.max_churn)
            .map_err(|e| e.to_string())
    }

    /// Pin genesis seed for epoch 0 -> 1 `prev_epoch_seed` continuity (F1 remediation).
    pub fn set_genesis_seed(&mut self, seed: Digest) -> Result<(), String> {
        self.store
            .save_consensus_meta("last_epoch_seed", &seed)
            .map_err(|e| e.to_string())?;
        self.last_epoch_seed = Some(seed);
        Ok(())
    }

    /// Enable mandatory `AdmissionVerifier` enforcement on the P2P epoch path (F2 remediation).
    pub fn set_admission_verifier(&mut self, verifier: GovernanceQuorumVerifier) {
        self.admission_verifier = Some(verifier);
    }

    /// Register a candidate's admission proof for the upcoming epoch election (F2 remediation).
    pub fn register_admission_proof(
        &mut self,
        reg: CandidateRegistration,
        approvals: Vec<GovernanceApproval>,
    ) {
        let id = reg.payload.validator_id.clone();
        self.admission_proofs.insert(id, (reg, approvals));
    }

    /// Persist a weak-subjectivity checkpoint binding `epoch -> committee_hash` (F4 remediation).
    pub fn set_weak_subjectivity_checkpoint(
        &mut self,
        epoch: u64,
        committee_hash: Digest,
    ) -> Result<(), String> {
        self.weak_subjectivity_checkpoints
            .insert(epoch, committee_hash);
        self.store
            .save_consensus_meta("ws_checkpoints", &self.weak_subjectivity_checkpoints)
            .map_err(|e| e.to_string())
    }

    /// Eclipse-resistance liveness health helper (F5 remediation): returns true iff
    /// at least `f + 1` distinct peers are reachable (guarantees >= 1 honest peer).
    pub fn has_eclipse_resistant_peer_count(&self, reachable_peers: usize) -> bool {
        let f = self.committee_keys.len().saturating_sub(1) / 3;
        reachable_peers >= f + 1
    }

    pub fn is_leader_for_current_round(&self) -> bool {
        leader_for_round(self.current_round, &self.committee_ids) == self.node.id
    }

    /// Milestone 1: Leader constructs a signed proposal, votes locally, and returns
    /// `[Proposal, Vote]` to broadcast over QUIC.
    pub fn propose_local(
        &mut self,
        event: SignedEvent,
        prev_qc: Option<QuorumCertificate>,
        human_approval_sig: Option<Vec<u8>>,
    ) -> Result<Vec<P2pConsensusMessage>, String> {
        if !self.is_leader_for_current_round() {
            return Err(format!(
                "{} is not leader for round {} (expected {})",
                self.node.id,
                self.current_round,
                leader_for_round(self.current_round, &self.committee_ids)
            ));
        }
        let signed_proposal = self
            .node
            .sign_proposal(
                self.epoch_id,
                self.current_round,
                &event.body.object_id,
                event.body.expected_state_version,
                event.event_id,
            )
            .map_err(|e| e.to_string())?;
        let prop_msg = P2pConsensusMessage::Proposal {
            signed_proposal: signed_proposal.clone(),
            event: event.clone(),
            prev_qc: prev_qc.clone(),
            human_approval_sig: human_approval_sig.clone(),
        };
        let mut outbound = vec![prop_msg];
        outbound.extend(self.on_proposal(
            signed_proposal,
            event,
            prev_qc,
            human_approval_sig,
        )?);
        Ok(outbound)
    }

    /// Milestone 2: Independently verify proposal, durably persist vote lock in SQLite,
    /// record own vote in local `vote_pool`, and emit `Vote` (and `Commit` if quorum reached).
    pub fn on_proposal(
        &mut self,
        signed_proposal: SignedProposal,
        event: SignedEvent,
        prev_qc: Option<QuorumCertificate>,
        human_approval_sig: Option<Vec<u8>>,
    ) -> Result<Vec<P2pConsensusMessage>, String> {
        let round = signed_proposal.payload.round;
        if round < self.current_round {
            return Err(format!(
                "stale round {round} < current_round {}",
                self.current_round
            ));
        }
        verify_proposal(
            &signed_proposal,
            self.epoch_id,
            round,
            &event.event_id,
            &self.committee_keys,
            &self.committee_ids,
        )
        .map_err(|e| format!("invalid proposal: {e}"))?;

        let src = self
            .wallets
            .get(&event.body.object_id)
            .cloned()
            .ok_or_else(|| "unknown source wallet".to_string())?;
        let dest_id = format!("wallet:{}", event.body.operation.recipient);
        let dest = self
            .wallets
            .get(&dest_id)
            .cloned()
            .ok_or_else(|| "unknown destination wallet".to_string())?;

        let mut parent_qc_commitment = None;
        if src.version > 0 {
            let pqc = prev_qc
                .as_ref()
                .ok_or_else(|| "missing prev_qc for non-genesis transition".to_string())?;
            verify_certificate_for_scope(pqc, &self.committee_keys, &src.object_id, self.epoch_id)
                .map_err(|e| format!("invalid prev_qc: {e}"))?;
            let local_commit = src.commitment().unwrap_or([0u8; 32]);
            if pqc.payload.state_version != src.version
                || pqc.payload.next_state_commitment != local_commit
            {
                return Err("prev_qc does not match local replicated state".into());
            }
            parent_qc_commitment = pqc.commitment().ok();
        }

        let human_approved = verify_human_approval(
            &self.approver_public_key,
            &event.event_id,
            human_approval_sig.as_deref(),
        );

        let (vote, _, _) = self
            .node
            .prepare_atomic_vote_for_round(
                &src,
                &dest,
                &event,
                &self.policy,
                self.epoch_id,
                round,
                parent_qc_commitment,
                now_unix(),
                human_approved,
                false,
            )
            .map_err(|s: ReceiptStatus| format!("vote rejected: {s:?}"))?;

        let lock_ref = LockedVoteRef {
            state_version: event.body.expected_state_version.saturating_add(1),
            round,
            event_id: event.event_id,
        };
        let next_round = self.current_round.max(round);
        self.store
            .commit_vote_atomic(
                &self.node.id,
                &event.body.object_id,
                event.body.expected_state_version,
                &event.event_id,
                &lock_ref,
                next_round,
                false,
            )
            .map_err(|e| format!("lock persist failed (fail-closed): {e}"))?;

        self.node.commit_lock(
            event.body.object_id.clone(),
            event.body.expected_state_version,
            event.event_id,
        );
        self.current_round = next_round;
        self.last_lock = Some(lock_ref);
        self.events_seen
            .insert(event.event_id, (event, human_approval_sig));

        let mut outbound = vec![P2pConsensusMessage::Vote { vote: vote.clone() }];
        outbound.extend(self.on_vote(vote)?);
        Ok(outbound)
    }

    /// Milestone 3: Independently verify a received `Vote`, add to `vote_pool`, and
    /// form + commit + emit a `QuorumCertificate` as soon as `q = 2f + 1` unique valid votes arrive.
    pub fn on_vote(&mut self, vote: Vote) -> Result<Vec<P2pConsensusMessage>, String> {
        if vote.payload.epoch_id != self.epoch_id {
            return Err("vote epoch mismatch".into());
        }
        let expected_pk = self
            .committee_keys
            .get(&vote.validator_id)
            .ok_or_else(|| format!("unknown voter {}", vote.validator_id))?;
        let bytes = encode_canonical(&vote.payload).map_err(|e| e.to_string())?;
        let sig: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid vote signature length".to_string())?;
        verify_domain(expected_pk, VOTE_DOMAIN, &bytes, &sig)
            .map_err(|_| "invalid vote signature".to_string())?;

        let key = (
            vote.payload.epoch_id,
            vote.payload.state_version,
            vote.payload.round,
            vote.payload.event_id,
        );
        let pool = self.vote_pool.entry(key).or_default();
        pool.entry(vote.validator_id.clone()).or_insert(vote);

        let needed = trusted_quorum(self.committee_keys.len()).map_err(|e| e.to_string())?;
        if pool.len() < needed {
            return Ok(vec![]);
        }

        let votes: Vec<Vote> = pool.values().take(needed).cloned().collect();
        let qc = QuorumCertificate {
            epoch_id: self.epoch_id,
            payload: votes[0].payload.clone(),
            quorum_threshold: needed,
            committee_size: self.committee_keys.len(),
            votes,
        };
        verify_certificate_for_scope(&qc, &self.committee_keys, &qc.payload.object_id, self.epoch_id)
            .map_err(|e| format!("formed QC failed self-check: {e}"))?;

        let Some((event, human_sig)) = self.events_seen.get(&qc.payload.event_id).cloned() else {
            return Ok(vec![]);
        };
        let committed_now = self.on_commit(event.clone(), qc.clone(), human_sig.clone())?;
        if committed_now {
            Ok(vec![P2pConsensusMessage::Commit {
                event,
                qc,
                human_approval_sig: human_sig,
            }])
        } else {
            Ok(vec![])
        }
    }

    /// Milestone 4: Independently verify a `QuorumCertificate` and atomically commit
    /// source + destination wallets + `current_round` + `highest_qc` in SQLite.
    /// Returns `Ok(true)` if newly committed, `Ok(false)` if idempotent replay.
    pub fn on_commit(
        &mut self,
        event: SignedEvent,
        qc: QuorumCertificate,
        human_approval_sig: Option<Vec<u8>>,
    ) -> Result<bool, String> {
        let src = self
            .wallets
            .get(&event.body.object_id)
            .cloned()
            .ok_or_else(|| "unknown source wallet".to_string())?;
        let dest_id = format!("wallet:{}", event.body.operation.recipient);
        let dest = self
            .wallets
            .get(&dest_id)
            .cloned()
            .ok_or_else(|| "unknown destination wallet".to_string())?;

        verify_certificate_for_scope(&qc, &self.committee_keys, &src.object_id, self.epoch_id)
            .map_err(|e| format!("invalid QC on commit: {e}"))?;

        let local_src_commit = src.commitment().unwrap_or([0u8; 32]);
        let local_dst_commit = dest.commitment().unwrap_or([0u8; 32]);
        if qc.payload.state_version == src.version
            && qc.payload.next_state_commitment == local_src_commit
            && qc.payload.dest_next_state_commitment == Some(local_dst_commit)
        {
            return Ok(false);
        }

        let human_approved = verify_human_approval(
            &self.approver_public_key,
            &event.event_id,
            human_approval_sig.as_deref(),
        );
        let next_src = validate_transition(&src, &event, &self.policy, now_unix(), human_approved)
            .map_err(|e| format!("commit transition rejected: {e}"))?;
        let mut next_dest = dest.clone();
        next_dest.balance_minor += event.body.operation.amount_minor;
        next_dest.version += 1;
        next_dest.last_event_id = Some(event.event_id);

        let next_src_commit = next_src.commitment().map_err(|e| e.to_string())?;
        let next_dst_commit = next_dest.commitment().map_err(|e| e.to_string())?;
        if qc.payload.event_id != event.event_id
            || qc.payload.state_version != next_src.version
            || qc.payload.next_state_commitment != next_src_commit
            || qc.payload.dest_next_state_commitment != Some(next_dst_commit)
        {
            return Err("multi-object QC payload mismatch on commit".into());
        }

        let expected_parent = if src.version == 0 {
            None
        } else {
            self.highest_qc.as_ref().and_then(|q| q.commitment().ok())
        };
        if src.version > 0 && qc.payload.parent_qc_commitment != expected_parent {
            return Err("parent_qc_commitment mismatch on commit".into());
        }

        let next_round = self.current_round.max(qc.payload.round.saturating_add(1));
        self.store
            .commit_replicated_pair(&next_src, &next_dest, next_round, &qc)
            .map_err(|e| format!("SQLite atomic commit failed: {e}"))?;

        self.wallets.insert(next_src.object_id.clone(), next_src);
        self.wallets.insert(next_dest.object_id.clone(), next_dest);
        self.current_round = next_round;
        self.highest_qc = Some(qc);
        Ok(true)
    }

    /// Emit a signed `TimeoutVote` reporting BOTH `highest_qc` and `last_lock`,
    /// atomically persisting `current_round := timed_out_round + 1` in SQLite
    /// BEFORE returning the vote (prevents voting again in the timed-out round).
    pub fn send_timeout_local(&mut self) -> Result<Vec<P2pConsensusMessage>, String> {
        let timed_out_round = self.current_round;
        let next_round = timed_out_round.saturating_add(1);
        let tv = self
            .node
            .sign_timeout_vote_with_lock(
                self.epoch_id,
                timed_out_round,
                self.highest_qc.as_ref(),
                self.last_lock.as_ref(),
            )
            .map_err(|e| e.to_string())?;
        self.store
            .save_consensus_meta("current_round", &next_round)
            .map_err(|e| format!("failed to persist timeout round advance: {e}"))?;
        self.current_round = next_round;

        let mut outbound = vec![P2pConsensusMessage::Timeout {
            timeout_vote: tv.clone(),
        }];
        outbound.extend(self.on_timeout(tv)?);
        Ok(outbound)
    }

    /// Collect a `TimeoutVote`, independently form a `TimeoutCertificate` at quorum `q = 2f + 1`,
    /// verify it fail-closed (rejects conflicting QCs or conflicting locks), and advance round.
    pub fn on_timeout(&mut self, tv: TimeoutVote) -> Result<Vec<P2pConsensusMessage>, String> {
        if tv.payload.epoch_id != self.epoch_id {
            return Err("timeout vote epoch mismatch".into());
        }
        if !self.committee_keys.contains_key(&tv.validator_id) {
            return Err(format!("unknown timeout voter {}", tv.validator_id));
        }
        let key = (tv.payload.epoch_id, tv.payload.next_round);
        let pool = self.timeout_pool.entry(key).or_default();
        pool.entry(tv.validator_id.clone()).or_insert(tv);

        let needed = trusted_quorum(self.committee_keys.len()).map_err(|e| e.to_string())?;
        if pool.len() < needed {
            return Ok(vec![]);
        }
        let votes: Vec<TimeoutVote> = pool.values().take(needed).cloned().collect();
        let tc = TimeoutCertificate {
            epoch_id: self.epoch_id,
            payload: votes[0].payload.clone(),
            committee_size: self.committee_keys.len(),
            quorum_threshold: needed,
            votes,
        };
        verify_timeout_certificate_for_epoch(&tc, &self.committee_keys, self.epoch_id)
            .map_err(|e| format!("formed TC rejected (fail-closed): {e}"))?;
        let advanced = self.on_view_change(&tc)?;
        if advanced {
            Ok(vec![P2pConsensusMessage::ViewChange { tc }])
        } else {
            Ok(vec![])
        }
    }

    /// Verify a `TimeoutCertificate` and advance `current_round` monotonically (never regresses).
    pub fn on_view_change(&mut self, tc: &TimeoutCertificate) -> Result<bool, String> {
        verify_timeout_certificate_for_epoch(tc, &self.committee_keys, self.epoch_id)
            .map_err(|e| format!("invalid TC on view-change: {e}"))?;
        if tc.payload.next_round > self.current_round {
            self.store
                .save_consensus_meta("current_round", &tc.payload.next_round)
                .map_err(|e| format!("failed to persist view-change round: {e}"))?;
            self.current_round = tc.payload.next_round;
            return Ok(true);
        }
        Ok(false)
    }

    // ------------------------------------------------------------------
    // P2P Epoch Rotation (`ValidTransition = ValidElectionProof ∧ ValidOldCommitteeETC ∧ ExactEpochContinuity`)
    // ------------------------------------------------------------------

    /// Verify a `VerifiedEpochTransition` against the current active epoch & committee.
    ///
    /// Returns `Ok(EpochTransitionOutcome::AlreadyApplied)` on exact idempotent replay
    /// of a previously persisted transition; rejects jumps, rollbacks, altered
    /// `ElectionProof`s, and ETCs targeting a different committee.
    pub fn verify_epoch_transition(
        &self,
        transition: &VerifiedEpochTransition,
    ) -> Result<EpochTransitionOutcome, String> {
        let from_epoch = transition.etc.payload.from_epoch;
        let to_epoch = transition.etc.payload.to_epoch;

        // Idempotent replay check against verified history.
        if to_epoch <= self.epoch_id && to_epoch == from_epoch.saturating_add(1) {
            if let Some(existing) = self.epoch_history.get(from_epoch as usize) {
                let existing_etc_json = serde_json::to_string(&existing.etc).ok();
                let incoming_etc_json = serde_json::to_string(&transition.etc).ok();
                if existing_etc_json == incoming_etc_json
                    && existing.election_proof.result.committee_hash
                        == transition.election_proof.result.committee_hash
                {
                    return Ok(EpochTransitionOutcome::AlreadyApplied);
                }
            }
            return Err(format!(
                "epoch rollback or conflicting historical transition rejected: {from_epoch}->{to_epoch} (current={})",
                self.epoch_id
            ));
        }

        // ExactEpochContinuity: reject jumps (e.g. 0->2), rollbacks (1->0), and stale from_epoch.
        if from_epoch != self.epoch_id || to_epoch != self.epoch_id.saturating_add(1) {
            return Err(format!(
                "epoch continuity violated: got {from_epoch}->{to_epoch}, expected {}->{}",
                self.epoch_id,
                self.epoch_id.saturating_add(1)
            ));
        }

        let prev_cfg = self.committee_config()?;
        // F1: enforce prev_epoch_seed continuity when a seed is persisted/pinned.
        if let Some(ref expected_prev_seed) = self.last_epoch_seed {
            verify_election_proof_strict(
                &transition.election_proof,
                &prev_cfg,
                to_epoch,
                expected_prev_seed,
                self.admission_verifier.as_ref(),
                &self.admission_proofs,
            )
            .map_err(|e| format!("strict epoch transition proof failed: {e}"))?;
        } else if self.admission_verifier.is_some() {
            // F2: still enforce AdmissionVerifier even at epoch 0 without pinned genesis seed.
            verify_election_proof_strict(
                &transition.election_proof,
                &prev_cfg,
                to_epoch,
                &transition.election_proof.prev_epoch_seed,
                self.admission_verifier.as_ref(),
                &self.admission_proofs,
            )
            .map_err(|e| format!("admission verification failed: {e}"))?;
        }

        // F4: enforce weak-subjectivity checkpoint if configured for `to_epoch`.
        if let Some(cp_hash) = self.weak_subjectivity_checkpoints.get(&to_epoch) {
            if transition.election_proof.result.committee_hash != *cp_hash {
                return Err(format!(
                    "weak-subjectivity checkpoint mismatch for epoch {to_epoch}"
                ));
            }
        }

        verify_verified_epoch_transition(transition, &prev_cfg)
            .map_err(|e| format!("invalid epoch transition: {e}"))?;

        Ok(EpochTransitionOutcome::Transitioned)
    }

    /// Initiate a decentralized epoch rotation proposal from a verified `ElectionProof`.
    /// Verifies the proof independently, records the local non-equivocation vote,
    /// and returns `[EpochTransitionProposal, EpochTransitionVote]` (plus `Commit` if quorum reached).
    pub fn propose_epoch_transition_local(
        &mut self,
        election_proof: ElectionProof,
    ) -> Result<Vec<P2pConsensusMessage>, String> {
        let from_epoch = self.epoch_id;
        let to_epoch = from_epoch.saturating_add(1);
        let prev_cfg = self.committee_config()?;
        verify_election_proof(&election_proof, &prev_cfg, to_epoch)
            .map_err(|e| format!("invalid election proof: {e}"))?;
        let target_hash = election_proof.result.committee_hash;
        let prop_msg = P2pConsensusMessage::EpochTransitionProposal {
            from_epoch,
            to_epoch,
            target_committee_hash: target_hash,
            election_proof: election_proof.clone(),
        };
        let mut outbound = vec![prop_msg];
        outbound.extend(self.on_epoch_transition_proposal(
            from_epoch,
            to_epoch,
            target_hash,
            election_proof,
        )?);
        Ok(outbound)
    }

    /// Verify an incoming `EpochTransitionProposal`, check non-equivocation for `from_epoch`,
    /// sign an `EpochTransitionVote` with the old-committee key, and emit vote (and commit if quorum met).
    pub fn on_epoch_transition_proposal(
        &mut self,
        from_epoch: u64,
        to_epoch: u64,
        target_committee_hash: Digest,
        election_proof: ElectionProof,
    ) -> Result<Vec<P2pConsensusMessage>, String> {
        if from_epoch != self.epoch_id || to_epoch != self.epoch_id.saturating_add(1) {
            return Err(format!(
                "epoch transition proposal continuity mismatch: got {from_epoch}->{to_epoch}, expected {}->{}",
                self.epoch_id,
                self.epoch_id.saturating_add(1)
            ));
        }
        let prev_cfg = self.committee_config()?;
        // F1 + F2: enforce prev_epoch_seed binding and AdmissionVerifier before signing any vote.
        let expected_prev_seed = self
            .last_epoch_seed
            .as_ref()
            .unwrap_or(&election_proof.prev_epoch_seed);
        verify_election_proof_strict(
            &election_proof,
            &prev_cfg,
            to_epoch,
            expected_prev_seed,
            self.admission_verifier.as_ref(),
            &self.admission_proofs,
        )
        .map_err(|e| format!("invalid election proof on proposal: {e}"))?;
        if let Some(cp_hash) = self.weak_subjectivity_checkpoints.get(&to_epoch) {
            if election_proof.result.committee_hash != *cp_hash {
                return Err(format!(
                    "proposal violates weak-subjectivity checkpoint for epoch {to_epoch}"
                ));
            }
        }
        if election_proof.result.committee_hash != target_committee_hash {
            return Err("proposal target_committee_hash does not match ElectionProof".into());
        }

        // Prevent signing two competing target committees for the same epoch.
        if let Some(prev_target) = self.local_epoch_vote.get(&from_epoch) {
            if *prev_target != target_committee_hash {
                return Err(
                    "conflicting epoch transition proposal: already voted for another committee"
                        .into(),
                );
            }
        }

        self.pending_elections
            .entry((from_epoch, target_committee_hash))
            .or_insert(election_proof);

        // Only active members of the outgoing committee sign transition votes.
        if !self.committee_keys.contains_key(&self.node.id) {
            return Ok(vec![]);
        }

        let vote = self
            .node
            .sign_epoch_transition(from_epoch, self.committee_hash, target_committee_hash)
            .map_err(|e| format!("failed to sign epoch transition vote: {e}"))?;
        self.local_epoch_vote.insert(from_epoch, target_committee_hash);

        let mut outbound = vec![P2pConsensusMessage::EpochTransitionVote {
            from_epoch,
            vote: vote.clone(),
        }];
        outbound.extend(self.on_epoch_transition_vote(from_epoch, vote)?);
        Ok(outbound)
    }

    /// Verify an incoming `EpochTransitionVote`, aggregate it in `epoch_vote_pool`, and
    /// as soon as `q = 2f + 1` unique old-committee votes + matching verified `ElectionProof`
    /// are present, form `EpochTransitionCertificate`, verify the full dual-proof
    /// `VerifiedEpochTransition`, activate it atomically, and emit `EpochTransitionCommit`.
    pub fn on_epoch_transition_vote(
        &mut self,
        from_epoch: u64,
        vote: EtVote,
    ) -> Result<Vec<P2pConsensusMessage>, String> {
        if from_epoch != self.epoch_id
            || vote.payload.from_epoch != self.epoch_id
            || vote.payload.to_epoch != self.epoch_id.saturating_add(1)
        {
            return Err(format!(
                "epoch transition vote epoch mismatch: got {}->{}, expected {}->{}",
                vote.payload.from_epoch,
                vote.payload.to_epoch,
                self.epoch_id,
                self.epoch_id.saturating_add(1)
            ));
        }
        if vote.payload.from_committee_hash != self.committee_hash {
            return Err("epoch transition vote from_committee_hash mismatch".into());
        }
        let expected_pk = self
            .committee_keys
            .get(&vote.validator_id)
            .ok_or_else(|| format!("unknown epoch transition voter {}", vote.validator_id))?;
        let bytes = encode_canonical(&vote.payload).map_err(|e| e.to_string())?;
        let sig: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid epoch transition vote signature length".to_string())?;
        verify_domain(expected_pk, EPOCH_TRANSITION_DOMAIN, &bytes, &sig)
            .map_err(|_| "invalid epoch transition vote signature".to_string())?;

        let target_hash = vote.payload.to_committee_hash;
        let pool = self
            .epoch_vote_pool
            .entry((from_epoch, target_hash))
            .or_default();
        pool.entry(vote.validator_id.clone()).or_insert(vote);

        let needed = trusted_quorum(self.committee_keys.len()).map_err(|e| e.to_string())?;
        if pool.len() < needed {
            return Ok(vec![]);
        }

        let Some(proof) = self.pending_elections.get(&(from_epoch, target_hash)).cloned() else {
            return Ok(vec![]);
        };
        let votes: Vec<EtVote> = pool.values().take(needed).cloned().collect();
        let etc = EpochTransitionCertificate {
            payload: votes[0].payload.clone(),
            committee_size: self.committee_keys.len(),
            quorum_threshold: needed,
            votes,
        };
        let transition = VerifiedEpochTransition {
            etc,
            election_proof: proof,
        };
        let outcome = self.apply_epoch_transition_atomic(&transition)?;
        if outcome == EpochTransitionOutcome::Transitioned {
            Ok(vec![P2pConsensusMessage::EpochTransitionCommit {
                from_epoch: transition.etc.payload.from_epoch,
                to_epoch: transition.etc.payload.to_epoch,
                transition,
            }])
        } else {
            Ok(vec![])
        }
    }

    /// Verify and atomically activate an incoming `EpochTransitionCommit`.
    pub fn on_epoch_transition_commit(
        &mut self,
        transition: VerifiedEpochTransition,
    ) -> Result<EpochTransitionOutcome, String> {
        self.apply_epoch_transition_atomic(&transition)
    }

    /// Single atomic activation point for epoch transitions.
    ///
    /// 1. Independently verifies `ValidElectionProof ∧ ValidOldCommitteeETC ∧ ExactEpochContinuity`.
    /// 2. Persists `epoch_id`, `active_committee_keys`, `prev_committee_keys`, `epoch_history`,
    ///    `committee_hash`, `last_etc_json`, `current_round := 0`, and clears `highest_qc`
    ///    inside ONE SQLite `BEGIN IMMEDIATE` transaction.
    /// 3. Updates ALL in-memory committee/epoch/pool fields synchronously ONLY after SQLite commits.
    pub fn apply_epoch_transition_atomic(
        &mut self,
        transition: &VerifiedEpochTransition,
    ) -> Result<EpochTransitionOutcome, String> {
        match self.verify_epoch_transition(transition)? {
            EpochTransitionOutcome::AlreadyApplied => {
                return Ok(EpochTransitionOutcome::AlreadyApplied);
            }
            EpochTransitionOutcome::Transitioned => {}
        }

        let from_epoch = transition.etc.payload.from_epoch;
        let to_epoch = transition.etc.payload.to_epoch;
        let old_keys = self.committee_keys.clone();
        let new_keys = transition
            .election_proof
            .result
            .elected_committee
            .members
            .clone();
        let new_hash = transition.election_proof.result.committee_hash;
        let new_hash_hex = hex::encode(new_hash);
        let etc_json = serde_json::to_string(&transition.etc).map_err(|e| e.to_string())?;

        // Build candidate history for atomic persistence.
        let mut next_history = self.epoch_history.clone();
        next_history.push(transition.clone());

        if self.crash_point == Some(EpochCrashPoint::BeforeSqliteCommit) {
            std::process::exit(137);
        }

        let apply_res = self
            .store
            .apply_epoch_transition_atomic(
                from_epoch,
                to_epoch,
                &old_keys,
                &new_keys,
                &new_hash_hex,
                transition,
                &etc_json,
            )
            .map_err(|e| format!("atomic SQLite epoch transition failed: {e}"))?;

        if apply_res == EpochTransitionApplyResult::AlreadyApplied {
            return Ok(EpochTransitionOutcome::AlreadyApplied);
        }

        if self.crash_point == Some(EpochCrashPoint::AfterSqliteCommitBeforeMemory) {
            std::process::exit(137);
        }

        // Synchronous in-memory activation point (strictly after SQLite commit).
        // F1: persist final_seed for next epoch's prev_epoch_seed continuity check.
        let next_seed = transition.election_proof.seed_outcome.final_seed;
        self.store
            .save_consensus_meta("last_epoch_seed", &next_seed)
            .map_err(|e| format!("failed to persist last_epoch_seed: {e}"))?;
        self.last_epoch_seed = Some(next_seed);
        self.admission_proofs.clear();
        self.prev_committee_keys = Some(old_keys);
        self.committee_keys = new_keys.clone();
        self.committee_ids = new_keys.keys().cloned().collect();
        self.committee_hash = new_hash;
        self.epoch_id = to_epoch;
        self.current_round = 0;
        self.highest_qc = None;
        self.epoch_history = next_history;
        self.epoch_committees.insert(to_epoch, new_keys);
        self.vote_pool.clear();
        self.timeout_pool.clear();
        self.events_seen.clear();
        self.epoch_vote_pool.clear();
        self.pending_elections.clear();

        Ok(EpochTransitionOutcome::Transitioned)
    }

    /// Return verified transitions strictly after `from_epoch` for peer catch-up.
    pub fn epoch_history_since(&self, from_epoch: u64) -> Vec<VerifiedEpochTransition> {
        self.epoch_history
            .iter()
            .filter(|tx| tx.etc.payload.from_epoch >= from_epoch)
            .cloned()
            .collect()
    }

    pub fn on_epoch_sync_request(&self, from_epoch: u64) -> Vec<P2pConsensusMessage> {
        let transitions = self.epoch_history_since(from_epoch);
        if transitions.is_empty() {
            return vec![];
        }
        vec![P2pConsensusMessage::EpochSyncResponse {
            from_epoch,
            transitions,
        }]
    }

    /// Apply a sequence of caught-up transitions in strict contiguous order.
    pub fn on_epoch_sync_response(
        &mut self,
        transitions: Vec<VerifiedEpochTransition>,
    ) -> Result<Vec<EpochTransitionOutcome>, String> {
        let mut outcomes = Vec::new();
        for (idx, tx) in transitions.into_iter().enumerate() {
            outcomes.push(self.apply_epoch_transition_atomic(&tx)?);
            if idx == 0 && self.crash_point == Some(EpochCrashPoint::DuringCatchup) {
                std::process::exit(137);
            }
        }
        Ok(outcomes)
    }

    /// Classify an inbound `QuorumCertificate`:
    /// - Current epoch QC -> verified against active `committee_keys` -> `CurrentEpoch`
    /// - Older epoch QC -> verified against the historical committee from `epoch_history` -> `HistoricalOnly`
    /// - Future epoch QC or invalid signature -> rejected
    pub fn inspect_qc(
        &self,
        qc: &QuorumCertificate,
        expected_object_id: &str,
    ) -> Result<QcDisposition, String> {
        if qc.epoch_id == self.epoch_id {
            verify_certificate_for_scope(qc, &self.committee_keys, expected_object_id, self.epoch_id)
                .map_err(|e| format!("invalid current-epoch QC: {e}"))?;
            return Ok(QcDisposition::CurrentEpoch);
        }
        if qc.epoch_id < self.epoch_id {
            let hist_keys = self
                .epoch_committees
                .get(&qc.epoch_id)
                .ok_or_else(|| format!("no historical committee for epoch {}", qc.epoch_id))?;
            verify_certificate_for_scope(qc, hist_keys, expected_object_id, qc.epoch_id)
                .map_err(|e| format!("invalid historical QC for epoch {}: {e}", qc.epoch_id))?;
            return Ok(QcDisposition::HistoricalOnly {
                epoch_id: qc.epoch_id,
            });
        }
        Err(format!(
            "future-epoch QC rejected: qc_epoch={} > active_epoch={}",
            qc.epoch_id, self.epoch_id
        ))
    }

    /// Strictly validate a `TimeoutCertificate`: old-epoch TCs are ALWAYS rejected in the new epoch.
    pub fn inspect_tc(&self, tc: &TimeoutCertificate) -> Result<(), String> {
        if tc.epoch_id != self.epoch_id {
            return Err(format!(
                "stale/mismatched TC epoch rejected: tc_epoch={} != active_epoch={}",
                tc.epoch_id, self.epoch_id
            ));
        }
        verify_timeout_certificate_for_epoch(tc, &self.committee_keys, self.epoch_id)
            .map_err(|e| format!("invalid TC: {e}"))
    }
}
