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

use admission::{ElectionProof, VerifiedEpochTransition};
use canonical_encoding::encode_canonical;
use certificates::{
    leader_for_round, trusted_quorum, verify_certificate_for_scope, verify_proposal,
    verify_timeout_certificate_for_epoch, EpochTransitionVote as EtVote, LockedVoteRef,
    QuorumCertificate, ReceiptStatus, SignedProposal, TimeoutCertificate, TimeoutVote,
    ValidatorNode, Vote, VOTE_DOMAIN,
};
use crypto::{verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use event_model::SignedEvent;
use object_state::{validate_transition, ObjectState};
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
use storage::SqliteStore;

pub const APPROVAL_DOMAIN: &str = "NEXUS:APPROVAL:v1";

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
    pub approver_public_key: PublicKeyBytes,
    pub epoch_id: u64,
    pub current_round: u64,
    pub highest_qc: Option<QuorumCertificate>,
    pub last_lock: Option<LockedVoteRef>,
    vote_pool: BTreeMap<VotePoolKey, BTreeMap<String, Vote>>,
    timeout_pool: BTreeMap<(u64, u64), BTreeMap<String, TimeoutVote>>,
    events_seen: BTreeMap<Digest, (SignedEvent, Option<Vec<u8>>)>,
}

impl P2pConsensusEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        node: ValidatorNode,
        store: SqliteStore,
        wallets: BTreeMap<String, ObjectState>,
        policy: AgentPolicy,
        committee_keys: BTreeMap<String, PublicKeyBytes>,
        committee_ids: Vec<String>,
        approver_public_key: PublicKeyBytes,
        epoch_id: u64,
    ) -> Self {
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
        Self {
            node,
            store,
            wallets,
            policy,
            committee_keys,
            committee_ids,
            approver_public_key,
            epoch_id,
            current_round,
            highest_qc,
            last_lock,
            vote_pool: BTreeMap::new(),
            timeout_pool: BTreeMap::new(),
            events_seen: BTreeMap::new(),
        }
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
}
