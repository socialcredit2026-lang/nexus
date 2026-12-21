//! Local BFT committee voting and Quorum Certificate verification
//! (Whitepaper IT Sec. 5.2–5.3: `n = 3f + 1`, quorum `2f + 1`).

use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use event_model::SignedEvent;
use object_state::{validate_transition, ObjectState, ValidationError};
use policy_engine::AgentPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const VOTE_DOMAIN: &str = "NEXUS:VOTE:v1";
pub const TIMEOUT_DOMAIN: &str = "NEXUS:TIMEOUT:v1";
pub const PROPOSAL_DOMAIN: &str = "NEXUS:PROPOSAL:v1";
pub const QC_DOMAIN: &str = "NEXUS:QC:v1";
pub const COMMITTEE_DOMAIN: &str = "NEXUS:COMMITTEE:v1";
pub const EPOCH_TRANSITION_DOMAIN: &str = "NEXUS:EPOCH_TRANSITION:v1";

/// Compute a canonical domain-separated hash binding committee membership,
/// validator public keys, size `n`, and trusted quorum `q = 2f + 1`.
pub fn committee_hash(
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<Digest, CertificateError> {
    let n = committee_keys.len();
    let q = trusted_quorum(n)?;
    let entries: Vec<(&String, &PublicKeyBytes)> = committee_keys.iter().collect();
    let bytes = encode_canonical(&(n as u64, q as u64, entries))
        .map_err(|e| CertificateError::Encoding(e.to_string()))?;
    Ok(crypto::domain_hash(COMMITTEE_DOMAIN, &bytes))
}

/// Payload signed by a quorum of `from_epoch` validators to authorize
/// rotating to `to_epoch = from_epoch + 1` with `to_committee_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTransitionPayload {
    pub from_epoch: u64,
    pub to_epoch: u64,
    pub from_committee_hash: Digest,
    pub to_committee_hash: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTransitionVote {
    pub validator_id: String,
    pub validator_public_key: PublicKeyBytes,
    pub payload: EpochTransitionPayload,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTransitionCertificate {
    pub payload: EpochTransitionPayload,
    pub committee_size: usize,
    pub quorum_threshold: usize,
    pub votes: Vec<EpochTransitionVote>,
}

/// Compact reference to a validator's highest uncommitted local vote lock,
/// reported in `TimeoutVote` (prevents TLC Bug #1: missing lock in timeout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedVoteRef {
    pub state_version: u64,
    pub round: u64,
    pub event_id: Digest,
}

/// Authenticated leader proposal envelope bound to `(epoch_id, round, event_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalPayload {
    pub epoch_id: u64,
    pub round: u64,
    pub proposer_id: String,
    pub object_id: String,
    pub expected_state_version: u64,
    pub event_id: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProposal {
    pub payload: ProposalPayload,
    pub signature: Vec<u8>,
}

/// Signed vote emitted by a validator when timing out on `timed_out_round`.
/// Each validator independently embeds its OWN `highest_qc` (verified in the TC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutPayload {
    pub epoch_id: u64,
    pub timed_out_round: u64,
    pub next_round: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutVoteBody {
    pub payload: TimeoutPayload,
    pub highest_qc: Option<QuorumCertificate>,
    pub locked_event: Option<LockedVoteRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutVote {
    pub validator_id: String,
    pub validator_public_key: PublicKeyBytes,
    pub payload: TimeoutPayload,
    pub highest_qc: Option<QuorumCertificate>,
    pub locked_event: Option<LockedVoteRef>,
    pub signature: Vec<u8>,
}

/// Verifiable Timeout / View-Change Certificate (`2f + 1` signed timeout votes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutCertificate {
    pub epoch_id: u64,
    pub payload: TimeoutPayload,
    pub committee_size: usize,
    pub quorum_threshold: usize,
    pub votes: Vec<TimeoutVote>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VotePayload {
    pub epoch_id: u64,
    pub object_id: String,
    pub state_version: u64,
    pub round: u64,
    pub event_id: Digest,
    pub next_state_commitment: Digest,
    /// Hash commitment to the immediate ancestor QC (`None` only on genesis v0 -> v1).
    pub parent_qc_commitment: Option<Digest>,
    /// Optional destination transition commitments for atomic multi-object QCs.
    pub dest_object_id: Option<String>,
    pub dest_state_version: Option<u64>,
    pub dest_next_state_commitment: Option<Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub validator_id: String,
    pub validator_public_key: PublicKeyBytes,
    pub payload: VotePayload,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub epoch_id: u64,
    pub payload: VotePayload,
    pub quorum_threshold: usize,
    pub committee_size: usize,
    pub votes: Vec<Vote>,
}

impl QuorumCertificate {
    /// Deterministic domain-separated commitment over the canonical QC payload.
    pub fn commitment(&self) -> Result<Digest, CertificateError> {
        let bytes =
            encode_canonical(&self.payload).map_err(|e| CertificateError::Encoding(e.to_string()))?;
        Ok(crypto::domain_hash(QC_DOMAIN, &bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptStatus {
    Submitted,
    Pending,
    Committed,
    Rejected(String),
    Conflicted(String),
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct TransactionReceipt {
    pub event_id: Digest,
    pub status: ReceiptStatus,
    pub new_version: Option<u64>,
    pub certificate: Option<QuorumCertificate>,
}

#[derive(Debug, Error)]
pub enum CertificateError {
    #[error("quorum not reached: got {got}, need {needed}")]
    InsufficientQuorum { got: usize, needed: usize },
    #[error("invalid committee size {0}: must satisfy n = 3f + 1")]
    InvalidCommitteeSize(usize),
    #[error("certificate committee_size mismatch: declared {declared}, trusted {trusted}")]
    CommitteeSizeMismatch { declared: usize, trusted: usize },
    #[error("certificate quorum_threshold mismatch: declared {declared}, trusted {trusted}")]
    QuorumThresholdMismatch { declared: usize, trusted: usize },
    #[error("unknown validator: {0}")]
    UnknownValidator(String),
    #[error("duplicate vote from validator: {0}")]
    DuplicateVote(String),
    #[error("vote payload does not match certificate payload")]
    PayloadMismatch,
    #[error("conflicting quorum certificates detected at state_version={state_version}, round={round}")]
    ConflictingQuorumCertificates { state_version: u64, round: u64 },
    #[error("certificate object_id mismatch: expected {expected}, got {got}")]
    ObjectIdMismatch { expected: String, got: String },
    #[error("epoch mismatch: declared {declared}, expected {expected}")]
    EpochMismatch { declared: u64, expected: u64 },
    #[error("invalid vote signature from validator: {0}")]
    InvalidVoteSignature(String),
    #[error("encoding error: {0}")]
    Encoding(String),
}

pub struct ValidatorNode {
    pub id: String,
    signing_key: SigningKey,
    pub public_key: PublicKeyBytes,
    /// Tracks which event_id this validator already locked for `(object_id, state_version)`.
    locks: BTreeMap<(String, u64), Digest>,
}

impl ValidatorNode {
    pub fn new(id: impl Into<String>, seed: [u8; 32]) -> Self {
        let (signing_key, public_key) = crypto::keypair_from_seed(seed);
        Self {
            id: id.into(),
            signing_key,
            public_key,
            locks: BTreeMap::new(),
        }
    }

    pub fn load_locks(&mut self, locks: BTreeMap<(String, u64), Digest>) {
        self.locks = locks;
    }

    pub fn export_locks(&self) -> &BTreeMap<(String, u64), Digest> {
        &self.locks
    }

    /// Validate transition and sign a vote WITHOUT mutating the in-memory lock map.
    /// Callers MUST durably persist the lock BEFORE calling [`commit_lock`] or returning the vote.
    pub fn prepare_vote(
        &self,
        state: &ObjectState,
        event: &SignedEvent,
        policy: &AgentPolicy,
        now_unix: u64,
        human_approved: bool,
    ) -> Result<(Vote, ObjectState), ReceiptStatus> {
        self.prepare_vote_for_round(state, event, policy, 0, now_unix, human_approved)
    }

    /// Round-aware vote preparation for replicated BFT consensus.
    pub fn prepare_vote_for_round(
        &self,
        state: &ObjectState,
        event: &SignedEvent,
        policy: &AgentPolicy,
        round: u64,
        now_unix: u64,
        human_approved: bool,
    ) -> Result<(Vote, ObjectState), ReceiptStatus> {
        let key = (event.body.object_id.clone(), event.body.expected_state_version);
        if let Some(locked_event_id) = self.locks.get(&key) {
            if *locked_event_id != event.event_id {
                return Err(ReceiptStatus::Conflicted(format!(
                    "validator {} already voted for a different event at {}@v{}",
                    self.id, key.0, key.1
                )));
            }
        }

        let next_state = validate_transition(state, event, policy, now_unix, human_approved)
            .map_err(|e: ValidationError| ReceiptStatus::Rejected(e.to_string()))?;

        let next_commitment = next_state
            .commitment()
            .map_err(|e| ReceiptStatus::Rejected(e.to_string()))?;

        let payload = VotePayload {
            epoch_id: 0,
            object_id: state.object_id.clone(),
            state_version: next_state.version,
            round,
            event_id: event.event_id,
            next_state_commitment: next_commitment,
            parent_qc_commitment: None,
            dest_object_id: None,
            dest_state_version: None,
            dest_next_state_commitment: None,
        };
        let bytes = encode_canonical(&payload).map_err(|e| ReceiptStatus::Rejected(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(&self.signing_key, VOTE_DOMAIN, &bytes);

        let vote = Vote {
            validator_id: self.id.clone(),
            validator_public_key: self.public_key,
            payload,
            signature: sig.to_vec(),
        };
        Ok((vote, next_state))
    }

    /// Round-aware atomic multi-object vote preparation: certifies BOTH source debit
    /// AND destination credit commitments inside a single signed `VotePayload`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_atomic_vote_for_round(
        &self,
        source_state: &ObjectState,
        dest_state: &ObjectState,
        event: &SignedEvent,
        policy: &AgentPolicy,
        epoch_id: u64,
        round: u64,
        parent_qc_commitment: Option<Digest>,
        now_unix: u64,
        human_approved: bool,
        allow_tc_unlock: bool,
    ) -> Result<(Vote, ObjectState, ObjectState), ReceiptStatus> {
        let key = (event.body.object_id.clone(), event.body.expected_state_version);
        if !allow_tc_unlock {
            if let Some(locked_event_id) = self.locks.get(&key) {
                if *locked_event_id != event.event_id {
                    return Err(ReceiptStatus::Conflicted(format!(
                        "validator {} already voted for a different event at {}@v{}",
                        self.id, key.0, key.1
                    )));
                }
            }
        }

        let next_source = validate_transition(source_state, event, policy, now_unix, human_approved)
            .map_err(|e: ValidationError| ReceiptStatus::Rejected(e.to_string()))?;

        let mut next_dest = dest_state.clone();
        next_dest.balance_minor = next_dest
            .balance_minor
            .checked_add(event.body.operation.amount_minor)
            .ok_or_else(|| ReceiptStatus::Rejected("destination balance overflow".into()))?;
        next_dest.version += 1;
        next_dest.last_event_id = Some(event.event_id);

        let next_src_commit = next_source
            .commitment()
            .map_err(|e| ReceiptStatus::Rejected(e.to_string()))?;
        let next_dst_commit = next_dest
            .commitment()
            .map_err(|e| ReceiptStatus::Rejected(e.to_string()))?;

        let payload = VotePayload {
            epoch_id,
            object_id: source_state.object_id.clone(),
            state_version: next_source.version,
            round,
            event_id: event.event_id,
            next_state_commitment: next_src_commit,
            parent_qc_commitment,
            dest_object_id: Some(next_dest.object_id.clone()),
            dest_state_version: Some(next_dest.version),
            dest_next_state_commitment: Some(next_dst_commit),
        };
        let bytes = encode_canonical(&payload).map_err(|e| ReceiptStatus::Rejected(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(&self.signing_key, VOTE_DOMAIN, &bytes);

        let vote = Vote {
            validator_id: self.id.clone(),
            validator_public_key: self.public_key,
            payload,
            signature: sig.to_vec(),
        };
        Ok((vote, next_source, next_dest))
    }

    /// Sign an authenticated proposal envelope as the leader of `(epoch_id, round)`.
    pub fn sign_proposal(
        &self,
        epoch_id: u64,
        round: u64,
        object_id: &str,
        expected_state_version: u64,
        event_id: Digest,
    ) -> Result<SignedProposal, CertificateError> {
        let payload = ProposalPayload {
            epoch_id,
            round,
            proposer_id: self.id.clone(),
            object_id: object_id.to_string(),
            expected_state_version,
            event_id,
        };
        let bytes = encode_canonical(&payload).map_err(|e| CertificateError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(&self.signing_key, PROPOSAL_DOMAIN, &bytes);
        Ok(SignedProposal {
            payload,
            signature: sig.to_vec(),
        })
    }

    /// Sign an epoch transition vote authorizing `from_epoch -> from_epoch + 1`.
    pub fn sign_epoch_transition(
        &self,
        from_epoch: u64,
        from_committee_hash: Digest,
        to_committee_hash: Digest,
    ) -> Result<EpochTransitionVote, CertificateError> {
        let payload = EpochTransitionPayload {
            from_epoch,
            to_epoch: from_epoch.saturating_add(1),
            from_committee_hash,
            to_committee_hash,
        };
        let bytes =
            encode_canonical(&payload).map_err(|e| CertificateError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(&self.signing_key, EPOCH_TRANSITION_DOMAIN, &bytes);
        Ok(EpochTransitionVote {
            validator_id: self.id.clone(),
            validator_public_key: self.public_key,
            payload,
            signature: sig.to_vec(),
        })
    }

    /// Sign a timeout / view-change vote for advancing from `timed_out_round` to `timed_out_round + 1`.
    /// Embeds BOTH this validator's `highest_qc` AND its highest uncommitted `locked_event`
    /// inside the signed body (closes TLC Bug #1).
    pub fn sign_timeout_vote(
        &self,
        timed_out_round: u64,
        highest_qc: Option<&QuorumCertificate>,
    ) -> Result<TimeoutVote, CertificateError> {
        self.sign_timeout_vote_with_lock(0, timed_out_round, highest_qc, None)
    }

    pub fn sign_timeout_vote_with_lock(
        &self,
        epoch_id: u64,
        timed_out_round: u64,
        highest_qc: Option<&QuorumCertificate>,
        locked_event: Option<&LockedVoteRef>,
    ) -> Result<TimeoutVote, CertificateError> {
        let payload = TimeoutPayload {
            epoch_id,
            timed_out_round,
            next_round: timed_out_round.saturating_add(1),
        };
        let body = TimeoutVoteBody {
            payload: payload.clone(),
            highest_qc: highest_qc.cloned(),
            locked_event: locked_event.cloned(),
        };
        let bytes = encode_canonical(&body).map_err(|e| CertificateError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(&self.signing_key, TIMEOUT_DOMAIN, &bytes);
        Ok(TimeoutVote {
            validator_id: self.id.clone(),
            validator_public_key: self.public_key,
            payload,
            highest_qc: highest_qc.cloned(),
            locked_event: locked_event.cloned(),
            signature: sig.to_vec(),
        })
    }

    /// Record a lock in memory after durable storage has confirmed the write.
    pub fn commit_lock(&mut self, object_id: String, state_version: u64, event_id: Digest) {
        self.locks.insert((object_id, state_version), event_id);
    }

    /// Release an uncommitted lock in memory after verifying a safe-node `TimeoutCertificate`.
    pub fn release_lock(&mut self, object_id: &str, state_version: u64) {
        self.locks.remove(&(object_id.to_string(), state_version));
    }

    pub fn validate_and_vote(
        &mut self,
        state: &ObjectState,
        event: &SignedEvent,
        policy: &AgentPolicy,
        now_unix: u64,
        human_approved: bool,
    ) -> Result<(Vote, ObjectState), ReceiptStatus> {
        let (vote, next_state) =
            self.prepare_vote(state, event, policy, now_unix, human_approved)?;
        self.commit_lock(
            event.body.object_id.clone(),
            event.body.expected_state_version,
            event.event_id,
        );
        Ok((vote, next_state))
    }
}

pub struct LocalCommittee {
    pub validators: Vec<ValidatorNode>,
    pub f: usize,
}

impl LocalCommittee {
    pub fn new(validators: Vec<ValidatorNode>, f: usize) -> Self {
        assert_eq!(
            validators.len(),
            3 * f + 1,
            "BFT committee requires n = 3f + 1 validators"
        );
        Self { validators, f }
    }

    pub fn quorum_threshold(&self) -> usize {
        2 * self.f + 1
    }

    pub fn public_keys(&self) -> BTreeMap<String, PublicKeyBytes> {
        self.validators
            .iter()
            .map(|v| (v.id.clone(), v.public_key))
            .collect()
    }

    /// Submit an event to the committee and attempt to produce a Quorum Certificate.
    pub fn process_event(
        &mut self,
        state: &mut ObjectState,
        event: &SignedEvent,
        policy: &AgentPolicy,
        now_unix: u64,
        human_approved: bool,
    ) -> TransactionReceipt {
        let mut votes = Vec::new();
        let mut chosen_next_state: Option<ObjectState> = None;
        let mut first_error: Option<ReceiptStatus> = None;

        for validator in &mut self.validators {
            match validator.validate_and_vote(state, event, policy, now_unix, human_approved) {
                Ok((vote, next_state)) => {
                    if chosen_next_state.is_none() {
                        chosen_next_state = Some(next_state);
                    }
                    votes.push(vote);
                }
                Err(err) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }

        let needed = self.quorum_threshold();
        if votes.len() >= needed {
            let payload = votes[0].payload.clone();
            let qc = QuorumCertificate {
                epoch_id: payload.epoch_id,
                payload,
                quorum_threshold: needed,
                committee_size: self.validators.len(),
                votes,
            };
            let next = chosen_next_state.expect("votes non-empty implies next state exists");
            *state = next;
            TransactionReceipt {
                event_id: event.event_id,
                status: ReceiptStatus::Committed,
                new_version: Some(state.version),
                certificate: Some(qc),
            }
        } else {
            TransactionReceipt {
                event_id: event.event_id,
                status: first_error.unwrap_or_else(|| {
                    ReceiptStatus::Unavailable("quorum could not be reached".into())
                }),
                new_version: None,
                certificate: None,
            }
        }
    }
}

/// Deterministic round-robin leader election for a given view/round.
pub fn leader_for_round<'a>(round: u64, committee_ids: &'a [String]) -> &'a str {
    let idx = (round as usize) % committee_ids.len();
    &committee_ids[idx]
}

/// Compute trusted BFT quorum `(n, q)` from the committee size (`n = 3f + 1`, `q = 2f + 1`).
pub fn trusted_quorum(committee_size: usize) -> Result<usize, CertificateError> {
    if committee_size < 4 || (committee_size - 1) % 3 != 0 {
        return Err(CertificateError::InvalidCommitteeSize(committee_size));
    }
    let f = (committee_size - 1) / 3;
    Ok(2 * f + 1)
}

/// Independent verification of a Quorum Certificate without participating in consensus.
///
/// SECURITY: Never trusts `qc.quorum_threshold` or `qc.committee_size`. Both are
/// derived strictly from the trusted `committee_keys` map.
pub fn verify_certificate(
    qc: &QuorumCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), CertificateError> {
    let trusted_n = committee_keys.len();
    let trusted_q = trusted_quorum(trusted_n)?;

    if qc.epoch_id != qc.payload.epoch_id {
        return Err(CertificateError::EpochMismatch {
            declared: qc.epoch_id,
            expected: qc.payload.epoch_id,
        });
    }
    if qc.committee_size != trusted_n {
        return Err(CertificateError::CommitteeSizeMismatch {
            declared: qc.committee_size,
            trusted: trusted_n,
        });
    }
    if qc.quorum_threshold != trusted_q {
        return Err(CertificateError::QuorumThresholdMismatch {
            declared: qc.quorum_threshold,
            trusted: trusted_q,
        });
    }
    if qc.votes.len() < trusted_q {
        return Err(CertificateError::InsufficientQuorum {
            got: qc.votes.len(),
            needed: trusted_q,
        });
    }

    let bytes = encode_canonical(&qc.payload).map_err(|e| CertificateError::Encoding(e.to_string()))?;
    let mut seen = BTreeSet::new();

    for vote in &qc.votes {
        let Some(expected_pk) = committee_keys.get(&vote.validator_id) else {
            return Err(CertificateError::UnknownValidator(vote.validator_id.clone()));
        };
        if !seen.insert(vote.validator_id.clone()) {
            return Err(CertificateError::DuplicateVote(vote.validator_id.clone()));
        }
        if vote.payload != qc.payload {
            return Err(CertificateError::PayloadMismatch);
        }
        let sig_bytes: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
        verify_domain(expected_pk, VOTE_DOMAIN, &bytes, &sig_bytes)
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
    }

    Ok(())
}

/// Verify that a `SignedProposal` was genuinely signed by the authorized leader for `(expected_epoch, expected_round)`.
pub fn verify_proposal(
    proposal: &SignedProposal,
    expected_epoch: u64,
    expected_round: u64,
    expected_event_id: &Digest,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    committee_ids: &[String],
) -> Result<(), CertificateError> {
    if proposal.payload.epoch_id != expected_epoch {
        return Err(CertificateError::EpochMismatch {
            declared: proposal.payload.epoch_id,
            expected: expected_epoch,
        });
    }
    if proposal.payload.round != expected_round || proposal.payload.event_id != *expected_event_id {
        return Err(CertificateError::PayloadMismatch);
    }
    let expected_leader = leader_for_round(expected_round, committee_ids);
    if proposal.payload.proposer_id != expected_leader {
        return Err(CertificateError::UnknownValidator(format!(
            "unauthorized proposer '{}' (expected '{expected_leader}')",
            proposal.payload.proposer_id
        )));
    }
    let Some(expected_pk) = committee_keys.get(&proposal.payload.proposer_id) else {
        return Err(CertificateError::UnknownValidator(
            proposal.payload.proposer_id.clone(),
        ));
    };
    let bytes = encode_canonical(&proposal.payload)
        .map_err(|e| CertificateError::Encoding(e.to_string()))?;
    let sig_bytes: SignatureBytes = proposal
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| CertificateError::InvalidVoteSignature(proposal.payload.proposer_id.clone()))?;
    verify_domain(expected_pk, PROPOSAL_DOMAIN, &bytes, &sig_bytes)
        .map_err(|_| CertificateError::InvalidVoteSignature(proposal.payload.proposer_id.clone()))?;
    Ok(())
}

/// Extract the highest verified `QuorumCertificate` embedded across all votes in a TC.
///
/// SECURITY: Returns `Err(CertificateError::ConflictingQuorumCertificates)` if two
/// embedded QCs in the same TC disagree on `event_id` or `next_state_commitment`
/// for the same `state_version` (never silently picks one).
pub fn highest_qc_from_tc(tc: &TimeoutCertificate) -> Result<Option<&QuorumCertificate>, CertificateError> {
    let mut best: Option<&QuorumCertificate> = None;
    for qc in tc.votes.iter().filter_map(|v| v.highest_qc.as_ref()) {
        if let Some(prev) = best {
            if qc.payload.state_version == prev.payload.state_version {
                if qc.payload.event_id != prev.payload.event_id
                    || qc.payload.next_state_commitment != prev.payload.next_state_commitment
                {
                    return Err(CertificateError::ConflictingQuorumCertificates {
                        state_version: qc.payload.state_version,
                        round: qc.payload.round,
                    });
                }
                if qc.payload.round > prev.payload.round {
                    best = Some(qc);
                }
            } else if qc.payload.state_version > prev.payload.state_version {
                best = Some(qc);
            }
        } else {
            best = Some(qc);
        }
    }
    Ok(best)
}

/// Independent verification of a Timeout / View-Change Certificate (TC).
/// Never trusts `tc.committee_size` or `tc.quorum_threshold`.
/// Also verifies EVERY embedded `highest_qc` and checks for conflicting QCs.
pub fn verify_timeout_certificate(
    tc: &TimeoutCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), CertificateError> {
    let trusted_n = committee_keys.len();
    let trusted_q = trusted_quorum(trusted_n)?;

    if tc.committee_size != trusted_n {
        return Err(CertificateError::CommitteeSizeMismatch {
            declared: tc.committee_size,
            trusted: trusted_n,
        });
    }
    if tc.quorum_threshold != trusted_q {
        return Err(CertificateError::QuorumThresholdMismatch {
            declared: tc.quorum_threshold,
            trusted: trusted_q,
        });
    }
    if tc.epoch_id != tc.payload.epoch_id {
        return Err(CertificateError::EpochMismatch {
            declared: tc.epoch_id,
            expected: tc.payload.epoch_id,
        });
    }
    if tc.payload.next_round != tc.payload.timed_out_round.saturating_add(1) {
        return Err(CertificateError::PayloadMismatch);
    }
    if tc.votes.len() < trusted_q {
        return Err(CertificateError::InsufficientQuorum {
            got: tc.votes.len(),
            needed: trusted_q,
        });
    }

    let mut seen = BTreeSet::new();
    for vote in &tc.votes {
        let Some(expected_pk) = committee_keys.get(&vote.validator_id) else {
            return Err(CertificateError::UnknownValidator(vote.validator_id.clone()));
        };
        if !seen.insert(vote.validator_id.clone()) {
            return Err(CertificateError::DuplicateVote(vote.validator_id.clone()));
        }
        if vote.payload.epoch_id != tc.epoch_id {
            return Err(CertificateError::EpochMismatch {
                declared: vote.payload.epoch_id,
                expected: tc.epoch_id,
            });
        }
        if vote.payload != tc.payload {
            return Err(CertificateError::PayloadMismatch);
        }
        if let Some(ref embedded_qc) = vote.highest_qc {
            if embedded_qc.epoch_id > tc.epoch_id {
                return Err(CertificateError::EpochMismatch {
                    declared: embedded_qc.epoch_id,
                    expected: tc.epoch_id,
                });
            }
            verify_certificate(embedded_qc, committee_keys)?;
        }
        let body = TimeoutVoteBody {
            payload: vote.payload.clone(),
            highest_qc: vote.highest_qc.clone(),
            locked_event: vote.locked_event.clone(),
        };
        let bytes = encode_canonical(&body).map_err(|e| CertificateError::Encoding(e.to_string()))?;
        let sig_bytes: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
        verify_domain(expected_pk, TIMEOUT_DOMAIN, &bytes, &sig_bytes)
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
    }
    // Fail closed if any two embedded QCs conflict at the same state_version.
    let _ = highest_qc_from_tc(tc)?;
    // Also fail closed if any two reported `locked_event` records conflict at the same (state_version, round)
    // (closes TLC Bug #2: ambiguous lock selection inside FormTC).
    let mut seen_locks: BTreeMap<(u64, u64), Digest> = BTreeMap::new();
    for vote in &tc.votes {
        if let Some(ref lock_ref) = vote.locked_event {
            let key = (lock_ref.state_version, lock_ref.round);
            if let Some(prev_ev) = seen_locks.get(&key) {
                if *prev_ev != lock_ref.event_id {
                    return Err(CertificateError::ConflictingQuorumCertificates {
                        state_version: lock_ref.state_version,
                        round: lock_ref.round,
                    });
                }
            } else {
                seen_locks.insert(key, lock_ref.event_id);
            }
        }
    }
    Ok(())
}

/// Verify an `EpochTransitionCertificate` authorizing rotation from `from_epoch`
/// to `to_epoch = from_epoch + 1` with explicit `committee_hash` bindings.
/// Rejects epoch jumps (e.g. 1 -> 3), mismatched committee hashes, and forged thresholds.
pub fn verify_epoch_transition_certificate(
    etc: &EpochTransitionCertificate,
    from_committee_keys: &BTreeMap<String, PublicKeyBytes>,
    to_committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), CertificateError> {
    if etc.payload.to_epoch != etc.payload.from_epoch.saturating_add(1) {
        return Err(CertificateError::EpochMismatch {
            declared: etc.payload.to_epoch,
            expected: etc.payload.from_epoch.saturating_add(1),
        });
    }
    let expected_from_hash = committee_hash(from_committee_keys)?;
    let expected_to_hash = committee_hash(to_committee_keys)?;
    if etc.payload.from_committee_hash != expected_from_hash
        || etc.payload.to_committee_hash != expected_to_hash
    {
        return Err(CertificateError::PayloadMismatch);
    }

    let trusted_n = from_committee_keys.len();
    let trusted_q = trusted_quorum(trusted_n)?;
    if etc.committee_size != trusted_n {
        return Err(CertificateError::CommitteeSizeMismatch {
            declared: etc.committee_size,
            trusted: trusted_n,
        });
    }
    if etc.quorum_threshold != trusted_q {
        return Err(CertificateError::QuorumThresholdMismatch {
            declared: etc.quorum_threshold,
            trusted: trusted_q,
        });
    }
    if etc.votes.len() < trusted_q {
        return Err(CertificateError::InsufficientQuorum {
            got: etc.votes.len(),
            needed: trusted_q,
        });
    }

    let bytes =
        encode_canonical(&etc.payload).map_err(|e| CertificateError::Encoding(e.to_string()))?;
    let mut seen = BTreeSet::new();
    for vote in &etc.votes {
        let Some(expected_pk) = from_committee_keys.get(&vote.validator_id) else {
            return Err(CertificateError::UnknownValidator(vote.validator_id.clone()));
        };
        if !seen.insert(vote.validator_id.clone()) {
            return Err(CertificateError::DuplicateVote(vote.validator_id.clone()));
        }
        if vote.payload != etc.payload {
            return Err(CertificateError::PayloadMismatch);
        }
        let sig_bytes: SignatureBytes = vote
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
        verify_domain(expected_pk, EPOCH_TRANSITION_DOMAIN, &bytes, &sig_bytes)
            .map_err(|_| CertificateError::InvalidVoteSignature(vote.validator_id.clone()))?;
    }
    Ok(())
}

/// Verify an entire chain of QCs recursively back to genesis (`state_version == 1`,
/// `parent_qc_commitment == None`), validating every QC cryptographically against the
/// authorized committee keys for its declared epoch.
///
/// NOTE: BLAKE3 `parent_qc_commitment` binds identity, NOT validity; every ancestor QC
/// MUST pass full quorum + Ed25519 signature + object_id verification.
pub fn verify_qc_chain_with_epochs(
    chain: &[(QuorumCertificate, u64)],
    epoch_committees: &BTreeMap<u64, BTreeMap<String, PublicKeyBytes>>,
    expected_object_id: &str,
) -> Result<(), CertificateError> {
    if chain.is_empty() {
        return Err(CertificateError::PayloadMismatch);
    }

    // Genesis link check: chain must start at state_version == 1 with no parent.
    let (genesis_qc, genesis_epoch) = &chain[0];
    let Some(genesis_keys) = epoch_committees.get(genesis_epoch) else {
        return Err(CertificateError::UnknownValidator(format!(
            "unknown epoch {genesis_epoch}"
        )));
    };
    verify_certificate_for_scope(genesis_qc, genesis_keys, expected_object_id, *genesis_epoch)?;
    if genesis_qc.payload.state_version != 1 || genesis_qc.payload.parent_qc_commitment.is_some() {
        return Err(CertificateError::PayloadMismatch);
    }

    // Recursive verification of every subsequent link with its epoch's authorized committee.
    for pair in chain.windows(2) {
        let (parent_qc, parent_epoch) = &pair[0];
        let (child_qc, child_epoch) = &pair[1];
        if child_epoch < parent_epoch || *child_epoch > parent_epoch.saturating_add(1) {
            return Err(CertificateError::EpochMismatch {
                declared: *child_epoch,
                expected: parent_epoch.saturating_add(1),
            });
        }
        let Some(child_keys) = epoch_committees.get(child_epoch) else {
            return Err(CertificateError::UnknownValidator(format!(
                "unknown epoch {child_epoch}"
            )));
        };
        verify_certificate_for_scope(child_qc, child_keys, expected_object_id, *child_epoch)?;
        if child_qc.payload.state_version != parent_qc.payload.state_version.saturating_add(1) {
            return Err(CertificateError::PayloadMismatch);
        }
        let expected_parent_commit = parent_qc.commitment()?;
        if child_qc.payload.parent_qc_commitment != Some(expected_parent_commit) {
            return Err(CertificateError::PayloadMismatch);
        }
    }

    Ok(())
}

/// Verify that a child QC strictly extends `expected_parent_qc` for `expected_object_id`.
/// Rejects missing parent, wrong version, mismatched `parent_qc_commitment`,
/// incompatible chain parents, and cross-object replay.
pub fn verify_qc_ancestry(
    child_qc: &QuorumCertificate,
    expected_parent_qc: &QuorumCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    expected_object_id: &str,
) -> Result<(), CertificateError> {
    verify_certificate_for_object(expected_parent_qc, committee_keys, expected_object_id)?;
    verify_certificate_for_object(child_qc, committee_keys, expected_object_id)?;

    if child_qc.payload.state_version != expected_parent_qc.payload.state_version.saturating_add(1) {
        return Err(CertificateError::PayloadMismatch);
    }
    let expected_commit = expected_parent_qc.commitment()?;
    match child_qc.payload.parent_qc_commitment {
        Some(actual) if actual == expected_commit => Ok(()),
        _ => Err(CertificateError::PayloadMismatch),
    }
}

/// Verify that a QC strictly belongs to `expected_object_id`, `expected_epoch_id`, and trusted committee.
pub fn verify_certificate_for_scope(
    qc: &QuorumCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    expected_object_id: &str,
    expected_epoch_id: u64,
) -> Result<(), CertificateError> {
    verify_certificate_for_object(qc, committee_keys, expected_object_id)?;
    if qc.epoch_id != expected_epoch_id {
        return Err(CertificateError::EpochMismatch {
            declared: qc.epoch_id,
            expected: expected_epoch_id,
        });
    }
    Ok(())
}

/// Disposition of a QC when evaluated relative to a node's active epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochQcDisposition {
    /// Valid under the currently active epoch and committee; may advance active state.
    ActiveEpoch,
    /// Valid under the immediately preceding epoch (`active_epoch - 1`) and its committee;
    /// MUST be treated as read-only historical/ancestry proof and MUST NOT advance active
    /// state, rounds, or locks.
    HistoricalOnly { epoch_id: u64 },
}

/// Evaluate a QC under explicit delayed-QC epoch rules:
/// - `qc.epoch_id == active_epoch`: verified against `active_committee` -> `ActiveEpoch`.
/// - `qc.epoch_id + 1 == active_epoch`: verified against `prev_committee` -> `HistoricalOnly`.
/// - Older stale epochs, future epochs, or missing `prev_committee` -> `Err(EpochMismatch)`.
pub fn verify_qc_for_active_epoch(
    qc: &QuorumCertificate,
    active_epoch: u64,
    active_committee: &BTreeMap<String, PublicKeyBytes>,
    prev_committee: Option<&BTreeMap<String, PublicKeyBytes>>,
    expected_object_id: &str,
) -> Result<EpochQcDisposition, CertificateError> {
    if qc.epoch_id == active_epoch {
        verify_certificate_for_scope(qc, active_committee, expected_object_id, active_epoch)?;
        return Ok(EpochQcDisposition::ActiveEpoch);
    }
    if active_epoch > 0 && qc.epoch_id == active_epoch - 1 {
        let Some(prev_keys) = prev_committee else {
            return Err(CertificateError::EpochMismatch {
                declared: qc.epoch_id,
                expected: active_epoch,
            });
        };
        verify_certificate_for_scope(qc, prev_keys, expected_object_id, qc.epoch_id)?;
        return Ok(EpochQcDisposition::HistoricalOnly {
            epoch_id: qc.epoch_id,
        });
    }
    Err(CertificateError::EpochMismatch {
        declared: qc.epoch_id,
        expected: active_epoch,
    })
}

/// Strict rule for delayed/future TimeoutCertificates:
/// a TC from ANY epoch other than `active_epoch` is unconditionally rejected.
pub fn verify_tc_for_active_epoch(
    tc: &TimeoutCertificate,
    active_epoch: u64,
    active_committee: &BTreeMap<String, PublicKeyBytes>,
) -> Result<(), CertificateError> {
    if tc.epoch_id != active_epoch {
        return Err(CertificateError::EpochMismatch {
            declared: tc.epoch_id,
            expected: active_epoch,
        });
    }
    verify_timeout_certificate_for_epoch(tc, active_committee, active_epoch)
}

/// Verify that a TimeoutCertificate strictly belongs to `expected_epoch_id` and trusted committee.
pub fn verify_timeout_certificate_for_epoch(
    tc: &TimeoutCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    expected_epoch_id: u64,
) -> Result<(), CertificateError> {
    verify_timeout_certificate(tc, committee_keys)?;
    if tc.epoch_id != expected_epoch_id {
        return Err(CertificateError::EpochMismatch {
            declared: tc.epoch_id,
            expected: expected_epoch_id,
        });
    }
    Ok(())
}

/// Verify that a QC strictly belongs to `expected_object_id` and the trusted committee.
pub fn verify_certificate_for_object(
    qc: &QuorumCertificate,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
    expected_object_id: &str,
) -> Result<(), CertificateError> {
    verify_certificate(qc, committee_keys)?;
    if qc.payload.object_id != expected_object_id {
        return Err(CertificateError::ObjectIdMismatch {
            expected: expected_object_id.to_string(),
            got: qc.payload.object_id.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_certificate_requires_valid_quorum() {
        let v1 = ValidatorNode::new("V1", [11u8; 32]);
        let v2 = ValidatorNode::new("V2", [12u8; 32]);
        let v3 = ValidatorNode::new("V3", [13u8; 32]);
        let v4 = ValidatorNode::new("V4", [14u8; 32]);
        let mut keys = BTreeMap::new();
        for v in [&v1, &v2, &v3, &v4] {
            keys.insert(v.id.clone(), v.public_key);
        }

        let tv1 = v1.sign_timeout_vote(2, None).unwrap();
        let tv2 = v2.sign_timeout_vote(2, None).unwrap();
        let tv3 = v3.sign_timeout_vote(2, None).unwrap();

        let bad_tc = TimeoutCertificate {
            epoch_id: 0,
            payload: tv1.payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes: vec![tv1.clone(), tv2.clone()],
        };
        assert!(verify_timeout_certificate(&bad_tc, &keys).is_err());

        let good_tc = TimeoutCertificate {
            epoch_id: 0,
            payload: tv1.payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes: vec![tv1, tv2, tv3],
        };
        assert!(verify_timeout_certificate(&good_tc, &keys).is_ok());
    }

    #[test]
    fn rejects_forged_low_quorum_threshold() {
        let v1 = ValidatorNode::new("V1", [11u8; 32]);
        let v2 = ValidatorNode::new("V2", [12u8; 32]);
        let v3 = ValidatorNode::new("V3", [13u8; 32]);
        let v4 = ValidatorNode::new("V4", [14u8; 32]);

        let mut committee_keys = BTreeMap::new();
        for v in [&v1, &v2, &v3, &v4] {
            committee_keys.insert(v.id.clone(), v.public_key);
        }

        let payload = VotePayload {
            epoch_id: 0,
            object_id: "wallet:agent-A".into(),
            state_version: 1,
            round: 0,
            event_id: [0xAB; 32],
            next_state_commitment: [0xCD; 32],
            parent_qc_commitment: None,
            dest_object_id: None,
            dest_state_version: None,
            dest_next_state_commitment: None,
        };
        let bytes = encode_canonical(&payload).unwrap();
        let sig = sign_domain(&v1.signing_key, VOTE_DOMAIN, &bytes);
        let single_vote = Vote {
            validator_id: "V1".into(),
            validator_public_key: v1.public_key,
            payload: payload.clone(),
            signature: sig.to_vec(),
        };

        // Attacker lies and claims quorum_threshold = 1 with only 1 valid vote.
        let forged = QuorumCertificate {
            epoch_id: 0,
            payload,
            quorum_threshold: 1,
            committee_size: 4,
            votes: vec![single_vote],
        };

        assert!(matches!(
            verify_certificate(&forged, &committee_keys),
            Err(CertificateError::QuorumThresholdMismatch {
                declared: 1,
                trusted: 3
            })
        ));
    }
}
