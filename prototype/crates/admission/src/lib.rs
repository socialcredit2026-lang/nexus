//! Standalone, mechanism-neutral Decentralized Committee Admission & Election crate (`NEXUS v0.7`).
//!
//! Strictly separated from `validator-node` and `EpochTransitionCertificate` in Phase A:
//! - [`candidate`]: Signed `CandidateRegistration` declarations
//! - [`committee`]: `CommitteeConfig` and canonical committee hashing
//! - [`verifier`]: Abstract `AdmissionVerifier` trait + Phase A `GovernanceQuorumVerifier`
//! - [`evidence`]: Self-contained `EquivocationEvidence` fraud proofs
//! - [`election`]: Commit–reveal seed derivation + deterministic `elect_committee`
//! - [`proof`]: Reconstructable `ElectionProof` and independent verification

pub mod beacon;
pub mod candidate;
pub mod committee;
pub mod dkg;
pub mod election;
pub mod evidence;
pub mod proof;
pub mod transition;
pub mod verifier;

pub use beacon::{
    analyze_committee_independence, deal_beacon_shares, lagrange_interpolate_zero, BeaconShare,
    BeaconSharePayload, CommitteeIndependenceReport, ThresholdBeaconVerifier, ValidatorInfraMeta,
    BEACON_OUTPUT_DOMAIN, BEACON_SHARE_DOMAIN, FIELD_PRIME,
};
pub use dkg::{
    combine_beacon_for_certified_session, combine_epoch_beacon, commit_dkg_share,
    compute_commitments_root, compute_complaints_root, compute_qual_hash, derive_dkg_qual_result,
    dkg_aggregate_share, dkg_deal_participant, verify_dkg_qual_certificate, BeaconMessage,
    DkgCommitment, DkgCommitmentPayload, DkgComplaint, DkgComplaintPayload, DkgError,
    DkgQualCertificate, DkgQualVote, DkgSessionResult, DkgShare, EpochBeaconShare,
    EpochBeaconSharePayload, DKG_PROTOCOL_DOMAIN,
};

pub use candidate::{CandidatePayload, CandidateRegistration};
pub use committee::{CommitteeConfig, CommitteeMember};
pub use election::{
    derive_epoch_seed, elect_committee, eligible_set_root, genesis_epoch_seed, ElectionResult,
    RandomnessBeacon, SeedCommit, SeedCommitPayload, SeedOutcome, SeedReveal, SeedRevealPayload,
};
pub use evidence::{EquivocationEvidence, EquivocationKind, EtcEquivocationEvidence};
pub use proof::{verify_election_proof, verify_election_proof_strict, ElectionProof, ProofError};
pub use transition::{verify_verified_epoch_transition, TransitionError, VerifiedEpochTransition};
pub use verifier::{
    AdmissionError, AdmissionVerifier, GovernanceApproval, GovernanceApprovalPayload,
    GovernanceQuorumVerifier,
};
