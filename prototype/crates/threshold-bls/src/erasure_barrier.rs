//! NEXUS v0.28 — Atomic Erasure Barrier & `ShareErasureCertificate`.
//!
//! Remediates the `v0.27` TLC `EC=12` counterexample (rotation/erasure race) by
//! embedding an explicit, monotonic, fail-closed erasure barrier into the share
//! rotation state machine:
//!
//! ```text
//! OldGenerationActive -> ResharingPrepared -> ErasurePending
//!     -> ErasureAttestationsCollected -> RotationAuthorized -> NewGenerationActive
//! ```
//!
//! **Honesty boundary on erasure attestations:**
//! A digital signature on an attestation proves *who* declared erasure, NOT that
//! physical media erasure occurred. Every attestation therefore carries an explicit
//! [`ErasureAssuranceLevel`] distinguishing software attestations from storage/HSM
//! verification and formal-model assumptions.

use crate::BlsError;
use canonical_encoding::encode_canonical;
use crypto::{sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SHARE_ERASURE_ATTESTATION_DOMAIN: &str = "NEXUS:SHARE_ERASURE_ATTEST:v1";
pub const ERASURE_POLICY_VERSION_V1: u32 = 1;

/// Explicit distinction of erasure assurance strength (never conflate software
/// signatures with cryptographic proof of physical erasure!).
/// Ordered strictly from weakest to strongest assurance for threshold policy checks.
/// `FormalModelAssumption` is intentionally excluded from runtime ordering checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErasureAssuranceLevel {
    SoftwareAttestation,
    StorageVerified,
    HsmOrHardwareVerified,
    FormalModelAssumption,
}

impl ErasureAssuranceLevel {
    /// Returns true if `self` satisfies the policy's `min_required` assurance level.
    /// `FormalModelAssumption` NEVER satisfies a real runtime erasure policy.
    pub fn meets_minimum(self, min_required: Self) -> bool {
        let rank = |lvl: Self| -> Option<u8> {
            match lvl {
                Self::SoftwareAttestation => Some(1),
                Self::StorageVerified => Some(2),
                Self::HsmOrHardwareVerified => Some(3),
                Self::FormalModelAssumption => None,
            }
        };
        match (rank(self), rank(min_required)) {
            (Some(got), Some(need)) => got >= need,
            _ => false,
        }
    }
}

/// Derive the canonical `required_validators` set strictly from the authenticated
/// committee key map so callers cannot shrink it to weaken the erasure barrier.
pub fn derive_required_validators_from_committee(
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> BTreeSet<String> {
    committee_keys.keys().cloned().collect()
}

/// Explicit status of an external high-water mark anchor (avoids using magic
/// sentinel integers like `u64::MAX` that could be confused with a valid generation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorStatus {
    Available(u64),
    Unavailable,
}

/// Independent high-water mark anchor stored **outside** the SQLite database's
/// rollback domain (e.g. HSM monotonic counter, remote quorum anchor, or append-only log).
pub trait ExternalHighWaterMark {
    fn current_hwm_generation(&self) -> u64;

    /// Preferred explicit API distinguishing unavailability from any numeric generation.
    fn anchor_status(&self) -> AnchorStatus {
        AnchorStatus::Available(self.current_hwm_generation())
    }
}

/// Canonical payload signed by a validator attesting erasure of its `share_generation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareErasureAttestationPayload {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dkg_session_id: Digest,
    pub share_generation: u64,
    pub validator_id: String,
    pub old_share_commitment: Digest,
    pub erasure_policy_version: u32,
    pub assurance_level: ErasureAssuranceLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareErasureAttestation {
    pub payload: ShareErasureAttestationPayload,
    pub signature: Vec<u8>,
}

impl ShareErasureAttestation {
    pub fn sign(
        payload: ShareErasureAttestationPayload,
        sk: &SigningKey,
    ) -> Result<Self, BlsError> {
        let bytes = encode_canonical(&payload).map_err(|e| BlsError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, SHARE_ERASURE_ATTESTATION_DOMAIN, &bytes).to_vec();
        Ok(Self { payload, signature })
    }

    pub fn verify(
        &self,
        expected_epoch: u64,
        expected_committee_hash: &Digest,
        expected_session_id: &Digest,
        expected_generation: u64,
        expected_policy_version: u32,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), BlsError> {
        let p = &self.payload;
        if p.epoch_id != expected_epoch
            || p.committee_hash != *expected_committee_hash
            || p.dkg_session_id != *expected_session_id
            || p.share_generation != expected_generation
            || p.erasure_policy_version != expected_policy_version
        {
            return Err(BlsError::BindingMismatch);
        }
        let Some(pk) = committee_keys.get(&p.validator_id) else {
            return Err(BlsError::InvalidSignature);
        };
        let bytes = encode_canonical(p).map_err(|e| BlsError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| BlsError::InvalidSignature)?;
        verify_domain(pk, SHARE_ERASURE_ATTESTATION_DOMAIN, &bytes, &sig)
            .map_err(|_| BlsError::InvalidSignature)
    }
}

/// Quorum/full-set certificate proving that every required validator attested erasure
/// of `share_generation` before `share_generation + 1` may be activated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareErasureCertificate {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dkg_session_id: Digest,
    pub share_generation: u64,
    pub erasure_policy_version: u32,
    pub attestations: Vec<ShareErasureAttestation>,
}

impl ShareErasureCertificate {
    /// Verify that EVERY validator in `required_validators` provided a unique,
    /// validly signed attestation matching the exact context and policy version.
    pub fn verify(
        &self,
        expected_epoch: u64,
        expected_committee_hash: &Digest,
        expected_session_id: &Digest,
        expected_generation: u64,
        expected_policy_version: u32,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
        required_validators: &BTreeSet<String>,
    ) -> Result<(), BlsError> {
        if self.epoch_id != expected_epoch
            || self.committee_hash != *expected_committee_hash
            || self.dkg_session_id != *expected_session_id
            || self.share_generation != expected_generation
            || self.erasure_policy_version != expected_policy_version
        {
            return Err(BlsError::BindingMismatch);
        }
        let mut seen = BTreeSet::new();
        for att in &self.attestations {
            att.verify(
                expected_epoch,
                expected_committee_hash,
                expected_session_id,
                expected_generation,
                expected_policy_version,
                committee_keys,
            )?;
            if !seen.insert(att.payload.validator_id.clone()) {
                return Err(BlsError::DuplicateShareIndex(0));
            }
        }
        if !required_validators.is_subset(&seen) {
            return Err(BlsError::InsufficientThreshold {
                got: seen.len(),
                needed: required_validators.len(),
            });
        }
        Ok(())
    }
}

/// Explicit monotonic 6-state machine enforcing `Activate(g+1) => ErasureBarrierSatisfied(g)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RotationBarrierPhase {
    OldGenerationActive,
    ResharingPrepared,
    ErasurePending,
    ErasureAttestationsCollected,
    RotationAuthorized,
    NewGenerationActive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureBarrierState {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub old_dkg_session_id: Digest,
    pub old_generation: u64,
    pub policy_version: u32,
    pub phase: RotationBarrierPhase,
    pub required_validators: BTreeSet<String>,
    pub collected_attestations: BTreeMap<String, ShareErasureAttestation>,
    pub committed_cert: Option<ShareErasureCertificate>,
    pub highest_seen_generation: u64,
}

impl ErasureBarrierState {
    pub fn new(
        epoch_id: u64,
        committee_hash: Digest,
        old_dkg_session_id: Digest,
        old_generation: u64,
        policy_version: u32,
        required_validators: BTreeSet<String>,
    ) -> Self {
        Self {
            epoch_id,
            committee_hash,
            old_dkg_session_id,
            old_generation,
            policy_version,
            phase: RotationBarrierPhase::OldGenerationActive,
            required_validators,
            collected_attestations: BTreeMap::new(),
            committed_cert: None,
            highest_seen_generation: old_generation,
        }
    }

    pub fn prepare_resharing(&mut self) -> Result<(), BlsError> {
        if self.phase != RotationBarrierPhase::OldGenerationActive {
            return Err(BlsError::BindingMismatch);
        }
        self.phase = RotationBarrierPhase::ResharingPrepared;
        Ok(())
    }

    pub fn begin_erasure_pending(&mut self) -> Result<(), BlsError> {
        if self.phase != RotationBarrierPhase::ResharingPrepared {
            return Err(BlsError::BindingMismatch);
        }
        self.phase = RotationBarrierPhase::ErasurePending;
        Ok(())
    }

    /// Submit a verified validator erasure attestation. Idempotent on identical replay;
    /// rejects conflicting attestations for the same validator.
    pub fn submit_attestation(
        &mut self,
        att: ShareErasureAttestation,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<bool, BlsError> {
        if self.phase != RotationBarrierPhase::ErasurePending
            && self.phase != RotationBarrierPhase::ErasureAttestationsCollected
        {
            return Err(BlsError::BindingMismatch);
        }
        att.verify(
            self.epoch_id,
            &self.committee_hash,
            &self.old_dkg_session_id,
            self.old_generation,
            self.policy_version,
            committee_keys,
        )?;
        let vid = att.payload.validator_id.clone();
        if let Some(existing) = self.collected_attestations.get(&vid) {
            if existing.payload == att.payload {
                return Ok(false); // idempotent replay
            }
            return Err(BlsError::BindingMismatch); // conflicting attestation rejected
        }
        self.collected_attestations.insert(vid, att);
        if self
            .required_validators
            .iter()
            .all(|v| self.collected_attestations.contains_key(v))
        {
            self.phase = RotationBarrierPhase::ErasureAttestationsCollected;
        }
        Ok(true)
    }

    /// Seal a verified `ShareErasureCertificate` and transition to `RotationAuthorized`.
    /// First-verified-wins; rejects any conflicting certificate once sealed.
    pub fn authorize_rotation_with_certificate(
        &mut self,
        cert: ShareErasureCertificate,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), BlsError> {
        if let Some(ref existing) = self.committed_cert {
            if existing == &cert {
                return Ok(()); // idempotent replay
            }
            return Err(BlsError::BindingMismatch); // conflicting cert rejected
        }
        if self.phase != RotationBarrierPhase::ErasureAttestationsCollected
            && self.phase != RotationBarrierPhase::ErasurePending
        {
            return Err(BlsError::BindingMismatch);
        }
        cert.verify(
            self.epoch_id,
            &self.committee_hash,
            &self.old_dkg_session_id,
            self.old_generation,
            self.policy_version,
            committee_keys,
            &self.required_validators,
        )?;
        self.committed_cert = Some(cert);
        self.phase = RotationBarrierPhase::RotationAuthorized;
        Ok(())
    }

    /// Activate `new_generation = old_generation + 1`.
    /// Strictly requires `RotationAuthorized` AND rejects any rollback (`new_generation <= highest_seen_generation`).
    pub fn activate_new_generation(&mut self, new_generation: u64) -> Result<(), BlsError> {
        if self.phase != RotationBarrierPhase::RotationAuthorized
            || self.committed_cert.is_none()
            || new_generation != self.old_generation.saturating_add(1)
            || new_generation <= self.highest_seen_generation
        {
            return Err(BlsError::BindingMismatch);
        }
        self.highest_seen_generation = new_generation;
        self.phase = RotationBarrierPhase::NewGenerationActive;
        Ok(())
    }

    /// Reject any attempt to restore a stale snapshot with `snapshot_gen < external_hwm`.
    pub fn verify_not_rolled_back(
        snapshot_gen: u64,
        external_high_water_mark: u64,
    ) -> Result<(), BlsError> {
        if snapshot_gen < external_high_water_mark {
            return Err(BlsError::BindingMismatch);
        }
        Ok(())
    }

    /// Reject any snapshot whose generation trails an independent [`ExternalHighWaterMark`]
    /// anchor stored outside the database's rollback domain, OR when the anchor reports
    /// [`AnchorStatus::Unavailable`] (strict fail-closed without magic sentinels).
    pub fn verify_against_external_anchor(
        snapshot_gen: u64,
        anchor: &dyn ExternalHighWaterMark,
    ) -> Result<(), BlsError> {
        match anchor.anchor_status() {
            AnchorStatus::Available(hwm) => Self::verify_not_rolled_back(snapshot_gen, hwm),
            AnchorStatus::Unavailable => Err(BlsError::BindingMismatch),
        }
    }

    /// Verify that `required_validators` matches the FULL authenticated committee set
    /// (prevents shrinking `required_validators` to obtain an easier certificate).
    pub fn verify_required_validators_binding(
        &self,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(), BlsError> {
        let canonical = derive_required_validators_from_committee(committee_keys);
        if self.required_validators != canonical {
            return Err(BlsError::BindingMismatch);
        }
        Ok(())
    }

    /// Strict authorization enforcing ALL four v0.28.1 hardening rules:
    ///   1. Full committee binding for `required_validators` (no shrinking).
    ///   2. Explicit minimum [`ErasureAssuranceLevel`] on every attestation.
    ///   3. Complete verification BEFORE occupying `committed_cert` (invalid certs
    ///      never block a subsequent valid certificate).
    ///   4. First-verified-wins against conflicting valid certificates.
    pub fn authorize_rotation_with_min_assurance(
        &mut self,
        cert: ShareErasureCertificate,
        committee_keys: &BTreeMap<String, PublicKeyBytes>,
        min_assurance: ErasureAssuranceLevel,
    ) -> Result<(), BlsError> {
        self.verify_required_validators_binding(committee_keys)?;
        for att in &cert.attestations {
            if !att.payload.assurance_level.meets_minimum(min_assurance) {
                return Err(BlsError::BindingMismatch);
            }
        }
        self.authorize_rotation_with_certificate(cert, committee_keys)
    }
}
