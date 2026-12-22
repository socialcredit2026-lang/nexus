//! NEXUS v0.32 — Local Deployment-Readiness Verification.
//!
//! Verifies the v0.32 acceptance criterion locally before external 4-host rollout:
//!   "No single operator, provider, or administrative domain can unilaterally obtain
//!    finality or authorize a rotation violating policy."
//!
//! Physical execution on 4 separate hosts/providers remains PENDING_EXTERNAL_INFRASTRUCTURE.

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::{
    derive_required_validators_from_committee, AnchorStatus, BlsError, ErasureAssuranceLevel,
    ErasureBarrierState, ExternalHighWaterMark, RotationBarrierPhase, ShareErasureAttestation,
    ShareErasureAttestationPayload, ShareErasureCertificate, ERASURE_POLICY_VERSION_V1,
};

struct ExternalAnchor(AnchorStatus);
impl ExternalHighWaterMark for ExternalAnchor {
    fn current_hwm_generation(&self) -> u64 {
        match self.0 {
            AnchorStatus::Available(g) => g,
            AnchorStatus::Unavailable => 0,
        }
    }
    fn anchor_status(&self) -> AnchorStatus {
        self.0
    }
}

#[test]
fn v032_no_single_operator_or_coordinator_can_unilaterally_authorize_rotation() {
    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, [u8; 32]> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();
    let req: BTreeSet<String> = derive_required_validators_from_committee(&pks);
    let ch = domain_hash("NEXUS:V032:FOUR_HOST", b"comm0");
    let sid = [0x32u8; 32];

    let mut barrier = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req);
    barrier.prepare_resharing().unwrap();
    barrier.begin_erasure_pending().unwrap();

    // Unilateral single-operator certificate (1/4) -> MUST be rejected!
    let unilateral = ShareErasureCertificate {
        epoch_id: 0,
        committee_hash: ch,
        dkg_session_id: sid,
        share_generation: 0,
        erasure_policy_version: ERASURE_POLICY_VERSION_V1,
        attestations: vec![ShareErasureAttestation::sign(
            ShareErasureAttestationPayload {
                epoch_id: 0,
                committee_hash: ch,
                dkg_session_id: sid,
                share_generation: 0,
                validator_id: "V1".into(),
                old_share_commitment: [0x32; 32],
                erasure_policy_version: ERASURE_POLICY_VERSION_V1,
                assurance_level: ErasureAssuranceLevel::StorageVerified,
            },
            &sks[0].1,
        )
        .unwrap()],
    };
    assert_eq!(
        barrier
            .authorize_rotation_with_min_assurance(
                unilateral,
                &pks,
                ErasureAssuranceLevel::StorageVerified,
            )
            .unwrap_err(),
        BlsError::InsufficientThreshold { got: 1, needed: 4 }
    );
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);
    assert!(barrier.activate_new_generation(1).is_err());

    // Host template must strictly forbid private-key export and TLS 1.2 tickets.
    let template = include_str!("../../../deploy/v0.32/host-config.template.json");
    assert!(template.contains("\"allow_private_key_export\": false"));
    assert!(template.contains("\"session_tickets_enabled\": false"));
    assert!(template.contains("\"TLS1.3-only\""));

    // Anchor unavailable fails closed; available rejects stale generation.
    assert!(ErasureBarrierState::verify_against_external_anchor(
        1,
        &ExternalAnchor(AnchorStatus::Unavailable)
    )
    .is_err());
    assert!(ErasureBarrierState::verify_against_external_anchor(
        0,
        &ExternalAnchor(AnchorStatus::Available(1))
    )
    .is_err());
}
