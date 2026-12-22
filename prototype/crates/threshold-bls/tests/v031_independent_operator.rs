//! NEXUS v0.31 — Independent Operator Deployment & Recovery Verification Harness.
//!
//! Note on scope:
//!   Runs deterministically on a single host to verify protocol logic, multi-provider /
//!   multi-ASN failure policies, explicit `AnchorStatus` semantics, prolonged offline
//!   operator handling, and concentration metrics (`HHI_keys`, `HHI_operators`,
//!   `effective_operators`). It does NOT substitute for a physical deployment across
//!   4 separate cloud providers/administrative domains (tracked as an external operational
//!   requirement in `v0.31-RELEASE-MANIFEST.md`).

use crypto::{domain_hash, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use threshold_bls::{
    derive_required_validators_from_committee, AnchorStatus, BlsError, ErasureAssuranceLevel,
    ErasureBarrierState, ExternalHighWaterMark, RotationBarrierPhase, ShareErasureAttestation,
    ShareErasureAttestationPayload, ERASURE_POLICY_VERSION_V1,
};

struct TypedAnchor {
    status: AnchorStatus,
}
impl ExternalHighWaterMark for TypedAnchor {
    fn current_hwm_generation(&self) -> u64 {
        match self.status {
            AnchorStatus::Available(g) => g,
            AnchorStatus::Unavailable => 0,
        }
    }
    fn anchor_status(&self) -> AnchorStatus {
        self.status
    }
}

#[derive(Debug, Clone)]
struct OperatorProfile {
    validator_id: &'static str,
    operator_entity: &'static str,
    provider: &'static str,
    asn: u32,
    region: &'static str,
}

fn hhi(counts: impl Iterator<Item = usize>, total: usize) -> f64 {
    let t = total as f64;
    counts
        .map(|c| {
            let s = (c as f64) / t;
            s * s
        })
        .sum()
}

#[test]
fn v031_anchor_status_never_uses_u64_max_sentinel() {
    let unavailable = TypedAnchor {
        status: AnchorStatus::Unavailable,
    };
    let avail_max = TypedAnchor {
        status: AnchorStatus::Available(u64::MAX),
    };
    let avail_2 = TypedAnchor {
        status: AnchorStatus::Available(2),
    };

    // Unavailable ALWAYS fails closed — even for u64::MAX!
    assert_eq!(
        ErasureBarrierState::verify_against_external_anchor(0, &unavailable).unwrap_err(),
        BlsError::BindingMismatch
    );
    assert_eq!(
        ErasureBarrierState::verify_against_external_anchor(u64::MAX, &unavailable).unwrap_err(),
        BlsError::BindingMismatch
    );
    // Available(u64::MAX) is a genuinely distinct typed state from Unavailable.
    assert!(ErasureBarrierState::verify_against_external_anchor(u64::MAX, &avail_max).is_ok());
    assert!(ErasureBarrierState::verify_against_external_anchor(1, &avail_2).is_err());
    assert!(ErasureBarrierState::verify_against_external_anchor(2, &avail_2).is_ok());
}

#[test]
fn v031_multi_provider_loss_metrics_and_prolonged_offline_operator() {
    let profiles = vec![
        OperatorProfile { validator_id: "V1", operator_entity: "OP_ALPHA", provider: "PROV_A", asn: 64501, region: "eu-central" },
        OperatorProfile { validator_id: "V2", operator_entity: "OP_BETA",  provider: "PROV_A", asn: 64502, region: "eu-west" },
        OperatorProfile { validator_id: "V3", operator_entity: "OP_GAMMA", provider: "PROV_B", asn: 64503, region: "us-east" },
        OperatorProfile { validator_id: "V4", operator_entity: "OP_DELTA", provider: "PROV_C", asn: 64504, region: "ap-south" },
    ];
    let n = profiles.len();
    let threshold = 3usize;

    // Gather HHI, effective operators, ASN & geographic diversity metrics.
    let mut by_op: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_prov: BTreeMap<&str, usize> = BTreeMap::new();
    let mut asns: BTreeSet<u32> = BTreeSet::new();
    let mut regions: BTreeSet<&str> = BTreeSet::new();
    let mut vids: BTreeSet<&str> = BTreeSet::new();
    for p in &profiles {
        vids.insert(p.validator_id);
        *by_op.entry(p.operator_entity).or_default() += 1;
        *by_prov.entry(p.provider).or_default() += 1;
        asns.insert(p.asn);
        regions.insert(p.region);
    }
    assert_eq!(vids.len(), n);
    let hhi_keys = hhi(std::iter::repeat_n(1, n), n);
    let hhi_ops = hhi(by_op.values().copied(), n);
    let hhi_prov = hhi(by_prov.values().copied(), n);
    let effective_ops = 1.0 / hhi_ops;

    assert!((hhi_keys - 0.25).abs() < 1e-9);
    assert!((hhi_ops - 0.25).abs() < 1e-9);
    assert!((effective_ops - 4.0).abs() < 1e-9);
    assert!((hhi_prov - 0.375).abs() < 1e-9); // 0.5^2 + 0.25^2 + 0.25^2 = 0.375
    assert_eq!(asns.len(), 4);
    assert_eq!(regions.len(), 4);

    // Losing PROV_A (2 validators) drops survivors to 2 < t=3 -> NO finality (fail-closed).
    let survivors_no_a = profiles.iter().filter(|p| p.provider != "PROV_A").count();
    assert!(survivors_no_a < threshold);

    // Losing PROV_C (1 validator) leaves 3 >= t=3 -> cluster preserves quorum across PROV_A + PROV_B.
    let survivors_no_c = profiles.iter().filter(|p| p.provider != "PROV_C").count();
    assert!(survivors_no_c >= threshold);

    // Prolonged offline operator (OP_DELTA) across operational boundary blocks erasure barrier.
    let sks: Vec<(String, SigningKey)> = (1..=4)
        .map(|i| (format!("V{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    let pks: BTreeMap<String, [u8; 32]> = sks
        .iter()
        .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
        .collect();
    let req = derive_required_validators_from_committee(&pks);
    let ch = domain_hash("NEXUS:V031:COMM", b"multi-op");
    let sid = [0x31u8; 32];

    let mut barrier = ErasureBarrierState::new(0, ch, sid, 0, ERASURE_POLICY_VERSION_V1, req);
    barrier.prepare_resharing().unwrap();
    barrier.begin_erasure_pending().unwrap();
    for (id, sk) in &sks[..3] {
        let payload = ShareErasureAttestationPayload {
            epoch_id: 0,
            committee_hash: ch,
            dkg_session_id: sid,
            share_generation: 0,
            validator_id: id.clone(),
            old_share_commitment: [0x31; 32],
            erasure_policy_version: ERASURE_POLICY_VERSION_V1,
            assurance_level: ErasureAssuranceLevel::StorageVerified,
        };
        let att = ShareErasureAttestation::sign(payload, sk).unwrap();
        barrier.submit_attestation(att, &pks).unwrap();
    }
    assert_eq!(barrier.phase, RotationBarrierPhase::ErasurePending);
    assert!(barrier.activate_new_generation(1).is_err());

    println!(
        "V031_METRICS: {{\"hhi_keys\":{hhi_keys:.3},\"hhi_ops\":{hhi_ops:.3},\"hhi_prov\":{hhi_prov:.3},\"effective_ops\":{effective_ops:.1},\"asns\":{},\"regions\":{}}}",
        asns.len(),
        regions.len()
    );
}
