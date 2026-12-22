//! NEXUS v0.16 — Cryptographic Randomness & Decentralized Trust Verification.
//!
//! Verifies all 5 v0.16 priorities:
//!   1. Concrete `t`-of-`n` Shamir threshold beacon over `F_p` (`p = 2^127 - 1`)
//!      with Ed25519-authenticated shares: ALL C(4,3)=4 subsets yield identical output
//!   2. Last-revealer resistance over 2,000 trials: `bias_ratio == 1.000` (vs 1.638x in v0.14)
//!   3. Committee independence metrics (HHI, effective operators, Shannon entropy, ASN/region)
//!   4. Admission governance lifecycle (collusion, quorum, expulsion, signer replacement)
//!   5. Weak-subjectivity recovery after long offline gap (matching vs conflicting checkpoint)

use admission::{
    analyze_committee_independence, deal_beacon_shares, derive_epoch_seed, elect_committee,
    eligible_set_root, AdmissionVerifier, CandidatePayload, CandidateRegistration, CommitteeConfig,
    ElectionProof, GovernanceApproval, GovernanceApprovalPayload, GovernanceQuorumVerifier,
    RandomnessBeacon, SeedCommit, SeedReveal, ThresholdBeaconVerifier, ValidatorInfraMeta,
    VerifiedEpochTransition, FIELD_PRIME,
};
use certificates::{EpochTransitionCertificate, ValidatorNode};
use conformance::DeterministicRng;
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use validator_node::p2p_consensus::P2pConsensusEngine;

fn participants_4() -> Vec<(String, SigningKey, PublicKeyBytes)> {
    (0..4)
        .map(|i| {
            let (sk, pk) = keypair_from_seed([11 + i as u8; 32]);
            (format!("V{}", i + 1), sk, pk)
        })
        .collect()
}

fn keys_map(parts: &[(String, SigningKey, PublicKeyBytes)]) -> BTreeMap<String, PublicKeyBytes> {
    parts.iter().map(|(id, _, pk)| (id.clone(), *pk)).collect()
}

#[test]
fn threshold_beacon_all_quorum_subsets_produce_identical_output() {
    let parts = participants_4();
    let keys = keys_map(&parts);
    let verifier = ThresholdBeaconVerifier::new(keys, 3);
    let sk_list: Vec<(String, SigningKey)> = parts
        .iter()
        .map(|(id, sk, _)| (id.clone(), sk.clone()))
        .collect();

    let prev_seed = [0x42u8; 32];
    let coeffs = [1234567890123456789u128, 987654321u128, 55555555u128]; // degree 2 -> t = 3
    let shares = deal_beacon_shares(1, prev_seed, &coeffs, &sk_list).unwrap();

    // ALL C(4, 3) = 4 subsets of size 3 MUST reconstruct the exact same secret and output!
    let subsets = [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]];
    let mut outputs = BTreeSet::new();
    let mut secrets = BTreeSet::new();
    for s in subsets {
        let sub = vec![shares[s[0]].clone(), shares[s[1]].clone(), shares[s[2]].clone()];
        let (out, sec) = verifier.combine_shares(1, &prev_seed, &sub).unwrap();
        assert_eq!(sec, coeffs[0]);
        outputs.insert(out);
        secrets.insert(sec);

        // RandomnessBeacon trait verification must pass.
        let proof_bytes = serde_json::to_vec(&sub).unwrap();
        assert!(verifier.verify_beacon_output(1, &prev_seed, &out, &proof_bytes).is_ok());
        let mut wrong_out = out;
        wrong_out[0] ^= 0xFF;
        assert!(verifier.verify_beacon_output(1, &prev_seed, &wrong_out, &proof_bytes).is_err());
    }
    assert_eq!(outputs.len(), 1, "all 3-of-4 subsets must yield ONE unique output");
    assert_eq!(secrets.len(), 1);

    // Insufficient shares (< t = 3) MUST be rejected.
    assert!(verifier
        .combine_shares(1, &prev_seed, &[shares[0].clone(), shares[1].clone()])
        .is_err());

    // Tampered share signature MUST be rejected.
    let mut bad_share = shares[0].clone();
    bad_share.payload.share_value = (bad_share.payload.share_value + 1) % FIELD_PRIME;
    assert!(verifier
        .combine_shares(1, &prev_seed, &[bad_share, shares[1].clone(), shares[2].clone()])
        .is_err());
}

#[test]
fn last_revealer_resistance_2000_trials_zero_bias() {
    let parts = participants_4();
    let verifier = ThresholdBeaconVerifier::new(keys_map(&parts), 3);
    let sk_list: Vec<(String, SigningKey)> = parts
        .iter()
        .map(|(id, sk, _)| (id.clone(), sk.clone()))
        .collect();
    let mut rng = DeterministicRng::new(0x0016_0002);

    let trials = 2_000usize;
    let mut bias_opportunities = 0usize;
    let mut target_honest = 0usize;
    let mut target_adv = 0usize;

    for t in 0..trials {
        let mut prev_seed = [0u8; 32];
        prev_seed[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
        let c0 = rng.next_u64() as u128;
        let c1 = rng.next_u64() as u128;
        let c2 = rng.next_u64() as u128;
        let shares = deal_beacon_shares(t as u64, prev_seed, &[c0, c1, c2], &sk_list).unwrap();

        // Honest: all 4 shares revealed.
        let (out_all, _) = verifier.combine_shares(t as u64, &prev_seed, &shares).unwrap();
        // Adversarial last revealer V4 withholds its share (leaving {V1, V2, V3}).
        let (out_withheld, _) = verifier
            .combine_shares(t as u64, &prev_seed, &shares[..3])
            .unwrap();

        if out_all[0] & 3 == 0 {
            target_honest += 1;
        }
        if out_withheld[0] & 3 == 0 {
            target_adv += 1;
        }
        if out_all != out_withheld {
            bias_opportunities += 1;
        }
    }

    assert_eq!(bias_opportunities, 0, "withholding MUST yield zero output variation");
    let ratio = target_adv as f64 / target_honest as f64;
    assert!((ratio - 1.0).abs() < 1e-9, "bias_ratio must be exactly 1.000, got {ratio}");
    println!(
        "V016_BEACON_BIAS: {{\"trials\":{trials},\"bias_opportunities\":{bias_opportunities},\"bias_ratio\":{ratio:.3},\"prev_v014_commit_reveal_ratio\":1.638}}"
    );
}

#[test]
fn committee_independence_detects_organizational_concentration() {
    // 1. False decentralization: 4 distinct keys, 1 single org/ASN/region.
    let monopoly = vec![
        ValidatorInfraMeta { validator_id: "V1".into(), operator_org: "Acme".into(), asn: "AS1".into(), region: "eu".into() },
        ValidatorInfraMeta { validator_id: "V2".into(), operator_org: "Acme".into(), asn: "AS1".into(), region: "eu".into() },
        ValidatorInfraMeta { validator_id: "V3".into(), operator_org: "Acme".into(), asn: "AS1".into(), region: "eu".into() },
        ValidatorInfraMeta { validator_id: "V4".into(), operator_org: "Acme".into(), asn: "AS1".into(), region: "eu".into() },
    ];
    let rm = analyze_committee_independence(&monopoly, 1, 3);
    assert_eq!(rm.distinct_operators, 1);
    assert!((rm.operator_hhi - 1.0).abs() < 1e-9);
    assert!((rm.effective_operators - 1.0).abs() < 1e-9);
    assert!(rm.single_org_has_quorum);
    assert!(rm.single_org_exceeds_f);

    // 2. Truly independent: 4 distinct orgs, 4 ASNs, 4 regions.
    let indep = vec![
        ValidatorInfraMeta { validator_id: "V1".into(), operator_org: "OrgA".into(), asn: "AS1".into(), region: "eu-west".into() },
        ValidatorInfraMeta { validator_id: "V2".into(), operator_org: "OrgB".into(), asn: "AS2".into(), region: "us-east".into() },
        ValidatorInfraMeta { validator_id: "V3".into(), operator_org: "OrgC".into(), asn: "AS3".into(), region: "ap-south".into() },
        ValidatorInfraMeta { validator_id: "V4".into(), operator_org: "OrgD".into(), asn: "AS4".into(), region: "sa-east".into() },
    ];
    let ri = analyze_committee_independence(&indep, 1, 3);
    assert_eq!(ri.distinct_operators, 4);
    assert_eq!(ri.distinct_asns, 4);
    assert_eq!(ri.distinct_regions, 4);
    assert!((ri.operator_hhi - 0.25).abs() < 1e-9);
    assert!((ri.effective_operators - 4.0).abs() < 1e-9);
    assert!((ri.operator_entropy_bits - 2.0).abs() < 1e-9);
    assert!(!ri.single_org_has_quorum);
    assert!(!ri.single_org_exceeds_f);
}

#[test]
fn admission_governance_collusion_expulsion_and_replacement() {
    let (g1_sk, g1_pk) = keypair_from_seed([201u8; 32]);
    let (g2_sk, g2_pk) = keypair_from_seed([202u8; 32]);
    let (_, g3_pk) = keypair_from_seed([203u8; 32]);
    let (g4_sk, g4_pk) = keypair_from_seed([204u8; 32]);

    let initial = GovernanceQuorumVerifier::new(
        BTreeMap::from([("G1".into(), g1_pk), ("G2".into(), g2_pk), ("G3".into(), g3_pk)]),
        2,
    )
    .unwrap();

    let (c_sk, c_pk) = keypair_from_seed([160u8; 32]);
    let reg = CandidateRegistration::sign(
        CandidatePayload {
            validator_id: "C1".into(),
            public_key: c_pk,
            registration_epoch: 0,
            effective_epoch: 1,
            admission_proof_hash: [0x11; 32],
        },
        &c_sk,
    )
    .unwrap();
    let app_p = GovernanceApprovalPayload {
        target_epoch: 1,
        candidate_id: "C1".into(),
        candidate_public_key: c_pk,
        candidate_proof_hash: [0x11; 32],
    };

    // Single colluding signer (1 < 2) MUST be rejected.
    let one = vec![GovernanceApproval::sign("G1", app_p.clone(), &g1_sk).unwrap()];
    assert!(initial.verify_admission(&reg, 1, &one).is_err());

    // Valid quorum (2 of 3) accepted.
    let two = vec![
        GovernanceApproval::sign("G1", app_p.clone(), &g1_sk).unwrap(),
        GovernanceApproval::sign("G2", app_p.clone(), &g2_sk).unwrap(),
    ];
    assert!(initial.verify_admission(&reg, 1, &two).is_ok());

    // Expel G2 and replace with G4 -> old {G1, G2} quorum is now REJECTED; {G1, G4} ACCEPTED!
    let rotated = GovernanceQuorumVerifier::new(
        BTreeMap::from([("G1".into(), g1_pk), ("G3".into(), g3_pk), ("G4".into(), g4_pk)]),
        2,
    )
    .unwrap();
    assert!(rotated.verify_admission(&reg, 1, &two).is_err());
    let new_two = vec![
        GovernanceApproval::sign("G1", app_p.clone(), &g1_sk).unwrap(),
        GovernanceApproval::sign("G4", app_p, &g4_sk).unwrap(),
    ];
    assert!(rotated.verify_admission(&reg, 1, &new_two).is_ok());
}

#[test]
fn weak_subjectivity_recovery_after_long_offline_gap() {
    let mut seeds = vec![
        ("V1".to_string(), 11u8),
        ("V2".to_string(), 12u8),
        ("V3".to_string(), 13u8),
        ("V4".to_string(), 14u8),
    ];
    let genesis_keys: BTreeMap<String, PublicKeyBytes> =
        seeds.iter().map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1)).collect();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let wallets = BTreeMap::from([
        ("wallet:agent-A".to_string(), ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000)),
        ("wallet:agent-B".to_string(), ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0)),
    ]);
    let policy = AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,
        per_transaction_limit_minor: 2_000,
        allowed_categories: ["api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
        human_approval_above_minor: 1_000,
        expires_at_unix: 2_000_000_000,
    };

    // Build 10 consecutive verified epochs (0 -> 10).
    let mut history: Vec<VerifiedEpochTransition> = Vec::new();
    let mut prev_seed = [0x01u8; 32];
    let mut hash_at_5 = [0u8; 32];
    for e in 0..10u64 {
        let prev_members: BTreeMap<_, _> =
            seeds.iter().map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1)).collect();
        let prev_cfg = CommitteeConfig::new(e, prev_members.clone(), 1).unwrap();
        let mut next_seeds = seeds.clone();
        next_seeds[(e as usize) % 4].1 = 40u8.wrapping_add(e as u8 * 5);
        let eligible: BTreeMap<_, _> =
            next_seeds.iter().map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1)).collect();
        let sks: Vec<(String, SigningKey)> =
            seeds.iter().map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).0)).collect();
        let ent = [[e as u8 + 1; 32], [e as u8 + 2; 32], [e as u8 + 3; 32]];
        let commits: Vec<SeedCommit> = (0..3)
            .map(|i| SeedCommit::sign(e, sks[i].0.clone(), &ent[i], &sks[i].1).unwrap())
            .collect();
        let reveals: Vec<SeedReveal> = (0..3)
            .map(|i| SeedReveal::sign(e, sks[i].0.clone(), ent[i], &sks[i].1).unwrap())
            .collect();
        let root = eligible_set_root(e, &eligible).unwrap();
        let outcome = derive_epoch_seed(e, &root, &prev_seed, &prev_members, &commits, &reveals).unwrap();
        let res = elect_committee(&prev_cfg, &eligible, &BTreeSet::new(), &outcome.final_seed).unwrap();
        let from_hash = prev_cfg.committee_hash().unwrap();
        let votes = seeds[..3]
            .iter()
            .map(|(id, s)| {
                ValidatorNode::new(id.clone(), [*s; 32])
                    .sign_epoch_transition(e, from_hash, res.committee_hash)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let etc = EpochTransitionCertificate {
            payload: votes[0].payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes,
        };
        let next_seed = outcome.final_seed;
        if e + 1 == 5 {
            hash_at_5 = res.committee_hash;
        }
        history.push(VerifiedEpochTransition {
            etc,
            election_proof: ElectionProof {
                from_epoch: e,
                target_epoch: e + 1,
                prev_epoch_seed: prev_seed,
                eligible_candidates: eligible,
                disqualifications: vec![],
                seed_commits: commits,
                seed_reveals: reveals,
                seed_outcome: outcome,
                result: res,
            },
        });
        prev_seed = next_seed;
        seeds = next_seeds;
    }

    // Node A with MATCHING weak-subjectivity checkpoint at epoch 5 catches up to epoch 10.
    let s1 = SqliteStore::open_in_memory().unwrap();
    for w in wallets.values() {
        s1.save_object(w).unwrap();
    }
    let mut node_ok = P2pConsensusEngine::new_verified(
        ValidatorNode::new("V1", [11; 32]),
        s1,
        wallets.clone(),
        policy.clone(),
        genesis_keys.clone(),
        approver_pk,
        Some(0),
        1,
    )
    .unwrap();
    node_ok.set_weak_subjectivity_checkpoint(5, hash_at_5).unwrap();
    node_ok.on_epoch_sync_response(history.clone()).unwrap();
    assert_eq!(node_ok.epoch_id, 10);

    // Node B with CONFLICTING weak-subjectivity checkpoint at epoch 5 rejects the history!
    let s2 = SqliteStore::open_in_memory().unwrap();
    for w in wallets.values() {
        s2.save_object(w).unwrap();
    }
    let mut node_bad = P2pConsensusEngine::new_verified(
        ValidatorNode::new("V1", [11; 32]),
        s2,
        wallets,
        policy,
        genesis_keys,
        approver_pk,
        Some(0),
        1,
    )
    .unwrap();
    node_bad.set_weak_subjectivity_checkpoint(5, [0xEE; 32]).unwrap();
    assert!(
        node_bad.on_epoch_sync_response(history).is_err(),
        "conflicting weak-subjectivity checkpoint MUST reject the history"
    );
}
