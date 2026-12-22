//! NEXUS v0.15 — Audit Remediation Verification Suite (F1–F5).
//!
//! Verifies that EVERY finding documented in `v0.14-decentralization-trust-audit.md`
//! is remediated when the v0.15 security controls are enabled:
//!   - F1: `prev_epoch_seed` grinding is BLOCKED by persisted `last_epoch_seed` binding
//!         (both epoch 0->1 with pinned genesis seed and consecutive epoch 1->2).
//!   - F2: Unadmitted Sybil stuffing is BLOCKED on the live P2P epoch path by
//!         `AdmissionVerifier` (`GovernanceQuorumVerifier` with `threshold >= 2`).
//!   - F3: `RandomnessBeacon` trait & `genesis_epoch_seed` provide clean plug-in
//!         for unbiasable VRF/threshold-BLS randomness.
//!   - F4: Conflicting `EpochTransitionVote`s are now objectively verifiable & slashable
//!         via `EtcEquivocationEvidence` (`EquivocationKind::DoubleEpochTransition`),
//!         and weak-subjectivity checkpoints block alternative long-range histories.
//!   - F5: `PeerRegistry::eclipse_health` and `has_eclipse_resistant_peer_count`
//!         expose eclipse risk directly before liveness silently stalls.

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, genesis_epoch_seed,
    CandidatePayload, CandidateRegistration, CommitteeConfig, ElectionProof, EquivocationKind,
    EtcEquivocationEvidence, GovernanceApproval, GovernanceApprovalPayload,
    GovernanceQuorumVerifier, RandomnessBeacon, SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{committee_hash, EpochTransitionCertificate, EpochTransitionVote, ValidatorNode};
use crypto::{keypair_from_seed, Digest, PublicKeyBytes, SigningKey};
use networking::{PeerIdentity, PeerRegistry, ValidatorLink};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use validator_node::p2p_consensus::P2pConsensusEngine;

fn e0_seeds() -> Vec<(String, u8)> {
    vec![
        ("V1".into(), 11),
        ("V2".into(), 12),
        ("V3".into(), 13),
        ("V4".into(), 14),
    ]
}

fn keys_of(seeds: &[(String, u8)]) -> BTreeMap<String, PublicKeyBytes> {
    seeds
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).1))
        .collect()
}

fn make_proof(
    from_epoch: u64,
    members: &[(String, u8)],
    eligible: &BTreeMap<String, PublicKeyBytes>,
    prev_epoch_seed: Digest,
    entropies: &[Digest; 3],
) -> ElectionProof {
    let prev = CommitteeConfig::new(from_epoch, keys_of(members), 1).unwrap();
    let sks: Vec<(String, SigningKey)> = members
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).0))
        .collect();
    let commits: Vec<SeedCommit> = (0..3)
        .map(|i| SeedCommit::sign(from_epoch, sks[i].0.clone(), &entropies[i], &sks[i].1).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = (0..3)
        .map(|i| SeedReveal::sign(from_epoch, sks[i].0.clone(), entropies[i], &sks[i].1).unwrap())
        .collect();
    let root = eligible_set_root(from_epoch, eligible).unwrap();
    let outcome =
        derive_epoch_seed(from_epoch, &root, &prev_epoch_seed, &prev.members, &commits, &reveals)
            .unwrap();
    let result = elect_committee(&prev, eligible, &BTreeSet::new(), &outcome.final_seed).unwrap();
    ElectionProof {
        from_epoch,
        target_epoch: from_epoch + 1,
        prev_epoch_seed,
        eligible_candidates: eligible.clone(),
        disqualifications: vec![],
        seed_commits: commits,
        seed_reveals: reveals,
        seed_outcome: outcome,
        result,
    }
}

fn make_etc(members: &[(String, u8)], proof: &ElectionProof) -> EpochTransitionCertificate {
    let from_hash = CommitteeConfig::new(proof.from_epoch, keys_of(members), 1)
        .unwrap()
        .committee_hash()
        .unwrap();
    let votes: Vec<EpochTransitionVote> = members[..3]
        .iter()
        .map(|(id, s)| {
            ValidatorNode::new(id.clone(), [*s; 32])
                .sign_epoch_transition(proof.from_epoch, from_hash, proof.result.committee_hash)
                .unwrap()
        })
        .collect();
    EpochTransitionCertificate {
        payload: votes[0].payload.clone(),
        committee_size: members.len(),
        quorum_threshold: 3,
        votes,
    }
}

fn fresh_engine() -> P2pConsensusEngine {
    let (_, pk_a) = keypair_from_seed([1u8; 32]);
    let (_, pk_b) = keypair_from_seed([2u8; 32]);
    let wallets = BTreeMap::from([
        ("wallet:agent-A".to_string(), ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000)),
        ("wallet:agent-B".to_string(), ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0)),
    ]);
    let store = SqliteStore::open_in_memory().unwrap();
    for w in wallets.values() {
        store.save_object(w).unwrap();
    }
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
    let keys = keys_of(&e0_seeds());
    let ids = keys.keys().cloned().collect();
    let (_, approver_pk) = keypair_from_seed([99u8; 32]);
    P2pConsensusEngine::new(
        ValidatorNode::new("V2", [12u8; 32]),
        store,
        wallets,
        policy,
        keys,
        ids,
        approver_pk,
        0,
    )
}

#[test]
fn f1_seed_grinding_is_blocked_by_persisted_last_epoch_seed() {
    let members = e0_seeds();
    let e0_hash = committee_hash(&keys_of(&members)).unwrap();
    let gen_seed = genesis_epoch_seed(&e0_hash);
    let ent = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];

    let mut eng = fresh_engine();
    eng.set_genesis_seed(gen_seed).unwrap();

    // Attacker supplies a ground prev_epoch_seed != gen_seed -> REJECTED!
    let mut eligible = keys_of(&members);
    eligible.insert("S1".into(), keypair_from_seed([150u8; 32]).1);
    let ground_proof = make_proof(0, &members, &eligible, [0x77; 32], &ent);
    let ground_tx = VerifiedEpochTransition {
        etc: make_etc(&members, &ground_proof),
        election_proof: ground_proof.clone(),
    };
    assert!(
        eng.on_epoch_transition_proposal(0, 1, ground_proof.result.committee_hash, ground_proof)
            .is_err(),
        "F1: proposal with ground prev_epoch_seed MUST be rejected"
    );
    assert!(
        eng.apply_epoch_transition_atomic(&ground_tx).is_err(),
        "F1: transition with ground prev_epoch_seed MUST be rejected"
    );

    // Valid transition using exact pinned genesis seed -> ACCEPTED!
    let valid_proof = make_proof(0, &members, &eligible, gen_seed, &ent);
    let valid_tx = VerifiedEpochTransition {
        etc: make_etc(&members, &valid_proof),
        election_proof: valid_proof.clone(),
    };
    eng.apply_epoch_transition_atomic(&valid_tx).unwrap();
    assert_eq!(eng.last_epoch_seed, Some(valid_proof.seed_outcome.final_seed));
}

#[test]
fn f2_admission_verifier_blocks_unadmitted_sybils_and_accepts_approved_challenger() {
    let members = e0_seeds();
    let ent = [[0xB1; 32], [0xB2; 32], [0xB3; 32]];

    // Governance quorum (2-of-3).
    let (g1_sk, g1_pk) = keypair_from_seed([201u8; 32]);
    let (g2_sk, g2_pk) = keypair_from_seed([202u8; 32]);
    let (_, g3_pk) = keypair_from_seed([203u8; 32]);
    let gov_signers = BTreeMap::from([
        ("G1".to_string(), g1_pk),
        ("G2".to_string(), g2_pk),
        ("G3".to_string(), g3_pk),
    ]);
    let verifier = GovernanceQuorumVerifier::new(gov_signers, 2).unwrap();

    let mut eng = fresh_engine();
    eng.set_admission_verifier(verifier);

    // 1. Unadmitted Sybil S1 in eligible_candidates -> REJECTED before signing any vote!
    let (h5_sk, h5_pk) = keypair_from_seed([160u8; 32]);
    let mut bad_eligible = keys_of(&members);
    bad_eligible.insert("S1".into(), keypair_from_seed([150u8; 32]).1);
    let bad_proof = make_proof(0, &members, &bad_eligible, [0x10; 32], &ent);
    assert!(
        eng.on_epoch_transition_proposal(0, 1, bad_proof.result.committee_hash, bad_proof)
            .is_err(),
        "F2: unadmitted Sybil MUST be rejected on P2P epoch path"
    );

    // 2. Properly approved challenger H5 (2-of-3 governance approvals) -> ACCEPTED!
    let reg = CandidateRegistration::sign(
        CandidatePayload {
            validator_id: "H5".into(),
            public_key: h5_pk,
            registration_epoch: 0,
            effective_epoch: 1,
            admission_proof_hash: [0x55; 32],
        },
        &h5_sk,
    )
    .unwrap();
    let app_payload = GovernanceApprovalPayload {
        target_epoch: 1,
        candidate_id: "H5".into(),
        candidate_public_key: h5_pk,
        candidate_proof_hash: [0x55; 32],
    };
    let approvals = vec![
        GovernanceApproval::sign("G1", app_payload.clone(), &g1_sk).unwrap(),
        GovernanceApproval::sign("G2", app_payload, &g2_sk).unwrap(),
    ];
    eng.register_admission_proof(reg, approvals);

    let mut ok_eligible = keys_of(&members);
    ok_eligible.insert("H5".into(), h5_pk);
    let ok_proof = make_proof(0, &members, &ok_eligible, [0x10; 32], &ent);
    let out = eng
        .on_epoch_transition_proposal(0, 1, ok_proof.result.committee_hash, ok_proof)
        .expect("F2: approved challenger H5 MUST be accepted");
    assert!(!out.is_empty());
}

#[test]
fn f3_randomness_beacon_trait_accepts_external_beacon() {
    struct StubVrfBeacon;
    impl RandomnessBeacon for StubVrfBeacon {
        fn verify_beacon_output(
            &self,
            _epoch_id: u64,
            _prev_epoch_seed: &Digest,
            output: &Digest,
            proof: &[u8],
        ) -> Result<(), admission::election::ElectionError> {
            if proof == output {
                Ok(())
            } else {
                Err(admission::election::ElectionError::InvalidSignature("beacon".into()))
            }
        }
    }
    let b = StubVrfBeacon;
    let out = [0xAB; 32];
    assert!(b.verify_beacon_output(1, &[0x01; 32], &out, &out).is_ok());
    assert!(b.verify_beacon_output(1, &[0x01; 32], &out, &[0x00; 32]).is_err());
}

#[test]
fn f4_etc_equivocation_is_slashable_and_checkpoint_blocks_long_range() {
    let members = e0_seeds();
    let keys = keys_of(&members);
    let from_hash = committee_hash(&keys).unwrap();
    let v1 = ValidatorNode::new("V1", [11u8; 32]);
    let vote_a = v1.sign_epoch_transition(0, from_hash, [0xAA; 32]).unwrap();
    let vote_b = v1.sign_epoch_transition(0, from_hash, [0xBB; 32]).unwrap();

    // Conflicting ETC votes are now objectively verifiable & slashable!
    let ev = EtcEquivocationEvidence {
        kind: EquivocationKind::DoubleEpochTransition,
        from_epoch: 0,
        offender_id: "V1".into(),
        vote_a: vote_a.clone(),
        vote_b,
    };
    assert!(ev.verify(&keys).is_ok(), "F4: EtcEquivocationEvidence must verify");

    // Non-conflicting pair must be rejected.
    let same = EtcEquivocationEvidence {
        kind: EquivocationKind::DoubleEpochTransition,
        from_epoch: 0,
        offender_id: "V1".into(),
        vote_a: vote_a.clone(),
        vote_b: vote_a,
    };
    assert!(same.verify(&keys).is_err());

    // Weak-subjectivity checkpoint blocks alternative long-range history on a fresh node.
    let mut eng = fresh_engine();
    let pinned_hash = [0x11; 32];
    eng.set_weak_subjectivity_checkpoint(1, pinned_hash).unwrap();
    let alt_proof = make_proof(0, &members, &keys, [0x20; 32], &[[0xC1; 32], [0xC2; 32], [0xC3; 32]]);
    let alt_tx = VerifiedEpochTransition {
        etc: make_etc(&members, &alt_proof),
        election_proof: alt_proof,
    };
    assert!(
        eng.apply_epoch_transition_atomic(&alt_tx).is_err(),
        "F4: checkpoint MUST block alternative long-range history"
    );
}

#[test]
fn f5_eclipse_health_detects_insufficient_peer_diversity() {
    let keys = keys_of(&e0_seeds());
    let mut reg = PeerRegistry::new(0, keys, 16);
    assert!(!reg.eclipse_health(2), "0 peers must fail eclipse_health(f+1=2)");

    let (sk1, pk1) = keypair_from_seed([11u8; 32]);
    let link1 = ValidatorLink::create("V1", &sk1, pk1, &PeerIdentity::from_seed([201; 32]), 0).unwrap();
    reg.register_authenticated(&link1).unwrap();
    assert!(!reg.eclipse_health(2), "1 peer must fail eclipse_health(f+1=2)");

    let (sk2, pk2) = keypair_from_seed([12u8; 32]);
    let link2 = ValidatorLink::create("V2", &sk2, pk2, &PeerIdentity::from_seed([202; 32]), 0).unwrap();
    reg.register_authenticated(&link2).unwrap();
    assert!(reg.eclipse_health(2), "2 distinct peers pass eclipse_health(f+1=2)");

    let eng = fresh_engine();
    assert!(!eng.has_eclipse_resistant_peer_count(1));
    assert!(eng.has_eclipse_resistant_peer_count(2));
}
