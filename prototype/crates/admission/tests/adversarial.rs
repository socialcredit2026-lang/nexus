//! Adversarial verification suite for the standalone `admission` crate (`NEXUS v0.7`).

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, verify_election_proof, AdmissionError,
    AdmissionVerifier, CandidatePayload, CandidateRegistration, CommitteeConfig, ElectionProof,
    EquivocationEvidence, EquivocationKind, GovernanceApproval, GovernanceApprovalPayload,
    GovernanceQuorumVerifier, SeedCommit, SeedReveal,
};
use canonical_encoding::encode_canonical;
use certificates::{Vote, VotePayload, VOTE_DOMAIN};
use crypto::{keypair_from_seed, sign_domain, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

fn make_keys(seeds: &[u8]) -> Vec<(String, SigningKey, PublicKeyBytes)> {
    seeds
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let (sk, pk) = keypair_from_seed([*s; 32]);
            (format!("V{}", i + 1), sk, pk)
        })
        .collect()
}

fn make_gov(seeds: &[u8]) -> (BTreeMap<String, (SigningKey, PublicKeyBytes)>, GovernanceQuorumVerifier) {
    let mut full = BTreeMap::new();
    let mut pks = BTreeMap::new();
    for (i, s) in seeds.iter().enumerate() {
        let id = format!("G{}", i + 1);
        let (sk, pk) = keypair_from_seed([*s; 32]);
        full.insert(id.clone(), (sk, pk));
        pks.insert(id, pk);
    }
    let verifier = GovernanceQuorumVerifier::new(pks, 2).unwrap();
    (full, verifier)
}

fn build_valid_proof(
    prev: &CommitteeConfig,
    prev_keys: &[(String, SigningKey, PublicKeyBytes)],
    eligible: &BTreeMap<String, PublicKeyBytes>,
    disqualifications: Vec<EquivocationEvidence>,
) -> ElectionProof {
    let mut disq_ids = BTreeSet::new();
    for ev in &disqualifications {
        disq_ids.insert(ev.offender_id.clone());
    }
    let filtered: BTreeMap<String, PublicKeyBytes> = eligible
        .iter()
        .filter(|(id, _)| !disq_ids.contains(*id))
        .map(|(id, pk)| (id.clone(), *pk))
        .collect();
    let e_root = eligible_set_root(prev.epoch_id, &filtered).unwrap();
    let prev_seed = [0x10u8; 32];

    let entropies = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];
    let commits: Vec<SeedCommit> = prev_keys[..3]
        .iter()
        .zip(entropies.iter())
        .map(|((id, sk, _), ent)| SeedCommit::sign(prev.epoch_id, id.clone(), ent, sk).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = prev_keys[..3]
        .iter()
        .zip(entropies.iter())
        .map(|((id, sk, _), ent)| SeedReveal::sign(prev.epoch_id, id.clone(), *ent, sk).unwrap())
        .collect();

    let seed_outcome =
        derive_epoch_seed(prev.epoch_id, &e_root, &prev_seed, &prev.members, &commits, &reveals)
            .unwrap();
    assert!(!seed_outcome.used_fallback);
    let result = elect_committee(prev, eligible, &disq_ids, &seed_outcome.final_seed).unwrap();

    ElectionProof {
        from_epoch: prev.epoch_id,
        target_epoch: prev.epoch_id + 1,
        prev_epoch_seed: prev_seed,
        eligible_candidates: eligible.clone(),
        disqualifications,
        seed_commits: commits,
        seed_reveals: reveals,
        seed_outcome,
        result,
    }
}

#[test]
fn admission_and_election_proof_roundtrip_is_deterministic() {
    let prev_keys = make_keys(&[11, 12, 13, 14]);
    let prev_members: BTreeMap<_, _> = prev_keys.iter().map(|(id, _, pk)| (id.clone(), *pk)).collect();
    let prev = CommitteeConfig::new(0, prev_members.clone(), 1).unwrap();

    let (gov_full, verifier) = make_gov(&[51, 52, 53]);
    let (cand_sk, cand_pk) = keypair_from_seed([91; 32]);
    let cand = CandidateRegistration::sign(
        CandidatePayload {
            validator_id: "V5".into(),
            public_key: cand_pk,
            registration_epoch: 0,
            effective_epoch: 1,
            admission_proof_hash: [0x55; 32],
        },
        &cand_sk,
    )
    .unwrap();

    let ap_payload = GovernanceApprovalPayload {
        target_epoch: 1,
        candidate_id: "V5".into(),
        candidate_public_key: cand_pk,
        candidate_proof_hash: [0x55; 32],
    };
    let a1 = GovernanceApproval::sign("G1", ap_payload.clone(), &gov_full["G1"].0).unwrap();
    let a2 = GovernanceApproval::sign("G2", ap_payload, &gov_full["G2"].0).unwrap();

    verifier.verify_admission(&cand, 1, &vec![a1, a2]).unwrap();

    let mut eligible = prev_members;
    eligible.insert("V5".into(), cand_pk);

    let proof = build_valid_proof(&prev, &prev_keys, &eligible, vec![]);
    assert!(proof.result.replaced_seats <= 1);
    verify_election_proof(&proof, &prev, 1).unwrap();

    // Tampered committee hash MUST fail verification.
    let mut bad_proof = proof.clone();
    bad_proof.result.committee_hash[0] ^= 0xFF;
    assert!(verify_election_proof(&bad_proof, &prev, 1).is_err());

    // Wrong target epoch replay MUST fail verification.
    assert!(verify_election_proof(&proof, &prev, 2).is_err());
}

#[test]
fn unilateral_and_duplicate_governance_approvals_are_rejected() {
    let (gov_full, verifier) = make_gov(&[51, 52, 53]);
    let (cand_sk, cand_pk) = keypair_from_seed([92; 32]);
    let cand = CandidateRegistration::sign(
        CandidatePayload {
            validator_id: "V5".into(),
            public_key: cand_pk,
            registration_epoch: 0,
            effective_epoch: 1,
            admission_proof_hash: [0x66; 32],
        },
        &cand_sk,
    )
    .unwrap();
    let ap_payload = GovernanceApprovalPayload {
        target_epoch: 1,
        candidate_id: "V5".into(),
        candidate_public_key: cand_pk,
        candidate_proof_hash: [0x66; 32],
    };
    let a1 = GovernanceApproval::sign("G1", ap_payload, &gov_full["G1"].0).unwrap();

    // Single approval rejected.
    assert!(matches!(
        verifier.verify_admission(&cand, 1, &vec![a1.clone()]),
        Err(AdmissionError::InsufficientApprovals { got: 1, needed: 2 })
    ));

    // Duplicate approval from same signer rejected.
    assert!(matches!(
        verifier.verify_admission(&cand, 1, &vec![a1.clone(), a1]),
        Err(AdmissionError::DuplicateGovernanceApproval(_))
    ));
}

#[test]
fn tampered_reveals_trigger_deterministic_fallback_and_duplicate_commit_rejected() {
    let prev_keys = make_keys(&[11, 12, 13, 14]);
    let prev_members: BTreeMap<_, _> = prev_keys.iter().map(|(id, _, pk)| (id.clone(), *pk)).collect();
    let e_root = eligible_set_root(0, &prev_members).unwrap();
    let prev_seed = [0x10u8; 32];

    let ent = [[0xB1; 32], [0xB2; 32], [0xB3; 32]];
    let commits: Vec<SeedCommit> = prev_keys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedCommit::sign(0, id.clone(), e, sk).unwrap())
        .collect();

    // Duplicate commit MUST be rejected.
    let mut dup_commits = commits.clone();
    dup_commits.push(commits[0].clone());
    assert!(derive_epoch_seed(0, &e_root, &prev_seed, &prev_members, &dup_commits, &[]).is_err());

    // Tamper reveal #1 (mismatch vs commit) and keep only 1 valid reveal (< f + 1 = 2):
    // must deterministically fall back to SEED_FALLBACK.
    let bad_reveal = SeedReveal::sign(0, "V1", [0xFF; 32], &prev_keys[0].1).unwrap();
    let good_reveal = SeedReveal::sign(0, "V2", ent[1], &prev_keys[1].1).unwrap();
    let out = derive_epoch_seed(
        0,
        &e_root,
        &prev_seed,
        &prev_members,
        &commits,
        &[bad_reveal, good_reveal],
    )
    .unwrap();
    assert!(out.used_fallback);
    assert_eq!(out.valid_reveals, vec!["V2".to_string()]);
    assert_eq!(
        out.missing_or_invalid_reveals,
        vec!["V1".to_string(), "V3".to_string()]
    );
}

#[test]
fn equivocation_evidence_disqualifies_offender_and_respects_churn_bound() {
    let prev_keys = make_keys(&[11, 12, 13, 14]);
    let prev_members: BTreeMap<_, _> = prev_keys.iter().map(|(id, _, pk)| (id.clone(), *pk)).collect();
    let prev = CommitteeConfig::new(0, prev_members.clone(), 1).unwrap();

    // Sign two conflicting votes from V4 at the exact same (epoch=0, object, version=1, round=0).
    let pa = VotePayload {
        epoch_id: 0,
        object_id: "wallet:agent-A".into(),
        state_version: 1,
        round: 0,
        event_id: [0xAA; 32],
        next_state_commitment: [0x11; 32],
        parent_qc_commitment: None,
        dest_object_id: None,
        dest_state_version: None,
        dest_next_state_commitment: None,
    };
    let mut pb = pa.clone();
    pb.event_id = [0xBB; 32];
    pb.next_state_commitment = [0x22; 32];

    let ba = encode_canonical(&pa).unwrap();
    let bb = encode_canonical(&pb).unwrap();
    let va = Vote {
        validator_id: "V4".into(),
        validator_public_key: prev_keys[3].2,
        payload: pa,
        signature: sign_domain(&prev_keys[3].1, VOTE_DOMAIN, &ba).to_vec(),
    };
    let vb = Vote {
        validator_id: "V4".into(),
        validator_public_key: prev_keys[3].2,
        payload: pb,
        signature: sign_domain(&prev_keys[3].1, VOTE_DOMAIN, &bb).to_vec(),
    };

    // Identical votes MUST NOT verify as equivocation evidence.
    let not_ev = EquivocationEvidence {
        kind: EquivocationKind::DoubleVote,
        epoch_id: 0,
        offender_id: "V4".into(),
        vote_a: va.clone(),
        vote_b: va.clone(),
    };
    assert!(not_ev.verify(&prev_members).is_err());

    let ev = EquivocationEvidence {
        kind: EquivocationKind::DoubleVote,
        epoch_id: 0,
        offender_id: "V4".into(),
        vote_a: va,
        vote_b: vb,
    };
    ev.verify(&prev_members).unwrap();

    // Add V5 so replacing disqualified V4 stays within max_churn = 1.
    let (_, pk5) = keypair_from_seed([95; 32]);
    let mut eligible = prev_members;
    eligible.insert("V5".into(), pk5);

    let proof = build_valid_proof(&prev, &prev_keys, &eligible, vec![ev]);
    assert!(!proof.result.elected_committee.members.contains_key("V4"));
    assert!(proof.result.elected_committee.members.contains_key("V5"));
    verify_election_proof(&proof, &prev, 1).unwrap();

    // Disqualifying TWO incumbents when max_churn = 1 MUST fail with ChurnBoundUnsatisfiable.
    let mut disq = BTreeSet::new();
    disq.insert("V3".to_string());
    disq.insert("V4".to_string());
    let (_, pk6) = keypair_from_seed([96; 32]);
    eligible.insert("V6".into(), pk6);
    assert!(elect_committee(&prev, &eligible, &disq, &[0x42; 32]).is_err());
}
