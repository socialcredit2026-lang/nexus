//! Integration tests binding `ElectionProof` with `EpochTransitionCertificate` (`NEXUS v0.7`).

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, verify_verified_epoch_transition,
    CommitteeConfig, ElectionProof, SeedCommit, SeedReveal, TransitionError,
    VerifiedEpochTransition,
};
use certificates::{committee_hash, EpochTransitionCertificate, ValidatorNode};
use crypto::{keypair_from_seed, PublicKeyBytes, SigningKey};
use std::collections::{BTreeMap, BTreeSet};

fn setup_committee(
    epoch: u64,
    seeds: [u8; 4],
) -> (CommitteeConfig, Vec<(String, SigningKey, PublicKeyBytes)>, Vec<ValidatorNode>) {
    let mut members = BTreeMap::new();
    let mut keys = Vec::new();
    let mut nodes = Vec::new();
    for (i, s) in seeds.iter().enumerate() {
        let id = format!("V{}", i + 1);
        let (sk, pk) = keypair_from_seed([*s; 32]);
        members.insert(id.clone(), pk);
        keys.push((id.clone(), sk, pk));
        nodes.push(ValidatorNode::new(id, [*s; 32]));
    }
    let cfg = CommitteeConfig::new(epoch, members, 1).unwrap();
    (cfg, keys, nodes)
}

fn build_proof(
    prev: &CommitteeConfig,
    prev_keys: &[(String, SigningKey, PublicKeyBytes)],
    eligible: &BTreeMap<String, PublicKeyBytes>,
) -> ElectionProof {
    let e_root = eligible_set_root(prev.epoch_id, eligible).unwrap();
    let prev_seed = [0x10u8; 32];
    let ent = [[0xD1; 32], [0xD2; 32], [0xD3; 32]];
    let commits: Vec<SeedCommit> = prev_keys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedCommit::sign(prev.epoch_id, id.clone(), e, sk).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = prev_keys[..3]
        .iter()
        .zip(ent.iter())
        .map(|((id, sk, _), e)| SeedReveal::sign(prev.epoch_id, id.clone(), *e, sk).unwrap())
        .collect();
    let seed_outcome =
        derive_epoch_seed(prev.epoch_id, &e_root, &prev_seed, &prev.members, &commits, &reveals)
            .unwrap();
    let disq = BTreeSet::new();
    let result = elect_committee(prev, eligible, &disq, &seed_outcome.final_seed).unwrap();
    ElectionProof {
        from_epoch: prev.epoch_id,
        target_epoch: prev.epoch_id + 1,
        prev_epoch_seed: prev_seed,
        eligible_candidates: eligible.clone(),
        disqualifications: vec![],
        seed_commits: commits,
        seed_reveals: reveals,
        seed_outcome,
        result,
    }
}

fn sign_etc(
    nodes: &[ValidatorNode],
    voters: &[usize],
    from_epoch: u64,
    from_hash: [u8; 32],
    to_hash: [u8; 32],
) -> EpochTransitionCertificate {
    let votes: Vec<_> = voters
        .iter()
        .map(|&i| nodes[i].sign_epoch_transition(from_epoch, from_hash, to_hash).unwrap())
        .collect();
    EpochTransitionCertificate {
        payload: votes[0].payload.clone(),
        committee_size: 4,
        quorum_threshold: 3,
        votes,
    }
}

#[test]
fn dual_proof_transition_accepts_valid_and_blocks_rogue_outgoing_substitution() {
    let (prev, prev_keys, prev_nodes) = setup_committee(0, [11, 12, 13, 14]);
    let (_, pk5) = keypair_from_seed([91; 32]);
    let mut eligible = prev.members.clone();
    eligible.insert("V5".into(), pk5);

    let proof = build_proof(&prev, &prev_keys, &eligible);
    let from_hash = prev.committee_hash().unwrap();
    let elected_hash = proof.result.committee_hash;

    // 1. Valid dual-proof transition succeeds.
    let valid_etc = sign_etc(&prev_nodes, &[0, 1, 2], 0, from_hash, elected_hash);
    let valid_tx = VerifiedEpochTransition {
        etc: valid_etc,
        election_proof: proof.clone(),
    };
    verify_verified_epoch_transition(&valid_tx, &prev).unwrap();

    // 2. Rogue outgoing committee signs a valid quorum ETC pointing to an arbitrary
    //    unauthorized committee hash -> MUST fail with CommitteeHashMismatch.
    let (_, _, rogue_members) = setup_committee(1, [61, 62, 63, 64]);
    let rogue_map: BTreeMap<_, _> = rogue_members
        .iter()
        .map(|n| (n.id.clone(), n.public_key))
        .collect();
    let rogue_hash = committee_hash(&rogue_map).unwrap();
    let rogue_etc = sign_etc(&prev_nodes, &[0, 1, 2], 0, from_hash, rogue_hash);
    let rogue_tx = VerifiedEpochTransition {
        etc: rogue_etc,
        election_proof: proof.clone(),
    };
    assert!(matches!(
        verify_verified_epoch_transition(&rogue_tx, &prev),
        Err(TransitionError::CommitteeHashMismatch)
    ));

    // 3. Valid ElectionProof with insufficient outgoing quorum (2/4) -> MUST fail.
    let short_etc = sign_etc(&prev_nodes, &[0, 1], 0, from_hash, elected_hash);
    let short_tx = VerifiedEpochTransition {
        etc: short_etc,
        election_proof: proof.clone(),
    };
    assert!(matches!(
        verify_verified_epoch_transition(&short_tx, &prev),
        Err(TransitionError::Certificate(_))
    ));

    // 4. Epoch mismatch between ETC and ElectionProof -> MUST fail.
    let wrong_epoch_etc = sign_etc(&prev_nodes, &[0, 1, 2], 1, from_hash, elected_hash);
    let mismatch_tx = VerifiedEpochTransition {
        etc: wrong_epoch_etc,
        election_proof: proof.clone(),
    };
    assert!(matches!(
        verify_verified_epoch_transition(&mismatch_tx, &prev),
        Err(TransitionError::EpochMismatch { .. })
    ));

    // 5. Tampered ElectionProof even with valid outgoing ETC signatures -> MUST fail.
    let mut bad_proof = proof;
    bad_proof.result.final_seed[0] ^= 0xFF;
    let bad_proof_tx = VerifiedEpochTransition {
        etc: valid_tx.etc,
        election_proof: bad_proof,
    };
    assert!(matches!(
        verify_verified_epoch_transition(&bad_proof_tx, &prev),
        Err(TransitionError::Proof(_))
    ));
}
