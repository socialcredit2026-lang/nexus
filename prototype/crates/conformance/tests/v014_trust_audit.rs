//! NEXUS v0.14 — Decentralization & Trust Assumption Audit (empirical findings).
//!
//! IMPORTANT: unlike previous suites, several tests here assert the CURRENT,
//! VULNERABLE behaviour on purpose. They are finding-reproduction tests: each
//! one documents an open weakness so it stays reproducible until remediated.
//! When a remediation lands, the corresponding assertion MUST be flipped.
//!
//!   F1  `prev_epoch_seed` is caller-supplied and NOT bound to the previous
//!       epoch's persisted `final_seed` -> unbounded seed grinding.
//!   F2  `AdmissionVerifier` is never invoked on the P2P epoch path -> the
//!       eligible set can be stuffed with Sybils; honest nodes still sign.
//!   F3  Residual last-revealer bias of commit-reveal (measured, within f).
//!   F4  Long-range: a fresh node replaying from genesis accepts any internally
//!       valid alternative history (no checkpoint; ETC equivocation not slashable).
//!   F5  Eclipse: an isolated node cannot be forged into invalid transitions
//!       (safety) but can be stalled indefinitely (liveness), and combined with
//!       F4 it accepts a forged history.

use admission::{
    derive_epoch_seed, elect_committee, eligible_set_root, verify_verified_epoch_transition,
    CommitteeConfig, ElectionProof, SeedCommit, SeedReveal, VerifiedEpochTransition,
};
use certificates::{EpochTransitionCertificate, EpochTransitionVote, ValidatorNode};
use conformance::DeterministicRng;
use crypto::{keypair_from_seed, Digest, PublicKeyBytes, SigningKey};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::{BTreeMap, BTreeSet};
use storage::SqliteStore;
use validator_node::p2p_consensus::{P2pConsensusEngine, P2pConsensusMessage};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

fn with_extra(base: &[(String, u8)], extra: &[(String, u8)]) -> BTreeMap<String, PublicKeyBytes> {
    let mut m = keys_of(base);
    m.extend(keys_of(extra));
    m
}

fn digest_from_rng(rng: &mut DeterministicRng) -> Digest {
    let mut d = [0u8; 32];
    for chunk in d.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    d
}

/// Build an `ElectionProof` for `from_epoch -> from_epoch + 1` where the first three
/// members commit `entropies[i]` and only members at `revealers` reveal.
fn make_proof(
    from_epoch: u64,
    members: &[(String, u8)],
    eligible: &BTreeMap<String, PublicKeyBytes>,
    prev_epoch_seed: Digest,
    entropies: &[Digest; 3],
    revealers: &[usize],
) -> ElectionProof {
    let prev = CommitteeConfig::new(from_epoch, keys_of(members), 1).unwrap();
    let sks: Vec<(String, SigningKey)> = members
        .iter()
        .map(|(id, s)| (id.clone(), keypair_from_seed([*s; 32]).0))
        .collect();
    let commits: Vec<SeedCommit> = (0..3)
        .map(|i| SeedCommit::sign(from_epoch, sks[i].0.clone(), &entropies[i], &sks[i].1).unwrap())
        .collect();
    let reveals: Vec<SeedReveal> = revealers
        .iter()
        .map(|&i| SeedReveal::sign(from_epoch, sks[i].0.clone(), entropies[i], &sks[i].1).unwrap())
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

/// ETC signed by the first three members of the outgoing committee.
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

fn newcomers(proof: &ElectionProof, prev: &[(String, u8)]) -> BTreeSet<String> {
    let prev_keys = keys_of(prev);
    proof
        .result
        .elected_committee
        .members
        .iter()
        .filter(|(id, pk)| prev_keys.get(*id) != Some(*pk))
        .map(|(id, _)| id.clone())
        .collect()
}

fn fresh_engine(id: &str, seed: u8) -> P2pConsensusEngine {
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
        ValidatorNode::new(id, [seed; 32]),
        store,
        wallets,
        policy,
        keys,
        ids,
        approver_pk,
        0,
    )
}

fn sybils(n: usize) -> Vec<(String, u8)> {
    (0..n).map(|i| (format!("S{}", i + 1), 150 + i as u8)).collect()
}

// ---------------------------------------------------------------------------
// F1 — Unbound prev_epoch_seed enables seed grinding
// ---------------------------------------------------------------------------

#[test]
fn f1_unbound_prev_epoch_seed_enables_grinding_and_is_accepted() {
    let members = e0_seeds();
    let challengers = vec![("S1".to_string(), 150u8), ("H5".to_string(), 205u8), ("H6".to_string(), 206u8)];
    let eligible = with_extra(&members, &challengers);
    let entropies = [[0xA1; 32], [0xA2; 32], [0xA3; 32]];

    // Adversary assembling the ElectionProof iterates prev_epoch_seed until S1 wins the seat.
    let mut attempts = 0u64;
    let mut chosen: Option<ElectionProof> = None;
    for i in 0..10_000u64 {
        attempts += 1;
        let mut prev_seed = [0u8; 32];
        prev_seed[..8].copy_from_slice(&i.to_le_bytes());
        let p = make_proof(0, &members, &eligible, prev_seed, &entropies, &[0, 1, 2]);
        if newcomers(&p, &members).contains("S1") {
            chosen = Some(p);
            break;
        }
    }
    let proof = chosen.expect("grinding must find a seed electing S1");

    // FINDING: both the dual-proof verifier and the real engine accept the ground seed.
    let tx = VerifiedEpochTransition { etc: make_etc(&members, &proof), election_proof: proof.clone() };
    let prev_cfg = CommitteeConfig::new(0, keys_of(&members), 1).unwrap();
    assert!(verify_verified_epoch_transition(&tx, &prev_cfg).is_ok());
    let mut eng = fresh_engine("V1", 11);
    eng.apply_epoch_transition_atomic(&tx).unwrap();
    assert!(eng.committee_keys.contains_key("S1"), "ground committee activated");

    println!(
        "V014_F1: {{\"attempts_to_elect_target\":{attempts},\"accepted_by_verifier\":true,\"accepted_by_engine\":true}}"
    );
}

// ---------------------------------------------------------------------------
// F2 — Admission is not enforced on the P2P epoch path
// ---------------------------------------------------------------------------

#[test]
fn f2_admission_not_enforced_honest_nodes_sign_stuffed_eligible_set() {
    let members = e0_seeds();
    // 8 Sybil identities that NEVER obtained any GovernanceQuorumVerifier approval.
    let eligible = with_extra(&members, &sybils(8));
    let proof = make_proof(0, &members, &eligible, [0x10; 32], &[[0xB1; 32], [0xB2; 32], [0xB3; 32]], &[0, 1, 2]);

    // FINDING: an HONEST validator verifies the proposal and signs an EpochTransitionVote.
    let mut honest = fresh_engine("V2", 12);
    let out = honest
        .on_epoch_transition_proposal(0, 1, proof.result.committee_hash, proof.clone())
        .expect("honest node accepts proposal with un-admitted eligible set");
    assert!(out.iter().any(|m| matches!(m, P2pConsensusMessage::EpochTransitionVote { .. })));

    // With honest seed, P(newcomer is Sybil) = 8/9 because no honest challenger is admitted.
    let n_new = newcomers(&proof, &members);
    println!("V014_F2: {{\"unadmitted_sybils_in_eligible\":8,\"honest_node_signed\":true,\"newcomers\":{n_new:?}}}");
}

#[test]
fn f2_capture_speed_with_sybil_flood_honest_vs_ground_seed() {
    let honest_challengers = vec![("H5".to_string(), 205u8), ("H6".to_string(), 206u8)];
    let sy = sybils(8);
    let count_sybil = |m: &BTreeMap<String, PublicKeyBytes>| m.keys().filter(|k| k.starts_with('S')).count();

    // (a) Honest uniformly random seeds, Sybils freely in eligible set (F2).
    let runs = 200;
    let mut epochs_to_gt_f = Vec::new();
    let mut epochs_to_quorum = Vec::new();
    let mut rng = DeterministicRng::new(0x0014_0002);
    for _ in 0..runs {
        let mut members = keys_of(&e0_seeds());
        let (mut gt_f, mut q) = (None, None);
        for e in 0..200u64 {
            let prev = CommitteeConfig::new(e, members.clone(), 1).unwrap();
            let mut eligible = members.clone();
            eligible.extend(keys_of(&honest_challengers));
            eligible.extend(keys_of(&sy));
            let res = elect_committee(&prev, &eligible, &BTreeSet::new(), &digest_from_rng(&mut rng)).unwrap();
            members = res.elected_committee.members;
            let s = count_sybil(&members);
            if s >= 2 && gt_f.is_none() { gt_f = Some(e + 1); }
            if s >= 3 && q.is_none() { q = Some(e + 1); }
            if q.is_some() { break; }
        }
        epochs_to_gt_f.push(gt_f.unwrap_or(200));
        epochs_to_quorum.push(q.unwrap_or(200));
    }
    let mean = |v: &[u64]| v.iter().sum::<u64>() as f64 / v.len() as f64;
    let honest_gt_f = mean(&epochs_to_gt_f);
    let honest_q = mean(&epochs_to_quorum);

    // (b) Ground seed (F1): adversary picks the seed each epoch.
    let mut members = keys_of(&e0_seeds());
    let mut ground_epochs = (0u64, 0u64);
    for e in 0..10u64 {
        let prev = CommitteeConfig::new(e, members.clone(), 1).unwrap();
        let mut eligible = members.clone();
        eligible.extend(keys_of(&honest_challengers));
        eligible.extend(keys_of(&sy));
        let before = count_sybil(&members);
        let mut best = None;
        for i in 0..5_000u64 {
            let mut s = [0u8; 32];
            s[..8].copy_from_slice(&(i ^ (e << 32)).to_le_bytes());
            let r = elect_committee(&prev, &eligible, &BTreeSet::new(), &s).unwrap();
            if count_sybil(&r.elected_committee.members) > before { best = Some(r); break; }
        }
        members = best.expect("grinding finds improving seed").elected_committee.members;
        let s = count_sybil(&members);
        if s >= 2 && ground_epochs.0 == 0 { ground_epochs.0 = e + 1; }
        if s >= 3 { ground_epochs.1 = e + 1; break; }
    }

    // max_churn = 1 is the ONLY brake: capture is bounded by one seat per epoch.
    assert_eq!(ground_epochs, (2, 3), "grinding captures >f in 2 epochs and quorum in 3");
    assert!(honest_gt_f < 6.0, "Sybil flood alone breaks f quickly (mean {honest_gt_f:.2})");
    println!(
        "V014_F2_CAPTURE: {{\"runs\":{runs},\"sybils\":8,\"honest_challengers\":2,\"honest_seed_mean_epochs_to_gt_f\":{honest_gt_f:.2},\"honest_seed_mean_epochs_to_quorum\":{honest_q:.2},\"ground_seed_epochs_to_gt_f\":{},\"ground_seed_epochs_to_quorum\":{}}}",
        ground_epochs.0, ground_epochs.1
    );
}

// ---------------------------------------------------------------------------
// F3 — Residual last-revealer bias (within f = 1)
// ---------------------------------------------------------------------------

#[test]
fn f3_last_revealer_bias_measured_within_f() {
    let members = e0_seeds();
    let challengers = vec![("S1".to_string(), 150u8), ("H5".to_string(), 205u8), ("H6".to_string(), 206u8)];
    let eligible = with_extra(&members, &challengers);
    let mut rng = DeterministicRng::new(0x0014_0003);
    let trials = 2_000u32;
    let (mut honest_hits, mut adv_hits, mut adv_used_withhold) = (0u32, 0u32, 0u32);

    for t in 0..trials {
        let prev_seed = digest_from_rng(&mut rng);
        let ent = [digest_from_rng(&mut rng), digest_from_rng(&mut rng), digest_from_rng(&mut rng)];
        // Honest behaviour: V3 always reveals.
        let all = make_proof(t as u64 % 1, &members, &eligible, prev_seed, &ent, &[0, 1, 2]);
        let s1_if_reveal = newcomers(&all, &members).contains("S1");
        if s1_if_reveal { honest_hits += 1; }
        // Adversarial V3 sees honest reveals first and withholds if that helps S1.
        let withheld = make_proof(0, &members, &eligible, prev_seed, &ent, &[0, 1]);
        assert!(!withheld.seed_outcome.used_fallback, "2 >= f+1 reveals => SEED_FINAL");
        let s1_if_withhold = newcomers(&withheld, &members).contains("S1");
        if s1_if_reveal || s1_if_withhold { adv_hits += 1; }
        if !s1_if_reveal && s1_if_withhold { adv_used_withhold += 1; }
    }
    let p_h = honest_hits as f64 / trials as f64;
    let p_a = adv_hits as f64 / trials as f64;
    // Theory: baseline ~1/4..1/3 depending on incumbent retention; adversary gains ~1.5x-1.8x via withholding.
    assert!((0.18..0.38).contains(&p_h), "baseline {p_h}");
    assert!(p_a > p_h * 1.35, "withholding must measurably bias selection ({p_a} vs {p_h})");
    println!(
        "V014_F3: {{\"trials\":{trials},\"p_target_honest\":{p_h:.4},\"p_target_adversarial\":{p_a:.4},\"bias_ratio\":{:.3},\"withhold_used\":{adv_used_withhold}}}",
        p_a / p_h
    );
}

// ---------------------------------------------------------------------------
// F4 — Long-range alternative history
// ---------------------------------------------------------------------------

#[test]
fn f4_fresh_node_accepts_alternative_valid_history() {
    let members = e0_seeds();
    let ent = [[0xC1; 32], [0xC2; 32], [0xC3; 32]];
    // Canonical history H1: V4 rotates to key 74.
    let mut e1_a = members.clone();
    e1_a[3].1 = 74;
    let p_a = make_proof(0, &members, &keys_of(&e1_a).into_iter().chain(keys_of(&members)).collect(), [0x20; 32], &ent, &[0, 1, 2]);
    let tx_a = VerifiedEpochTransition { etc: make_etc(&members, &p_a), election_proof: p_a.clone() };
    // Alternative H2 signed by the SAME old keys (e.g. compromised after rotation).
    let alt_eligible = with_extra(&members, &[("X9".to_string(), 99u8)]);
    let mut p_b = None;
    for i in 0..5_000u64 {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&i.to_le_bytes());
        let p = make_proof(0, &members, &alt_eligible, s, &ent, &[0, 1, 2]);
        if newcomers(&p, &members).contains("X9") { p_b = Some(p); break; }
    }
    let p_b = p_b.unwrap();
    let tx_b = VerifiedEpochTransition { etc: make_etc(&members, &p_b), election_proof: p_b.clone() };
    assert_ne!(tx_a.etc.payload.to_committee_hash, tx_b.etc.payload.to_committee_hash);

    // Synced node: first-seen history wins, alternative rejected (good).
    let mut synced = fresh_engine("V1", 11);
    synced.apply_epoch_transition_atomic(&tx_a).unwrap();
    assert!(synced.apply_epoch_transition_atomic(&tx_b).is_err());

    // FINDING: a fresh node bootstrapping from genesis accepts H2; no checkpoint prevents it.
    let mut fresh = fresh_engine("V1", 11);
    fresh.apply_epoch_transition_atomic(&tx_b).unwrap();
    assert_eq!(fresh.epoch_id, 1);
    assert_ne!(fresh.committee_hash, synced.committee_hash, "epoch-layer fork between two nodes");

    // Conflicting ETCs are objectively detectable offline (same signer, same from_epoch,
    // different to_committee_hash) but `EquivocationKind` only models `DoubleVote`.
    let signers_a: BTreeSet<_> = tx_a.etc.votes.iter().map(|v| v.validator_id.clone()).collect();
    let double_signers: BTreeSet<_> = tx_b
        .etc
        .votes
        .iter()
        .filter(|v| signers_a.contains(&v.validator_id))
        .map(|v| v.validator_id.clone())
        .collect();
    assert_eq!(double_signers.len(), 3);
    println!(
        "V014_F4: {{\"fresh_node_accepts_alt_history\":true,\"synced_node_rejects_alt\":true,\"etc_double_signers\":{double_signers:?},\"slashable\":false}}"
    );
}

// ---------------------------------------------------------------------------
// F5 — Eclipse: safety holds, liveness does not
// ---------------------------------------------------------------------------

#[test]
fn f5_eclipsed_node_rejects_forgeries_but_can_be_stalled() {
    let members = e0_seeds();
    let ent = [[0xE1; 32], [0xE2; 32], [0xE3; 32]];
    let mut e1 = members.clone();
    e1[3].1 = 74;
    let eligible: BTreeMap<_, _> = keys_of(&e1).into_iter().chain(keys_of(&members)).collect();
    let proof = make_proof(0, &members, &eligible, [0x30; 32], &ent, &[0, 1, 2]);
    let good = VerifiedEpochTransition { etc: make_etc(&members, &proof), election_proof: proof.clone() };

    let mut eclipsed = fresh_engine("V4", 14);

    // (a) ETC forged with non-member keys.
    let outsiders: Vec<(String, u8)> = vec![("V1".into(), 61), ("V2".into(), 62), ("V3".into(), 63), ("V4".into(), 64)];
    let forged = VerifiedEpochTransition { etc: make_etc(&outsiders, &proof), election_proof: proof.clone() };
    assert!(eclipsed.apply_epoch_transition_atomic(&forged).is_err());
    // (b) Tampered election result.
    let mut tampered = good.clone();
    tampered.election_proof.result.final_seed[0] ^= 1;
    assert!(eclipsed.apply_epoch_transition_atomic(&tampered).is_err());
    // (c) Epoch jump.
    let mut jump = good.clone();
    jump.etc.payload.to_epoch = 2;
    assert!(eclipsed.apply_epoch_transition_atomic(&jump).is_err());
    assert_eq!(eclipsed.epoch_id, 0, "safety: no forged transition activated");

    // (d) Withholding: honest network advances, eclipsed node stays stale (liveness lost).
    let mut honest = fresh_engine("V1", 11);
    honest.apply_epoch_transition_atomic(&good).unwrap();
    assert_eq!((honest.epoch_id, eclipsed.epoch_id), (1, 0));

    // (e) Recovery once ONE honest peer is reachable: catch-up via sync response.
    let resp = honest.on_epoch_sync_request(0);
    if let Some(P2pConsensusMessage::EpochSyncResponse { transitions, .. }) = resp.into_iter().next() {
        eclipsed.on_epoch_sync_response(transitions).unwrap();
    }
    assert_eq!(eclipsed.committee_hash, honest.committee_hash);
    println!("V014_F5: {{\"forgeries_rejected\":3,\"stalled_while_eclipsed\":true,\"recovers_with_one_honest_peer\":true}}");
}
