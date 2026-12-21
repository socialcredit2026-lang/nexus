use certificates::{verify_certificate, LocalCommittee, ValidatorNode};
use crypto::{keypair_from_seed, short_hex, SigningKey};
use event_model::{EventBody, SignedEvent, TransferOp, PROTOCOL_VERSION};
use object_state::ObjectState;
use policy_engine::AgentPolicy;
use std::collections::BTreeSet;

const DEMO_NOW_UNIX: u64 = 1_797_786_000; // Dec 2026
const POLICY_EXPIRES_UNIX: u64 = 1_801_439_999; // Jan 2027

fn setup_demo() -> (SigningKey, ObjectState, AgentPolicy, LocalCommittee) {
    // Deterministic DEMO keys only — never use fixed seeds in production.
    let (agent_a_sk, agent_a_pk) = keypair_from_seed([1u8; 32]);

    let wallet_a = ObjectState::new("wallet:agent-A", agent_a_pk, "TEST-USD", 10_000); // 100.00 TEST-USD

    let policy = AgentPolicy {
        policy_id: "policy:v1".into(),
        asset: "TEST-USD".into(),
        daily_limit_minor: 10_000,         // 100.00 TEST-USD
        per_transaction_limit_minor: 2_000, // 20.00 TEST-USD
        allowed_categories: ["data", "compute", "api"].into_iter().map(String::from).collect(),
        allow_unknown_recipients: false,
        allowed_recipients: BTreeSet::from(["agent-B".to_string(), "agent-C".to_string()]),
        human_approval_above_minor: 1_000, // 10.00 TEST-USD
        expires_at_unix: POLICY_EXPIRES_UNIX,
    };

    // Local BFT committee: n = 4, f = 1, quorum = 3 (2f + 1)
    let validators = vec![
        ValidatorNode::new("V1", [11u8; 32]),
        ValidatorNode::new("V2", [12u8; 32]),
        ValidatorNode::new("V3", [13u8; 32]),
        ValidatorNode::new("V4", [14u8; 32]),
    ];
    let committee = LocalCommittee::new(validators, 1);

    (agent_a_sk, wallet_a, policy, committee)
}

fn build_transfer_event(
    sk: &SigningKey,
    pk: [u8; 32],
    state: &ObjectState,
    policy: &AgentPolicy,
    recipient: &str,
    amount_minor: u64,
    category: &str,
    nonce: u64,
) -> SignedEvent {
    let prev_commitment = state.commitment().expect("state commitment");
    let operation = TransferOp {
        recipient: recipient.into(),
        asset: "TEST-USD".into(),
        amount_minor,
        category: category.into(),
    };
    let payload_commitment = operation.commitment().expect("payload commitment");
    let policy_commitment = policy.commitment().expect("policy commitment");
    EventBody {
        protocol_version: PROTOCOL_VERSION,
        object_id: state.object_id.clone(),
        actor_public_key: pk,
        operation,
        expected_state_version: state.version,
        previous_state_commitment: prev_commitment,
        causal_references: state.last_event_id.into_iter().collect(),
        payload_commitment,
        policy_id: policy.policy_id.clone(),
        policy_commitment,
        nonce,
        timestamp_hint_unix: DEMO_NOW_UNIX,
    }
    .sign(sk)
    .expect("sign event")
}

fn fmt_usd(minor: u64) -> String {
    format!("{}.{:02} TEST-USD", minor / 100, minor % 100)
}

fn main() {
    let (agent_a_sk, mut wallet_a, policy, mut committee) = setup_demo();
    let agent_a_pk = agent_a_sk.verifying_key().to_bytes();
    let committee_keys = committee.public_keys();

    println!("=============================================================");
    println!("  NEXUS Core v0.1 — Local First Transaction Prototype");
    println!("  Committee: n={} | f={} | quorum={}", committee.validators.len(), committee.f, committee.quorum_threshold());
    println!("  Initial state: {} | v{} | {}", wallet_a.object_id, wallet_a.version, fmt_usd(wallet_a.balance_minor));
    println!("=============================================================\n");

    // 1. FIRST VALID TRANSACTION: 5.00 TEST-USD to agent-B
    let tx1 = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-B", 500, "api", 1);
    let r1 = committee.process_event(&mut wallet_a, &tx1, &policy, DEMO_NOW_UNIX, false);
    println!("[1] Valid transfer (5.00 TEST-USD -> agent-B, api)");
    println!("    event_id : {}", short_hex(&r1.event_id));
    println!("    status   : {:?}", r1.status);
    if let Some(qc) = &r1.certificate {
        verify_certificate(qc, &committee_keys).expect("independent QC verification");
        println!(
            "    QC       : VALID ({}/{} votes, threshold {})",
            qc.votes.len(),
            qc.committee_size,
            qc.quorum_threshold
        );
    }
    println!(
        "    state    : v{} | balance = {} | commitment = {}\n",
        wallet_a.version,
        fmt_usd(wallet_a.balance_minor),
        short_hex(&wallet_a.commitment().unwrap())
    );

    // 2. POLICY VIOLATION: 25.00 TEST-USD > per_transaction_limit (20.00)
    let tx_policy_fail = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-B", 2_500, "api", 2);
    let r2 = committee.process_event(&mut wallet_a, &tx_policy_fail, &policy, DEMO_NOW_UNIX, true);
    println!("[2] Policy violation (25.00 TEST-USD > limit 20.00)");
    println!("    status   : {:?}\n", r2.status);

    // 3. TAMPERED EVENT: modify amount after signing
    let mut tx_tampered = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-B", 300, "api", 3);
    tx_tampered.body.operation.amount_minor = 100;
    let r3 = committee.process_event(&mut wallet_a, &tx_tampered, &policy, DEMO_NOW_UNIX, false);
    println!("[3] Tampered payload after signing");
    println!("    status   : {:?}\n", r3.status);

    // 4. REPLAY ATTACK: reuse nonce = 1
    let tx_replay = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-B", 100, "api", 1);
    let r4 = committee.process_event(&mut wallet_a, &tx_replay, &policy, DEMO_NOW_UNIX, false);
    println!("[4] Replay attack (reused nonce = 1)");
    println!("    status   : {:?}\n", r4.status);

    // 5. CONCURRENT DOUBLE-SPEND RACE: both built on state v1!
    let race_a = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-B", 400, "compute", 10);
    let race_b = build_transfer_event(&agent_a_sk, agent_a_pk, &wallet_a, &policy, "agent-C", 400, "data", 11);

    let ra = committee.process_event(&mut wallet_a, &race_a, &policy, DEMO_NOW_UNIX, false);
    let rb = committee.process_event(&mut wallet_a, &race_b, &policy, DEMO_NOW_UNIX, false);

    println!("[5] Concurrent double-spend race on version v1");
    println!("    tx_race_A (4.00 -> agent-B): {:?}", ra.status);
    println!("    tx_race_B (4.00 -> agent-C): {:?}", rb.status);
    println!(
        "    final state: v{} | balance = {} | commitment = {}",
        wallet_a.version,
        fmt_usd(wallet_a.balance_minor),
        short_hex(&wallet_a.commitment().unwrap())
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use certificates::ReceiptStatus;

    #[test]
    fn first_transaction_commits_and_verifies_independently() {
        let (sk, mut state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();
        let keys = committee.public_keys();

        let tx = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 500, "api", 1);
        let receipt = committee.process_event(&mut state, &tx, &policy, DEMO_NOW_UNIX, false);

        assert_eq!(receipt.status, ReceiptStatus::Committed);
        assert_eq!(receipt.new_version, Some(1));
        assert_eq!(state.balance_minor, 9_500);
        let qc = receipt.certificate.expect("certificate must exist");
        assert!(verify_certificate(&qc, &keys).is_ok());
    }

    #[test]
    fn policy_enforces_human_approval_threshold() {
        let (sk, mut state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();

        let tx = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 1_500, "compute", 1);
        let denied = committee.process_event(&mut state, &tx, &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(denied.status, ReceiptStatus::Rejected(_)));
        assert_eq!(state.version, 0);

        let approved = committee.process_event(&mut state, &tx, &policy, DEMO_NOW_UNIX, true);
        assert_eq!(approved.status, ReceiptStatus::Committed);
        assert_eq!(state.version, 1);
    }

    #[test]
    fn double_spend_race_conflicts_second_event() {
        let (sk, mut state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();

        let tx_a = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 400, "api", 10);
        let tx_b = build_transfer_event(&sk, pk, &state, &policy, "agent-C", 400, "data", 11);

        let r_a = committee.process_event(&mut state, &tx_a, &policy, DEMO_NOW_UNIX, false);
        let r_b = committee.process_event(&mut state, &tx_b, &policy, DEMO_NOW_UNIX, false);

        assert_eq!(r_a.status, ReceiptStatus::Committed);
        assert!(matches!(r_b.status, ReceiptStatus::Conflicted(_)));
        assert_eq!(state.version, 1);
        assert_eq!(state.balance_minor, 9_600);
    }

    #[test]
    fn tampered_signature_and_replay_are_rejected() {
        let (sk, mut state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();

        let mut bad = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 1);
        bad.body.operation.amount_minor = 100;
        let r_bad = committee.process_event(&mut state, &bad, &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r_bad.status, ReceiptStatus::Rejected(_)));

        let good = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 1);
        assert_eq!(
            committee.process_event(&mut state, &good, &policy, DEMO_NOW_UNIX, false).status,
            ReceiptStatus::Committed
        );

        let replay = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 1);
        let r_replay = committee.process_event(&mut state, &replay, &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r_replay.status, ReceiptStatus::Rejected(_)));
    }

    #[test]
    fn rejects_invalid_payload_policy_and_causal_commitments() {
        let (sk, mut state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();

        // 1. Mismatched payload_commitment (even if re-signed)
        let mut bad_payload = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 1).body;
        bad_payload.payload_commitment = [0x11; 32];
        let r1 = committee.process_event(&mut state, &bad_payload.sign(&sk).unwrap(), &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r1.status, ReceiptStatus::Rejected(msg) if msg.contains("payload_commitment")));

        // 2. Mismatched policy_commitment (even with identical policy_id)
        let mut bad_policy = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 2).body;
        bad_policy.policy_commitment = [0x22; 32];
        let r2 = committee.process_event(&mut state, &bad_policy.sign(&sk).unwrap(), &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r2.status, ReceiptStatus::Rejected(msg) if msg.contains("policy commitment")));

        // 3. Invalid causal_references on genesis (must be empty)
        let mut bad_genesis = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 3).body;
        bad_genesis.causal_references = vec![[0x33; 32]];
        let r3 = committee.process_event(&mut state, &bad_genesis.sign(&sk).unwrap(), &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r3.status, ReceiptStatus::Rejected(msg) if msg.contains("causal_references")));

        // Commit valid v0 -> v1, then test missing predecessor on v1 -> v2
        let ok1 = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 4);
        assert_eq!(committee.process_event(&mut state, &ok1, &policy, DEMO_NOW_UNIX, false).status, ReceiptStatus::Committed);

        let mut missing_prev = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 200, "api", 5).body;
        missing_prev.causal_references.clear();
        let r4 = committee.process_event(&mut state, &missing_prev.sign(&sk).unwrap(), &policy, DEMO_NOW_UNIX, false);
        assert!(matches!(r4.status, ReceiptStatus::Rejected(msg) if msg.contains("predecessor")));
    }

    #[test]
    fn byzantine_split_brain_prevents_conflicting_commits() {
        let (sk, state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();

        // Byzantine leader creates two conflicting transitions A and B on version v0.
        let tx_a = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 500, "api", 100);
        let tx_b = build_transfer_event(&sk, pk, &state, &policy, "agent-C", 700, "data", 101);

        // Partition 1: V1 & V2 vote and lock on A.
        let mut votes_a = Vec::new();
        for v in &mut committee.validators[0..2] {
            let (vote, _) = v
                .validate_and_vote(&state, &tx_a, &policy, DEMO_NOW_UNIX, false)
                .expect("partition 1 votes A");
            votes_a.push(vote);
        }

        // Partition 2: V3 & V4 vote and lock on B.
        let mut votes_b = Vec::new();
        for v in &mut committee.validators[2..4] {
            let (vote, _) = v
                .validate_and_vote(&state, &tx_b, &policy, DEMO_NOW_UNIX, false)
                .expect("partition 2 votes B");
            votes_b.push(vote);
        }

        // Partition heals: neither A nor B can reach quorum (2/4 < 3).
        // Cross-votes MUST be rejected as Conflicted by every validator.
        assert!(matches!(
            committee.validators[0].validate_and_vote(&state, &tx_b, &policy, DEMO_NOW_UNIX, false),
            Err(ReceiptStatus::Conflicted(_))
        ));
        assert!(matches!(
            committee.validators[2].validate_and_vote(&state, &tx_a, &policy, DEMO_NOW_UNIX, false),
            Err(ReceiptStatus::Conflicted(_))
        ));

        let quorum = committee.quorum_threshold();
        let commit_a = votes_a.len() >= quorum;
        let commit_b = votes_b.len() >= quorum;
        assert!(!(commit_a && commit_b), "INVARIANT VIOLATED: split-brain commit");
        assert!(!commit_a && !commit_b, "neither 2/4 side can finalize");
    }

    #[test]
    fn conflicting_qc_attack_is_blocked_by_embedded_highest_qc_in_tc() {
        use certificates::{highest_qc_from_tc, verify_timeout_certificate, QuorumCertificate, TimeoutCertificate};
        use std::collections::BTreeMap;

        let (sk, state, policy, mut committee) = setup_demo();
        let pk = sk.verifying_key().to_bytes();
        let committee_keys: BTreeMap<_, _> = committee
            .validators
            .iter()
            .map(|v| (v.id.clone(), v.public_key))
            .collect();

        // Byzantine leader collects QC(A) from 3/4 validators (V1, V2, V3) on v1.
        let tx_a = build_transfer_event(&sk, pk, &state, &policy, "agent-B", 500, "api", 200);
        let tx_b = build_transfer_event(&sk, pk, &state, &policy, "agent-C", 600, "data", 201);

        let mut votes_a = Vec::new();
        for v in &mut committee.validators[0..3] {
            let (vote, _) = v
                .validate_and_vote(&state, &tx_a, &policy, DEMO_NOW_UNIX, false)
                .unwrap();
            votes_a.push(vote);
        }
        let qc_a = QuorumCertificate {
            epoch_id: 0,
            payload: votes_a[0].payload.clone(),
            quorum_threshold: 3,
            committee_size: 4,
            votes: votes_a,
        };

        // Delayed messages: V4 never saw QC(A), V1 & V2 DID see QC(A).
        // Even if Byzantine leader tries to pick ANY quorum of 3 for TC (e.g. V1, V2, V4),
        // quorum intersection guarantees >= 1 honest node embeds QC(A)!
        let tv1 = committee.validators[0].sign_timeout_vote(0, Some(&qc_a)).unwrap();
        let tv2 = committee.validators[1].sign_timeout_vote(0, Some(&qc_a)).unwrap();
        let tv4 = committee.validators[3].sign_timeout_vote(0, None).unwrap(); // delayed node
        let tc = TimeoutCertificate {
            epoch_id: 0,
            payload: tv1.payload.clone(),
            committee_size: 4,
            quorum_threshold: 3,
            votes: vec![tv1, tv2, tv4],
        };
        assert!(verify_timeout_certificate(&tc, &committee_keys).is_ok());

        // Safe-node rule MUST see QC(A) inside TC and BLOCK conflicting proposal B.
        let high_qc = highest_qc_from_tc(&tc)
            .expect("TC must not contain conflicting QCs")
            .expect("TC must expose QC(A)");
        assert_eq!(high_qc.payload.event_id, tx_a.event_id);
        assert_ne!(high_qc.payload.event_id, tx_b.event_id);
    }
}
