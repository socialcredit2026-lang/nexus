//! Adversarial gossip & message propagation tests (`NEXUS v0.8` Milestone 3).

use crypto::{keypair_from_seed, PublicKeyBytes};
use networking::{
    missing_from_inventory, BoundedQueue, GossipEngine, MessageId, NetworkError,
    NetworkMessageKind, PeerIdentity, PeerRegistry, PropagationPolicy, ResourceLimits,
    SignedEnvelope, SyncBuffer, ValidatorLink,
};
use std::collections::BTreeMap;

fn make_cluster(epoch: u64) -> (Vec<PeerIdentity>, PeerRegistry) {
    let mut authorized = BTreeMap::<String, PublicKeyBytes>::new();
    let mut peers = Vec::new();
    let mut links = Vec::new();
    for i in 0..4u8 {
        let id = format!("V{}", i + 1);
        let (vsk, vpk) = keypair_from_seed([11 + i; 32]);
        let peer = PeerIdentity::from_seed([201 + i; 32]);
        let link = ValidatorLink::create(id.clone(), &vsk, vpk, &peer, epoch).unwrap();
        authorized.insert(id, vpk);
        peers.push(peer);
        links.push(link);
    }
    let mut reg = PeerRegistry::new(epoch, authorized, 16);
    for l in &links {
        reg.register_authenticated(l).unwrap();
    }
    (peers, reg)
}

#[test]
fn duplicate_forged_old_epoch_flood_and_lying_inventory_handled_safely() {
    let (peers, reg) = make_cluster(1);
    let limits = ResourceLimits {
        max_peers: 8,
        max_concurrent_connections: 8,
        max_messages_per_second_per_peer: 2,
        max_dedup_entries: 16,
        max_frame_bytes: 300 * 1024,
    };
    let mut g = GossipEngine::new(peers[0].peer_id, 1, &limits, PropagationPolicy::default());
    g.add_neighbor(peers[1].peer_id);
    g.add_neighbor(peers[2].peer_id);

    let valid = SignedEnvelope::sign(&peers[1], 1, 1, 1000, NetworkMessageKind::Vote, b"v1".to_vec()).unwrap();
    let fwd = g.handle_inbound(peers[1].peer_id, valid.clone(), 0, 1000, &reg).unwrap();
    // Never echoes back to immediate sender peers[1].
    assert_eq!(fwd.targets, vec![peers[2].peer_id]);

    // 1. Duplicate message rejected.
    assert_eq!(
        g.handle_inbound(peers[1].peer_id, valid, 0, 1010, &reg),
        Err(NetworkError::DuplicateEnvelope)
    );

    // 2. Forged envelope relayed by authenticated peer -> rejected & sender penalized.
    let mut forged = SignedEnvelope::sign(&peers[2], 1, 10, 1020, NetworkMessageKind::Vote, b"bad".to_vec()).unwrap();
    forged.signature[0] ^= 0xFF;
    let score_before = g.scorer.score(&peers[2].peer_id);
    assert_eq!(
        g.handle_inbound(peers[2].peer_id, forged, 0, 1020, &reg),
        Err(NetworkError::InvalidSignature)
    );
    assert!(g.scorer.score(&peers[2].peer_id) < score_before);

    // 3. Old-epoch envelope -> rejected & sender penalized.
    let old_epoch = SignedEnvelope::sign(&peers[2], 0, 11, 1030, NetworkMessageKind::Vote, b"old".to_vec()).unwrap();
    assert!(matches!(
        g.handle_inbound(peers[2].peer_id, old_epoch, 0, 1030, &reg),
        Err(NetworkError::EpochMismatch { got: 0, expected: 1 })
    ));

    // 4. Rate-limit flood from peers[1] rejected (max 2/s, already sent 2 at 1000 & 1010).
    let extra = SignedEnvelope::sign(&peers[1], 1, 99, 1040, NetworkMessageKind::Vote, b"flood".to_vec()).unwrap();
    assert_eq!(
        g.handle_inbound(peers[1].peer_id, extra, 0, 1040, &reg),
        Err(NetworkError::RateLimitExceeded)
    );

    // 5. Lying inventory NEVER marks a message as verified or delivered.
    let fake_id = MessageId([0xEE; 32]);
    assert_eq!(
        missing_from_inventory(&[fake_id], g.sync_buffer.verified_set(), 10),
        vec![fake_id]
    );
    g.pending_inventory.track_want(peers[3].peer_id, fake_id);
    g.penalize_lying_inventory(peers[3].peer_id, &fake_id);
    assert!(!g.sync_buffer.has_verified(&fake_id));
    assert!(!g.pending_inventory.has_pending(&peers[3].peer_id, &fake_id));
    assert!(g.scorer.score(&peers[3].peer_id) < 0);

    // 6. Unauthenticated peer rejected before touching envelope/dedup.
    let rogue = PeerIdentity::from_seed([250u8; 32]);
    let rogue_env = SignedEnvelope::sign(&rogue, 1, 1, 1050, NetworkMessageKind::Vote, b"x".to_vec()).unwrap();
    assert_eq!(
        g.handle_inbound(rogue.peer_id, rogue_env, 0, 1050, &reg),
        Err(NetworkError::UnauthenticatedPeer)
    );
}

#[test]
fn bounded_queue_and_out_of_order_sync_buffer_enforce_caps() {
    let mut q = BoundedQueue::new(2);
    q.try_push(1).unwrap();
    q.try_push(2).unwrap();
    assert_eq!(q.try_push(3), Err(NetworkError::QueueFull(2)));
    assert_eq!(q.pop(), Some(1));
    q.try_push(3).unwrap();

    let p = PeerIdentity::from_seed([210u8; 32]);
    let e1 = SignedEnvelope::sign(&p, 0, 1, 1, NetworkMessageKind::Proposal, b"1".to_vec()).unwrap();
    let e2 = SignedEnvelope::sign(&p, 0, 2, 2, NetworkMessageKind::Proposal, b"2".to_vec()).unwrap();
    let id1 = MessageId::from_envelope(&e1).unwrap();
    let id2 = MessageId::from_envelope(&e2).unwrap();

    let mut sb = SyncBuffer::new(1);
    sb.buffer_out_of_order(id1, e1).unwrap();
    assert_eq!(
        sb.buffer_out_of_order(id2, e2),
        Err(NetworkError::QueueFull(1))
    );
    let drained = sb.drain_ready(&[id1]);
    assert_eq!(drained.len(), 1);
}
