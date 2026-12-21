//! Topological propagation & partition recovery tests (`NEXUS v0.8` Milestone 3):
//!   1. Ring topology: indirect propagation (sender & receiver not directly linked).
//!   2. Partial mesh: propagation succeeds around an offline peer via alternate path.
//!   3. Isolated peer + reconnect: partition halts finality (< quorum 3), then V4
//!      reconnects and syncs missing `MessageId`s via inventory hints.

use crypto::{keypair_from_seed, PublicKeyBytes};
use networking::{
    missing_from_inventory, GossipEngine, MessageId, NetworkMessageKind, PeerIdentity,
    PeerRegistry, PropagationPolicy, ResourceLimits, SignedEnvelope, ValidatorLink,
};
use std::collections::{BTreeMap, VecDeque};

fn setup_nodes(epoch: u64) -> (Vec<PeerIdentity>, PeerRegistry, Vec<GossipEngine>) {
    let mut auth = BTreeMap::<String, PublicKeyBytes>::new();
    let mut peers = Vec::new();
    let mut links = Vec::new();
    for i in 0..4u8 {
        let id = format!("V{}", i + 1);
        let (vsk, vpk) = keypair_from_seed([11 + i; 32]);
        let peer = PeerIdentity::from_seed([201 + i; 32]);
        let link = ValidatorLink::create(id.clone(), &vsk, vpk, &peer, epoch).unwrap();
        auth.insert(id, vpk);
        peers.push(peer);
        links.push(link);
    }
    let mut reg = PeerRegistry::new(epoch, auth, 16);
    for l in &links {
        reg.register_authenticated(l).unwrap();
    }
    let limits = ResourceLimits::default();
    let engines = peers
        .iter()
        .map(|p| GossipEngine::new(p.peer_id, epoch, &limits, PropagationPolicy::default()))
        .collect();
    (peers, reg, engines)
}

fn propagate(
    origin_idx: usize,
    env: SignedEnvelope,
    peers: &[PeerIdentity],
    reg: &PeerRegistry,
    engines: &mut [GossipEngine],
    offline: &[bool; 4],
) -> Vec<bool> {
    let mut delivered = vec![false; 4];
    delivered[origin_idx] = true;
    let msg_id = MessageId::from_envelope(&env).unwrap();
    engines[origin_idx].sync_buffer.mark_verified(msg_id);

    let mut queue: VecDeque<(usize, usize, u8, SignedEnvelope)> = VecDeque::new();
    let targets: Vec<_> = engines[origin_idx].neighbors.iter().copied().collect();
    for t in targets {
        if let Some(ti) = peers.iter().position(|p| p.peer_id == t) {
            queue.push_back((origin_idx, ti, 0, env.clone()));
        }
    }

    while let Some((from_i, to_i, hop, e)) = queue.pop_front() {
        if offline[to_i] || offline[from_i] {
            continue;
        }
        if let Ok(fwd) = engines[to_i].handle_inbound(peers[from_i].peer_id, e, hop, 1000, reg) {
            delivered[to_i] = true;
            for next_pid in fwd.targets {
                if let Some(ni) = peers.iter().position(|p| p.peer_id == next_pid) {
                    queue.push_back((to_i, ni, fwd.hop_count, fwd.envelope.clone()));
                }
            }
        }
    }
    delivered
}

#[test]
fn topology_1_ring_indirect_propagation() {
    let (peers, reg, mut engines) = setup_nodes(0);
    // Ring: 0 - 1 - 2 - 3 - 0 (node 0 and node 2 are NOT directly connected).
    for i in 0..4 {
        let left = (i + 3) % 4;
        let right = (i + 1) % 4;
        engines[i].add_neighbor(peers[left].peer_id);
        engines[i].add_neighbor(peers[right].peer_id);
    }
    let env = SignedEnvelope::sign(&peers[0], 0, 1, 1000, NetworkMessageKind::Proposal, b"ring".to_vec()).unwrap();
    let delivered = propagate(0, env, &peers, &reg, &mut engines, &[false; 4]);
    assert_eq!(delivered, vec![true, true, true, true]);
}

#[test]
fn topology_2_partial_mesh_routes_around_offline_node() {
    let (peers, reg, mut engines) = setup_nodes(0);
    // Partial mesh with diagonal 0-2 so node 3 is reachable even if node 1 goes offline.
    for (a, b) in [(0, 1), (1, 2), (2, 3), (3, 0), (0, 2)] {
        engines[a].add_neighbor(peers[b].peer_id);
        engines[b].add_neighbor(peers[a].peer_id);
    }
    let env = SignedEnvelope::sign(&peers[0], 0, 1, 1000, NetworkMessageKind::Vote, b"mesh".to_vec()).unwrap();
    let delivered = propagate(0, env, &peers, &reg, &mut engines, &[false, true, false, false]);
    assert_eq!(delivered, vec![true, false, true, true]);
    // 3/4 online can still reach BFT quorum.
    assert!(delivered.iter().filter(|&&d| d).count() >= 3);
}

#[test]
fn topology_3_isolated_peer_reconnect_syncs_missing_inventory() {
    let (peers, reg, mut engines) = setup_nodes(0);
    for a in 0..4 {
        for b in 0..4 {
            if a != b {
                engines[a].add_neighbor(peers[b].peer_id);
            }
        }
    }

    // V4 is isolated while V1 broadcasts a vote.
    let env = SignedEnvelope::sign(&peers[0], 0, 1, 1000, NetworkMessageKind::Vote, b"sync".to_vec()).unwrap();
    let msg_id = MessageId::from_envelope(&env).unwrap();
    let delivered = propagate(0, env.clone(), &peers, &reg, &mut engines, &[false, false, false, true]);
    assert_eq!(delivered, vec![true, true, true, false]);
    assert!(!engines[3].sync_buffer.has_verified(&msg_id));

    // V4 reconnects, sees Have([msg_id]) from V1, requests it, and verifies full envelope.
    let missing = missing_from_inventory(&[msg_id], engines[3].sync_buffer.verified_set(), 10);
    assert_eq!(missing, vec![msg_id]);
    engines[3].pending_inventory.track_want(peers[0].peer_id, msg_id);
    let _fwd = engines[3]
        .handle_inbound(peers[0].peer_id, env, 0, 1100, &reg)
        .unwrap();
    assert!(engines[3].sync_buffer.has_verified(&msg_id));
    assert!(!engines[3].pending_inventory.has_pending(&peers[0].peer_id, &msg_id));
}
