//! Milestone 2 integration tests: mutual authentication, revocation, limits,
//! reconnection backoff, and a 4-peer direct mesh without any central coordinator.

use crypto::{keypair_from_seed, PublicKeyBytes};
use networking::{
    client_handshake, recv_envelope, send_envelope, server_handshake, BackoffPolicy,
    ConnectionBudget, NetworkError, NetworkMessageKind, PeerIdentity, PeerRateLimiter,
    PeerRegistry, PeerState, SignedEnvelope, ValidatorLink, MAX_FRAME_BYTES,
};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

struct PeerBundle {
    link: ValidatorLink,
}

fn setup_validators(epoch: u64, val_seeds: &[u8], peer_seeds: &[u8]) -> (Vec<PeerBundle>, BTreeMap<String, PublicKeyBytes>) {
    let mut authorized = BTreeMap::new();
    let mut bundles = Vec::new();
    for (i, (&vs, &ps)) in val_seeds.iter().zip(peer_seeds.iter()).enumerate() {
        let id = format!("V{}", i + 1);
        let (vsk, vpk) = keypair_from_seed([vs; 32]);
        let peer = PeerIdentity::from_seed([ps; 32]);
        let link = ValidatorLink::create(id.clone(), &vsk, vpk, &peer, epoch).unwrap();
        authorized.insert(id, vpk);
        bundles.push(PeerBundle { link });
    }
    (bundles, authorized)
}

#[tokio::test]
async fn authenticated_handshake_envelope_exchange_and_4_peer_mesh() {
    let (bundles, authorized) = setup_validators(0, &[11, 12, 13, 14], &[201, 202, 203, 204]);
    let timeout = Duration::from_secs(2);

    // 4 independent listeners (no central coordinator).
    let mut listeners = Vec::new();
    let mut addrs = Vec::new();
    for _ in 0..4 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        addrs.push(l.local_addr().unwrap());
        listeners.push(l);
    }

    // Spawn 4 peer servers each accepting 1 direct connection and verifying mutual auth + envelope.
    let mut server_tasks = Vec::new();
    for (idx, listener) in listeners.into_iter().enumerate() {
        let p = PeerIdentity::from_seed([201 + idx as u8; 32]);
        let link = bundles[idx].link.clone();
        let auth = authorized.clone();
        server_tasks.push(tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (remote_id, remote_link) = server_handshake(
                &mut stream,
                &p,
                &link,
                0,
                [0xAA + idx as u8; 32],
                &auth,
                timeout,
            )
            .await
            .unwrap();
            let env = recv_envelope(&mut stream, 0).await.unwrap();
            assert_eq!(env.payload.sender_peer_id, remote_id);
            (remote_id, remote_link.payload.validator_id, env.payload.payload_bytes)
        }));
    }

    // Ring topology: V0 -> V1 -> V2 -> V3 -> V0 (all concurrent, direct peer-to-peer).
    let mut client_tasks = Vec::new();
    for idx in 0..4usize {
        let target = addrs[(idx + 1) % 4];
        let p = PeerIdentity::from_seed([201 + idx as u8; 32]);
        let link = bundles[idx].link.clone();
        let auth = authorized.clone();
        let msg = format!("vote-from-V{}", idx + 1).into_bytes();
        client_tasks.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(target).await.unwrap();
            let (_server_pid, _server_link) = client_handshake(
                &mut stream,
                &p,
                &link,
                0,
                [0x50 + idx as u8; 32],
                &auth,
                timeout,
            )
            .await
            .unwrap();
            let env = SignedEnvelope::sign(
                &p,
                0,
                (idx + 1) as u64,
                1_797_786_000,
                NetworkMessageKind::Vote,
                msg,
            )
            .unwrap();
            send_envelope(&mut stream, &env).await.unwrap();
        }));
    }

    for ct in client_tasks {
        ct.await.unwrap();
    }
    for (idx, st) in server_tasks.into_iter().enumerate() {
        let (_pid, from_vid, payload) = st.await.unwrap();
        let expected_sender = (idx + 3) % 4 + 1;
        assert_eq!(from_vid, format!("V{expected_sender}"));
        assert_eq!(payload, format!("vote-from-V{expected_sender}").into_bytes());
    }
}

#[tokio::test]
async fn handshake_rejects_unauthorized_peer_cross_epoch_and_oversized_frame() {
    let (bundles, authorized) = setup_validators(0, &[11, 12, 13, 14], &[201, 202, 203, 204]);
    let timeout = Duration::from_secs(2);

    // 1. Unknown / unauthorized peer rejected.
    let (rogue_sk, rogue_pk) = keypair_from_seed([99u8; 32]);
    let rogue_peer = PeerIdentity::from_seed([250u8; 32]);
    let rogue_link = ValidatorLink::create("ROGUE", &rogue_sk, rogue_pk, &rogue_peer, 0).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s_auth = authorized.clone();
    let s_link = bundles[0].link.clone();
    let srv = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let s_peer = PeerIdentity::from_seed([201u8; 32]);
        server_handshake(&mut stream, &s_peer, &s_link, 0, [0x01; 32], &s_auth, timeout).await
    });
    let mut cli_stream = TcpStream::connect(addr).await.unwrap();
    let _ = client_handshake(&mut cli_stream, &rogue_peer, &rogue_link, 0, [0x02; 32], &authorized, timeout).await;
    assert_eq!(srv.await.unwrap(), Err(NetworkError::UnauthorizedValidator));

    // 2. Cross-epoch handshake rejected (epoch 1 vs expected 0).
    let (v2_sk, v2_pk) = keypair_from_seed([12u8; 32]);
    let v2_peer = PeerIdentity::from_seed([202u8; 32]);
    let v2_link_e1 = ValidatorLink::create("V2", &v2_sk, v2_pk, &v2_peer, 1).unwrap();

    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let s_auth2 = authorized.clone();
    let s_link2 = bundles[0].link.clone();
    let srv2 = tokio::spawn(async move {
        let (mut stream, _) = listener2.accept().await.unwrap();
        let s_peer = PeerIdentity::from_seed([201u8; 32]);
        server_handshake(&mut stream, &s_peer, &s_link2, 0, [0x03; 32], &s_auth2, timeout).await
    });
    let mut cli_stream2 = TcpStream::connect(addr2).await.unwrap();
    let _ = client_handshake(&mut cli_stream2, &v2_peer, &v2_link_e1, 1, [0x04; 32], &authorized, timeout).await;
    assert!(matches!(
        srv2.await.unwrap(),
        Err(NetworkError::EpochMismatch { got: 1, expected: 0 })
    ));

    // 3. Oversized frame rejected on wire.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv3 = tokio::spawn(async move {
        let (mut stream, _) = listener3.accept().await.unwrap();
        recv_envelope(&mut stream, 0).await
    });
    let mut cli_stream3 = TcpStream::connect(addr3).await.unwrap();
    let huge_hdr = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
    cli_stream3.write_all(&huge_hdr).await.unwrap();
    assert!(matches!(
        srv3.await.unwrap(),
        Err(NetworkError::FrameTooLarge { .. })
    ));
}

#[test]
fn peer_registry_revocation_rate_limits_and_backoff() {
    let (v1_sk, v1_pk) = keypair_from_seed([11u8; 32]);
    let old_peer = PeerIdentity::from_seed([201u8; 32]);
    let new_peer = PeerIdentity::from_seed([211u8; 32]);
    let old_link = ValidatorLink::create("V1", &v1_sk, v1_pk, &old_peer, 0).unwrap();
    let new_link = ValidatorLink::create("V1", &v1_sk, v1_pk, &new_peer, 0).unwrap();

    let mut authorized = BTreeMap::new();
    authorized.insert("V1".to_string(), v1_pk);
    let mut registry = PeerRegistry::new(0, authorized, 4);

    registry.register_authenticated(&old_link).unwrap();
    assert!(registry.is_authenticated(&old_peer.peer_id));

    // Rotating V1's transport key revokes old_peer permanently.
    registry.register_authenticated(&new_link).unwrap();
    assert!(!registry.is_authenticated(&old_peer.peer_id));
    assert_eq!(registry.state_of(&old_peer.peer_id), Some(PeerState::Revoked));
    assert!(registry.is_authenticated(&new_peer.peer_id));

    // Reusing the revoked old ValidatorLink MUST fail.
    assert_eq!(
        registry.register_authenticated(&old_link),
        Err(NetworkError::RevokedPeer)
    );

    // Rate limiter blocks excess messages per second.
    let mut rl = PeerRateLimiter::new(2, 4);
    rl.check_and_record(new_peer.peer_id, 1000).unwrap();
    rl.check_and_record(new_peer.peer_id, 1100).unwrap();
    assert_eq!(
        rl.check_and_record(new_peer.peer_id, 1200),
        Err(NetworkError::RateLimitExceeded)
    );
    // After 1s window slides, messages are permitted again.
    rl.check_and_record(new_peer.peer_id, 2200).unwrap();

    // Connection budget enforces concurrency cap.
    let mut budget = ConnectionBudget::new(2);
    budget.try_acquire().unwrap();
    budget.try_acquire().unwrap();
    assert_eq!(budget.try_acquire(), Err(NetworkError::MaxConnectionsReached(2)));
    budget.release();
    budget.try_acquire().unwrap();

    // Exponential backoff policy capped at max_ms.
    let bo = BackoffPolicy {
        initial_ms: 50,
        max_ms: 200,
        multiplier: 2,
    };
    assert_eq!(bo.delay_ms(0), 50);
    assert_eq!(bo.delay_ms(1), 100);
    assert_eq!(bo.delay_ms(2), 200);
    assert_eq!(bo.delay_ms(5), 200);
}
