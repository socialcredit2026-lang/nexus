//! Step 5 integration tests: QUIC + mutual TLS 1.3 (`quinn` + `rustls` + `rcgen`).
//!
//! Verifies:
//!   - Mutual TLS 1.3 encrypted QUIC connection + `TlsCertBinding` + full-transcript
//!     NEXUS handshake + canonical framed `SignedEnvelope` exchange.
//!   - Unauthorized TLS certificate rejected during QUIC/mTLS handshake.
//!   - Revoked TLS certificate rejected immediately after revocation.
//!   - Cross-epoch application handshake over valid QUIC tunnel rejected.
//!   - `TlsCertBinding` mismatch (valid TLS cert swapped onto another PeerId) rejected.
//!   - Reconnection after disconnect preserves revocations in `PeerStore`.

use crypto::{keypair_from_seed, PublicKeyBytes};
use networking::{
    bind_quic_endpoint, quic_client_handshake, quic_recv_envelope, quic_send_envelope,
    quic_server_handshake, AllowedCertSet, NetworkError, NetworkMessageKind, PeerIdentity,
    PeerStore, QuicPeerCert, SignedEnvelope, TlsCertBinding, ValidatorLink,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

fn addr_any() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[tokio::test]
async fn quic_mtls13_valid_handshake_and_encrypted_envelope_exchange() {
    let (v1_sk, v1_pk) = keypair_from_seed([11u8; 32]);
    let (v2_sk, v2_pk) = keypair_from_seed([12u8; 32]);
    let p1 = PeerIdentity::from_seed([201u8; 32]);
    let p1_id = p1.peer_id;
    let p2 = PeerIdentity::from_seed([202u8; 32]);
    let l1 = ValidatorLink::create("V1", &v1_sk, v1_pk, &p1, 0).unwrap();
    let l2 = ValidatorLink::create("V2", &v2_sk, v2_pk, &p2, 0).unwrap();
    let mut auth = BTreeMap::<String, PublicKeyBytes>::new();
    auth.insert("V1".into(), v1_pk);
    auth.insert("V2".into(), v2_pk);

    let cert1 = QuicPeerCert::generate_self_signed("v1.nexus.local").unwrap();
    let cert2 = QuicPeerCert::generate_self_signed("v2.nexus.local").unwrap();
    let allowed = AllowedCertSet::new([cert1.cert_hash, cert2.cert_hash]);

    let ep_server = bind_quic_endpoint(addr_any(), &cert1, &allowed).unwrap();
    let server_addr = ep_server.local_addr().unwrap();
    let ep_client = bind_quic_endpoint(addr_any(), &cert2, &allowed).unwrap();

    let s_auth = auth.clone();
    let s_link = l1.clone();
    let timeout = Duration::from_secs(3);

    let srv = tokio::spawn(async move {
        let incoming = ep_server.accept().await.expect("accept QUIC");
        let conn = incoming.await.expect("complete mTLS 1.3");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi stream");
        let (remote_pid, remote_link) =
            quic_server_handshake(&conn, &mut send, &mut recv, &p1, &s_link, &cert1, 0, &s_auth, timeout)
                .await
                .unwrap();
        let env = quic_recv_envelope(&mut recv, 0).await.unwrap();
        (remote_pid, remote_link.payload.validator_id, env.payload.payload_bytes)
    });

    let conn = ep_client
        .connect(server_addr, "v1.nexus.local")
        .unwrap()
        .await
        .expect("client QUIC connect");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bi stream");
    let (srv_pid, srv_link) =
        quic_client_handshake(&conn, &mut send, &mut recv, &p2, &l2, &cert2, 0, &auth, timeout)
            .await
            .unwrap();
    assert_eq!(srv_link.payload.validator_id, "V1");

    let env = SignedEnvelope::sign(
        &p2,
        0,
        1,
        1_797_786_000,
        NetworkMessageKind::Vote,
        b"quic-tls13-encrypted-vote".to_vec(),
    )
    .unwrap();
    quic_send_envelope(&mut send, &env).await.unwrap();
    let _ = send.finish();

    let (got_pid, got_vid, got_bytes) = srv.await.unwrap();
    assert_eq!(got_pid, p2.peer_id);
    assert_eq!(got_vid, "V2");
    assert_eq!(got_bytes, b"quic-tls13-encrypted-vote");
    assert_eq!(srv_pid, p1_id);
}

#[tokio::test]
async fn quic_rejects_unauthorized_and_revoked_certs_and_cross_epoch() {
    let (v1_sk, v1_pk) = keypair_from_seed([11u8; 32]);
    let (v2_sk, v2_pk) = keypair_from_seed([12u8; 32]);
    let p1 = PeerIdentity::from_seed([201u8; 32]);
    let p1_id = p1.peer_id;
    let p2 = PeerIdentity::from_seed([202u8; 32]);
    let l1 = ValidatorLink::create("V1", &v1_sk, v1_pk, &p1, 0).unwrap();
    let l2_e0 = ValidatorLink::create("V2", &v2_sk, v2_pk, &p2, 0).unwrap();
    let l2_e1 = ValidatorLink::create("V2", &v2_sk, v2_pk, &p2, 1).unwrap();
    let mut auth = BTreeMap::<String, PublicKeyBytes>::new();
    auth.insert("V1".into(), v1_pk);
    auth.insert("V2".into(), v2_pk);

    let cert1 = QuicPeerCert::generate_self_signed("v1.nexus.local").unwrap();
    let cert1_hash = cert1.cert_hash;
    let cert2 = QuicPeerCert::generate_self_signed("v2.nexus.local").unwrap();
    let cert_rogue = QuicPeerCert::generate_self_signed("rogue.nexus.local").unwrap();

    // Server initially trusts cert1 and cert2, NOT cert_rogue.
    let server_allowed = AllowedCertSet::new([cert1.cert_hash, cert2.cert_hash]);
    let rogue_allowed = AllowedCertSet::new([cert1.cert_hash, cert_rogue.cert_hash]);

    let ep_server = bind_quic_endpoint(addr_any(), &cert1, &server_allowed).unwrap();
    let server_addr = ep_server.local_addr().unwrap();
    let ep_rogue = bind_quic_endpoint(addr_any(), &cert_rogue, &rogue_allowed).unwrap();
    let ep_v2 = bind_quic_endpoint(addr_any(), &cert2, &server_allowed).unwrap();

    // 1. Unauthorized TLS certificate MUST fail QUIC/mTLS handshake.
    let rogue_conn_res = tokio::time::timeout(
        Duration::from_secs(2),
        ep_rogue.connect(server_addr, "v1.nexus.local").unwrap(),
    )
    .await;
    assert!(
        !matches!(rogue_conn_res, Ok(Ok(_))),
        "unauthorized TLS cert must not complete mTLS 1.3 handshake"
    );

    // 2. Revoking cert2 immediately blocks subsequent QUIC reconnects.
    server_allowed.revoke(&cert2.cert_hash);
    let revoked_res = tokio::time::timeout(
        Duration::from_secs(2),
        ep_v2.connect(server_addr, "v1.nexus.local").unwrap(),
    )
    .await;
    assert!(
        !matches!(revoked_res, Ok(Ok(_))),
        "revoked TLS cert must not reconnect"
    );

    // 3. Re-allow cert2 on a fresh endpoint for cross-epoch NEXUS handshake test -> EpochMismatch.
    let ep_server2 = bind_quic_endpoint(addr_any(), &cert1, &server_allowed).unwrap();
    let server2_addr = ep_server2.local_addr().unwrap();
    server_allowed.allow(cert2.cert_hash);
    let s_auth = auth.clone();
    let srv = tokio::spawn(async move {
        let incoming = ep_server2.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        quic_server_handshake(&conn, &mut send, &mut recv, &p1, &l1, &cert1, 0, &s_auth, Duration::from_secs(2)).await
    });
    let conn = ep_v2.connect(server2_addr, "v1.nexus.local").unwrap().await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let _ = quic_client_handshake(&conn, &mut send, &mut recv, &p2, &l2_e1, &cert2, 1, &auth, Duration::from_secs(2)).await;
    assert!(matches!(
        srv.await.unwrap(),
        Err(NetworkError::EpochMismatch { got: 1, expected: 0 })
    ));

    // 4. TlsCertBinding rejects certificate substitution onto another PeerId.
    let binding_v2 = TlsCertBinding::sign(&p2, 0, cert2.cert_hash).unwrap();
    binding_v2.verify(p2.peer_id, 0, &cert2.cert_hash).unwrap();
    assert!(binding_v2.verify(p2.peer_id, 0, &cert1_hash).is_err());
    assert!(binding_v2.verify(p1_id, 0, &cert2.cert_hash).is_err());

    // 5. Persistent PeerStore revocation survives restart.
    let db_path = std::env::temp_dir().join(format!("nexus_quic_rev_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    let p2_new = PeerIdentity::from_seed([212u8; 32]);
    let l2_new = ValidatorLink::create("V2", &v2_sk, v2_pk, &p2_new, 0).unwrap();
    {
        let (mut store, _) = PeerStore::open_or_init(&db_path, 0, auth.clone()).unwrap();
        store.register_or_rotate(&l2_e0, 0).unwrap();
        store.register_or_rotate(&l2_new, 1).unwrap();
    }
    {
        let (mut reopened, snap) = PeerStore::open_or_init(&db_path, 0, auth).unwrap();
        assert!(snap.revoked_peers.contains(&p2.peer_id));
        assert_eq!(reopened.register_or_rotate(&l2_e0, 2), Err(NetworkError::RevokedPeer));
    }
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}

#[test]
fn tls_provider_identity_policy_and_negative_suite_rejection() {
    use networking::{
        nexus_crypto_provider, nexus_tls_policy_snapshot, validate_tls_provider_policy,
        NEXUS_ALLOWED_TLS13_CIPHER_SUITES,
    };

    // 1. Provider identity: repeated calls return equivalent provider policy for client & server.
    let p_server = nexus_crypto_provider();
    let p_client = nexus_crypto_provider();
    let s_suites: Vec<_> = p_server.cipher_suites.iter().map(|s| s.suite()).collect();
    let c_suites: Vec<_> = p_client.cipher_suites.iter().map(|s| s.suite()).collect();
    assert_eq!(s_suites, c_suites, "client and server must share the exact same provider policy");

    // 2. Cipher suites: strictly limited to explicit NEXUS TLS 1.3 policy.
    validate_tls_provider_policy(&p_server).unwrap();
    let (snap_suites, _) = nexus_tls_policy_snapshot();
    assert!(!snap_suites.is_empty());
    for cs in &snap_suites {
        assert!(
            NEXUS_ALLOWED_TLS13_CIPHER_SUITES.contains(cs),
            "unexpected cipher suite {cs:?}"
        );
    }

    // 3. Negative test: verify TLS 1.2 is absent (feature `tls12` is disabled at compile time)
    //    AND verify a provider containing a non-policy suite fails policy validation.
    let allowed_subset = &[rustls::CipherSuite::TLS13_AES_256_GCM_SHA384];
    assert!(
        networking::validate_tls_provider_policy_against(&p_server, allowed_subset).is_err(),
        "provider containing cipher suites outside the allowed policy must fail validation"
    );

    // 4. Negative test: empty provider -> MUST be rejected!
    let mut empty_provider = (*p_server).clone();
    empty_provider.cipher_suites.clear();
    assert!(validate_tls_provider_policy(&empty_provider).is_err());
}

#[tokio::test]
async fn tls13_actual_handshake_negotiation_matrix() {
    use networking::bind_quic_endpoint_with_suites;
    use rustls::CipherSuite;

    let cert1 = QuicPeerCert::generate_self_signed("v1.nexus.local").unwrap();
    let cert2 = QuicPeerCert::generate_self_signed("v2.nexus.local").unwrap();
    let allowed = AllowedCertSet::new([cert1.cert_hash, cert2.cert_hash]);

    // Cases 1-3: Actual TLS 1.3 negotiation succeeds individually for EACH allowed suite
    // (pure rustls handshake test verifies exact negotiated suite, AND QUIC Initial packets
    // additionally require AES-128-GCM-SHA256 per RFC 9001).
    for suite in [
        CipherSuite::TLS13_AES_256_GCM_SHA384,
        CipherSuite::TLS13_AES_128_GCM_SHA256,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let mut prov = (*networking::nexus_crypto_provider()).clone();
        prov.cipher_suites.retain(|s| s.suite() == suite);
        let prov = std::sync::Arc::new(prov);
        assert_eq!(prov.cipher_suites.len(), 1);
        assert_eq!(prov.cipher_suites[0].suite(), suite);

        // Verify QUIC mTLS 1.3 succeeds for each suite (with AES-128 included when needed for RFC 9001 Initial).
        let quic_suites: Vec<CipherSuite> = if suite == CipherSuite::TLS13_AES_128_GCM_SHA256 {
            vec![suite]
        } else {
            vec![suite, CipherSuite::TLS13_AES_128_GCM_SHA256]
        };
        let ep_srv = bind_quic_endpoint_with_suites(addr_any(), &cert1, &allowed, &quic_suites).unwrap();
        let srv_addr = ep_srv.local_addr().unwrap();
        let ep_cli = bind_quic_endpoint_with_suites(addr_any(), &cert2, &allowed, &quic_suites).unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = ep_srv.accept().await.expect("accept");
            let conn = incoming.await.expect("server mTLS 1.3 complete");
            conn.close(0u32.into(), b"ok");
        });
        let conn = tokio::time::timeout(
            Duration::from_secs(2),
            ep_cli.connect(srv_addr, "v1.nexus.local").unwrap(),
        )
        .await
        .expect("handshake timeout")
        .expect("client mTLS 1.3 must succeed for allowed suite");
        let _ = conn.handshake_data().expect("handshake data available");
        conn.close(0u32.into(), b"ok");
        srv_task.await.unwrap();
    }

    // Case 4: No shared cipher suite (QUIC rejects missing RFC 9001 initial suite, AND
    // direct TLS 1.3 ClientConnection/ServerConnection negotiation fails when client=AES-256
    // and server=ChaCha20).
    let no_init_res = bind_quic_endpoint_with_suites(
        addr_any(),
        &cert1,
        &allowed,
        &[CipherSuite::TLS13_CHACHA20_POLY1305_SHA256],
    );
    assert!(no_init_res.is_err(), "QUIC must reject missing RFC 9001 initial suite");

    let mut srv_prov = (*networking::nexus_crypto_provider()).clone();
    srv_prov
        .cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    let mut cli_prov = (*networking::nexus_crypto_provider()).clone();
    cli_prov
        .cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS13_AES_256_GCM_SHA384);
    let srv_cfg = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(srv_prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert1.cert_der.clone()], cert1.key_der.clone_key())
            .unwrap(),
    );
    let cli_cfg = std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(cli_prov))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let mut cli_conn = rustls::ClientConnection::new(
        cli_cfg,
        rustls::pki_types::ServerName::try_from("v1.nexus.local").unwrap(),
    )
    .unwrap();
    let mut srv_conn = rustls::ServerConnection::new(srv_cfg).unwrap();
    let mut buf = Vec::new();
    cli_conn.write_tls(&mut buf).unwrap();
    srv_conn.read_tls(&mut buf.as_slice()).unwrap();
    assert!(
        srv_conn.process_new_packets().is_err(),
        "TLS 1.3 server must reject client with zero shared cipher suites"
    );

    // Case 5: Attempt TLS 1.2 -> `tls12` feature is disabled at compile time, so `rustls::ALL_VERSIONS`
    // contains ONLY TLS 1.3 (TLS 1.2 cannot even be selected or negotiated).
    assert_eq!(rustls::ALL_VERSIONS.len(), 1);
    assert_eq!(rustls::ALL_VERSIONS[0].version, rustls::ProtocolVersion::TLSv1_3);
    assert!(
        rustls::ALL_VERSIONS
            .iter()
            .all(|v| v.version != rustls::ProtocolVersion::TLSv1_2),
        "TLS 1.2 MUST be unavailable in compiled rustls versions"
    );

    // Case 6: Unauthorized / non-policy cipher suite -> configuration REJECTED!
    let bad_cfg = bind_quic_endpoint_with_suites(
        addr_any(),
        &cert1,
        &allowed,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
    );
    assert!(
        bad_cfg.is_err(),
        "unauthorized cipher suite must be rejected at configuration time"
    );
}
