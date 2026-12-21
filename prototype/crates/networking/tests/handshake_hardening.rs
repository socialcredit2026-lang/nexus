//! Step 4 adversarial verification:
//!   - OS CSPRNG challenge uniqueness & same-session reuse rejection
//!   - Full-transcript signature verification & tampering rejection
//!   - Client/server role-swap rejection
//!   - Persistent `PeerStore` revocation survival across restart
//!   - Corrupted peer DB / tampered `state_hash` fails closed
//!   - Concurrent rotations rejected by optimistic CAS (`VersionConflict`)
//!   - Prior-epoch handshake rejected (`EpochMismatch`)

use crypto::keypair_from_seed;
use networking::{
    generate_challenge_nonce, HandshakeAuth, HandshakeHello, HandshakeRole, HandshakeTranscript,
    NetworkError, PeerIdentity, PeerStore, ValidatorLink, DEFAULT_NEGOTIATED_PARAMS,
};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn temp_store(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("nexus_peer_store_{name}_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_file(format!("{}-wal", p.display()));
    let _ = std::fs::remove_file(format!("{}-shm", p.display()));
    p
}

fn cleanup_store(p: &PathBuf) {
    let _ = std::fs::remove_file(p);
    let _ = std::fs::remove_file(format!("{}-wal", p.display()));
    let _ = std::fs::remove_file(format!("{}-shm", p.display()));
}

#[test]
fn csprng_nonces_transcript_tampering_role_swap_and_epoch_checks() {
    let n1 = generate_challenge_nonce().unwrap();
    let n2 = generate_challenge_nonce().unwrap();
    assert_ne!(n1, n2, "OS CSPRNG nonces must be distinct");

    let (v1_sk, v1_pk) = keypair_from_seed([11u8; 32]);
    let (v2_sk, v2_pk) = keypair_from_seed([12u8; 32]);
    let p1 = PeerIdentity::from_seed([201u8; 32]);
    let p2 = PeerIdentity::from_seed([202u8; 32]);
    let l1 = ValidatorLink::create("V1", &v1_sk, v1_pk, &p1, 1).unwrap();
    let l2 = ValidatorLink::create("V2", &v2_sk, v2_pk, &p2, 1).unwrap();

    let mut auth = BTreeMap::new();
    auth.insert("V1".to_string(), v1_pk);
    auth.insert("V2".to_string(), v2_pk);

    let c_hello = HandshakeHello::new(&p1, l1.clone(), 1, n1);
    let s_hello = HandshakeHello::new(&p2, l2, 1, n2);

    // 1. Reused challenge across directions MUST fail with ChallengeReused.
    assert_eq!(
        HandshakeTranscript::build(1, &c_hello, &HandshakeHello::new(&p2, c_hello.validator_link.clone(), 1, n1), DEFAULT_NEGOTIATED_PARAMS, HandshakeRole::Client),
        Err(NetworkError::ChallengeReused)
    );

    // Valid client transcript signature passes.
    let c_tx = HandshakeTranscript::build(1, &c_hello, &s_hello, DEFAULT_NEGOTIATED_PARAMS, HandshakeRole::Client).unwrap();
    let c_auth = HandshakeAuth::sign_transcript(&p1, l1, &c_tx, n2).unwrap();
    c_auth.verify_transcript(&c_tx, 1, &n2, &auth).unwrap();

    // 2. Altered transcript (e.g. negotiated params modified) MUST fail signature check.
    let mut bad_tx = c_tx.clone();
    bad_tx.negotiated_params = "downgraded".into();
    assert_eq!(
        c_auth.verify_transcript(&bad_tx, 1, &n2, &auth),
        Err(NetworkError::InvalidSignature)
    );

    // 3. Swapped client/server role MUST fail with RoleMismatch.
    let server_role_tx = HandshakeTranscript::build(1, &c_hello, &s_hello, DEFAULT_NEGOTIATED_PARAMS, HandshakeRole::Server).unwrap();
    assert_eq!(
        c_auth.verify_transcript(&server_role_tx, 1, &n2, &auth),
        Err(NetworkError::RoleMismatch)
    );

    // 4. Prior epoch handshake MUST fail with EpochMismatch.
    assert!(matches!(
        c_auth.verify_transcript(&c_tx, 2, &n2, &auth),
        Err(NetworkError::EpochMismatch { got: 1, expected: 2 })
    ));
}

#[test]
fn peer_store_persists_revocation_rejects_concurrency_and_detects_corruption() {
    let path = temp_store("revocation");
    let (v1_sk, v1_pk) = keypair_from_seed([11u8; 32]);
    let p_old = PeerIdentity::from_seed([201u8; 32]);
    let p_new = PeerIdentity::from_seed([211u8; 32]);
    let p_alt = PeerIdentity::from_seed([221u8; 32]);
    let l_old = ValidatorLink::create("V1", &v1_sk, v1_pk, &p_old, 0).unwrap();
    let l_new = ValidatorLink::create("V1", &v1_sk, v1_pk, &p_new, 0).unwrap();
    let l_alt = ValidatorLink::create("V1", &v1_sk, v1_pk, &p_alt, 0).unwrap();

    let mut auth = BTreeMap::new();
    auth.insert("V1".to_string(), v1_pk);

    {
        let (mut store, snap0) = PeerStore::open_or_init(&path, 0, auth.clone()).unwrap();
        assert_eq!(snap0.config_version, 0);
        let snap1 = store.register_or_rotate(&l_old, 0).unwrap();
        assert_eq!(snap1.config_version, 1);

        // Two concurrent rotations both expecting version 1: only ONE succeeds.
        let r_a = store.register_or_rotate(&l_new, 1);
        let r_b = store.register_or_rotate(&l_alt, 1);
        assert!(r_a.is_ok());
        assert_eq!(
            r_b,
            Err(NetworkError::VersionConflict {
                expected: 1,
                actual: 2
            })
        );
    }

    // Reopen after restart: old peer MUST remain permanently revoked!
    {
        let (mut reopened, snap) = PeerStore::open_or_init(&path, 0, auth.clone()).unwrap();
        assert_eq!(snap.config_version, 2);
        assert!(snap.revoked_peers.contains(&p_old.peer_id));
        assert_eq!(snap.active_peers.get("V1"), Some(&p_new.peer_id));
        assert_eq!(
            reopened.register_or_rotate(&l_old, 2),
            Err(NetworkError::RevokedPeer)
        );
    }

    // Corrupt snapshot directly on SQLite without updating state_hash -> MUST fail closed on reopen!
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE peer_store_state SET snapshot_json = REPLACE(snapshot_json, '\"config_version\":2', '\"config_version\":99') WHERE id = 1",
            [],
        )
        .unwrap();
    }
    let corrupted_open = PeerStore::open_or_init(&path, 0, auth);
    assert!(matches!(
        corrupted_open,
        Err(NetworkError::StoreCorrupted(_))
    ));

    cleanup_store(&path);
}
