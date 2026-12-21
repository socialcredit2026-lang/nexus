//! Adversarial envelope & replay-protection tests (`NEXUS v0.8`).

use networking::{
    DedupCache, NetworkError, NetworkMessageKind, PeerIdentity, SignedEnvelope, MAX_PAYLOAD_BYTES,
};

#[test]
fn signed_envelope_roundtrip_and_adversarial_rejections() {
    let p1 = PeerIdentity::from_seed([101u8; 32]);
    let p2 = PeerIdentity::from_seed([102u8; 32]);

    let env = SignedEnvelope::sign(
        &p1,
        0,
        1,
        1_797_786_000,
        NetworkMessageKind::Vote,
        b"vote-payload".to_vec(),
    )
    .unwrap();
    env.verify(0).unwrap();

    // 1. Epoch mismatch rejected.
    assert!(matches!(
        env.verify(1),
        Err(NetworkError::EpochMismatch { got: 0, expected: 1 })
    ));

    // 2. Spoofed sender_peer_id rejected.
    let mut spoofed = env.clone();
    spoofed.payload.sender_peer_id = p2.peer_id;
    assert_eq!(spoofed.verify(0), Err(NetworkError::PeerIdMismatch));

    // 3. Protocol version mismatch rejected.
    let mut bad_ver = env.clone();
    bad_ver.payload.protocol_version = 99;
    assert!(matches!(
        bad_ver.verify(0),
        Err(NetworkError::ProtocolVersionMismatch { got: 99, expected: 1 })
    ));

    // 4. Tampered payload rejected by payload_hash check.
    let mut tampered_payload = env.clone();
    tampered_payload.payload.payload_bytes[0] ^= 0x01;
    assert_eq!(
        tampered_payload.verify(0),
        Err(NetworkError::PayloadHashMismatch)
    );

    // 5. Tampered signature rejected.
    let mut bad_sig = env;
    bad_sig.signature[0] ^= 0xFF;
    assert_eq!(bad_sig.verify(0), Err(NetworkError::InvalidSignature));

    // 6. Oversized payload rejected before signing.
    let too_big = vec![0u8; MAX_PAYLOAD_BYTES + 1];
    assert!(matches!(
        SignedEnvelope::sign(&p1, 0, 2, 1_797_786_000, NetworkMessageKind::Proposal, too_big),
        Err(NetworkError::PayloadTooLarge { .. })
    ));
}

#[test]
fn dedup_cache_blocks_duplicate_digest_and_nonce_replay() {
    let p1 = PeerIdentity::from_seed([103u8; 32]);
    let p2 = PeerIdentity::from_seed([104u8; 32]);
    let mut cache = DedupCache::new(2);

    let e1 = SignedEnvelope::sign(&p1, 0, 1, 100, NetworkMessageKind::Vote, b"a".to_vec()).unwrap();
    let e1_same_nonce =
        SignedEnvelope::sign(&p1, 0, 1, 101, NetworkMessageKind::Vote, b"b".to_vec()).unwrap();
    let e2 = SignedEnvelope::sign(&p2, 0, 1, 100, NetworkMessageKind::Vote, b"a".to_vec()).unwrap();
    let e3 = SignedEnvelope::sign(&p1, 0, 2, 102, NetworkMessageKind::Vote, b"c".to_vec()).unwrap();

    cache.check_and_record(&e1).unwrap();
    assert_eq!(
        cache.check_and_record(&e1),
        Err(NetworkError::DuplicateEnvelope)
    );
    assert_eq!(
        cache.check_and_record(&e1_same_nonce),
        Err(NetworkError::DuplicateNonce)
    );

    // Same nonce from a DIFFERENT peer is allowed.
    cache.check_and_record(&e2).unwrap();
    assert_eq!(cache.len(), 2);

    // Bounded capacity evicts oldest entry without growing unbounded.
    cache.check_and_record(&e3).unwrap();
    assert_eq!(cache.len(), 2);
}
