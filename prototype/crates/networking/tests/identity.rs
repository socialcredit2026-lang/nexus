//! Peer identity & rotatable `ValidatorLink` verification tests (`NEXUS v0.8`).

use crypto::keypair_from_seed;
use networking::{NetworkError, PeerId, PeerIdentity, ValidatorLink};

#[test]
fn peer_id_is_deterministic_and_distinct_per_key() {
    let p1a = PeerIdentity::from_seed([1u8; 32]);
    let p1b = PeerIdentity::from_seed([1u8; 32]);
    let p2 = PeerIdentity::from_seed([2u8; 32]);

    assert_eq!(p1a.peer_id, p1b.peer_id);
    assert_eq!(PeerId::from_public_key(&p1a.public_key), p1a.peer_id);
    assert_ne!(p1a.peer_id, p2.peer_id);
}

#[test]
fn validator_link_allows_transport_key_rotation_and_rejects_tampering() {
    let (val_sk, val_pk) = keypair_from_seed([11u8; 32]);
    let transport_old = PeerIdentity::from_seed([201u8; 32]);
    let transport_new = PeerIdentity::from_seed([202u8; 32]);

    let link_e0 = ValidatorLink::create("V1", &val_sk, val_pk, &transport_old, 0).unwrap();
    link_e0.verify(0).unwrap();

    // Rotate transport key for epoch 1 WITHOUT changing consensus validator identity.
    let link_e1 = ValidatorLink::create("V1", &val_sk, val_pk, &transport_new, 1).unwrap();
    link_e1.verify(1).unwrap();
    assert_eq!(link_e0.payload.validator_public_key, link_e1.payload.validator_public_key);
    assert_ne!(link_e0.payload.peer_id, link_e1.payload.peer_id);

    // Epoch mismatch rejected.
    assert!(matches!(
        link_e0.verify(1),
        Err(NetworkError::EpochMismatch { got: 0, expected: 1 })
    ));

    // Tampered peer_id rejected.
    let mut bad_peer_id = link_e0.clone();
    bad_peer_id.payload.peer_id.0[0] ^= 0xFF;
    assert_eq!(bad_peer_id.verify(0), Err(NetworkError::PeerIdMismatch));

    // Tampered validator signature rejected.
    let mut bad_val_sig = link_e0.clone();
    bad_val_sig.validator_signature[0] ^= 0xFF;
    assert_eq!(
        bad_val_sig.verify(0),
        Err(NetworkError::InvalidValidatorLink)
    );

    // Tampered peer signature rejected.
    let mut bad_peer_sig = link_e0;
    bad_peer_sig.peer_signature[0] ^= 0xFF;
    assert_eq!(
        bad_peer_sig.verify(0),
        Err(NetworkError::InvalidValidatorLink)
    );
}
