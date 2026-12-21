//! Canonical length-prefixed framing tests (`NEXUS v0.8`).

use networking::{
    decode_frame, encode_frame, NetworkError, NetworkMessageKind, PeerIdentity, SignedEnvelope,
    FRAME_HEADER_LEN, MAX_FRAME_BYTES,
};

#[test]
fn canonical_frame_roundtrip_and_boundary_rejections() {
    let p1 = PeerIdentity::from_seed([105u8; 32]);
    let env = SignedEnvelope::sign(
        &p1,
        0,
        42,
        1_797_786_000,
        NetworkMessageKind::QuorumCertificate,
        b"qc-bytes".to_vec(),
    )
    .unwrap();

    let frame = encode_frame(&env).unwrap();
    let decoded = decode_frame(&frame).unwrap();
    assert_eq!(decoded, env);
    decoded.verify(0).unwrap();

    // 1. Short header rejected.
    assert!(matches!(
        decode_frame(&frame[..2]),
        Err(NetworkError::TruncatedFrame { .. })
    ));

    // 2. Zero-length frame rejected.
    assert_eq!(decode_frame(&[0, 0, 0, 0]), Err(NetworkError::EmptyFrame));

    // 3. Oversized length header rejected without allocating.
    let huge = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
    assert!(matches!(
        decode_frame(&huge),
        Err(NetworkError::FrameTooLarge { .. })
    ));

    // 4. Truncated body rejected.
    assert!(matches!(
        decode_frame(&frame[..frame.len() - 1]),
        Err(NetworkError::TruncatedFrame { .. })
    ));

    // 5. Trailing bytes rejected.
    let mut with_trailing = frame.clone();
    with_trailing.push(0xAA);
    assert_eq!(
        decode_frame(&with_trailing),
        Err(NetworkError::TrailingBytes(1))
    );

    // 6. Corrupted canonical CBOR body rejected.
    let mut corrupt = frame;
    corrupt[FRAME_HEADER_LEN] ^= 0xFF;
    assert!(matches!(decode_frame(&corrupt), Err(NetworkError::Encoding(_))));
}
