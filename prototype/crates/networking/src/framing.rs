//! Canonical length-prefixed framing with strict size bounds.
//!
//! Wire format: `[u32 big-endian length][canonical CBOR bytes of SignedEnvelope]`.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use canonical_encoding::{decode_canonical, encode_canonical};

/// Hard maximum frame size (slightly above `MAX_PAYLOAD_BYTES` to hold envelope metadata).
pub const MAX_FRAME_BYTES: usize = 300 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;

pub fn encode_frame(envelope: &SignedEnvelope) -> Result<Vec<u8>, NetworkError> {
    let body = encode_canonical(envelope).map_err(|e| NetworkError::Encoding(e.to_string()))?;
    if body.is_empty() {
        return Err(NetworkError::EmptyFrame);
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len: body.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = body.len() as u32;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_frame(frame: &[u8]) -> Result<SignedEnvelope, NetworkError> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(NetworkError::TruncatedFrame {
            expected: FRAME_HEADER_LEN,
            got: frame.len(),
        });
    }
    let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if len == 0 {
        return Err(NetworkError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let expected_total = FRAME_HEADER_LEN + len;
    if frame.len() < expected_total {
        return Err(NetworkError::TruncatedFrame {
            expected: expected_total,
            got: frame.len(),
        });
    }
    if frame.len() > expected_total {
        return Err(NetworkError::TrailingBytes(frame.len() - expected_total));
    }
    let body = &frame[FRAME_HEADER_LEN..expected_total];
    decode_canonical(body).map_err(|e| NetworkError::Encoding(e.to_string()))
}
