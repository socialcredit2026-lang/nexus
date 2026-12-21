//! Error types for the NEXUS v0.8 standalone networking layer.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetworkError {
    #[error("canonical encoding error: {0}")]
    Encoding(String),
    #[error("frame length {len} exceeds maximum allowed {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("truncated frame: expected {expected} bytes, got {got}")]
    TruncatedFrame { expected: usize, got: usize },
    #[error("unexpected trailing bytes after frame ({0} extra bytes)")]
    TrailingBytes(usize),
    #[error("empty frame payload")]
    EmptyFrame,
    #[error("unsupported network protocol version: got {got}, expected {expected}")]
    ProtocolVersionMismatch { got: u16, expected: u16 },
    #[error("sender peer_id does not match sender_public_key")]
    PeerIdMismatch,
    #[error("envelope epoch mismatch: got {got}, expected {expected}")]
    EpochMismatch { got: u64, expected: u64 },
    #[error("envelope payload hash mismatch")]
    PayloadHashMismatch,
    #[error("envelope payload size {len} exceeds max {max}")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("invalid envelope signature")]
    InvalidSignature,
    #[error("invalid validator-peer link signature")]
    InvalidValidatorLink,
    #[error("duplicate or replayed envelope detected")]
    DuplicateEnvelope,
    #[error("duplicate or replayed (peer, nonce) detected")]
    DuplicateNonce,
}
