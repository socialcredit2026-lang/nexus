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
    #[error("per-peer rate limit exceeded")]
    RateLimitExceeded,
    #[error("maximum peer registry capacity reached ({0})")]
    MaxPeersReached(usize),
    #[error("maximum concurrent connections reached ({0})")]
    MaxConnectionsReached(usize),
    #[error("peer validator identity is not authorized in current epoch")]
    UnauthorizedValidator,
    #[error("peer key has been revoked or superseded by rotation")]
    RevokedPeer,
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("transport I/O error: {0}")]
    Io(String),
    #[error("operation timed out")]
    Timeout,
    #[error("inbound queue is full (backpressure cap {0})")]
    QueueFull(usize),
    #[error("peer is not authenticated in current epoch")]
    UnauthenticatedPeer,
    #[error("peer is temporarily penalized due to low score ({0})")]
    PeerPenalized(i64),
    #[error("message TTL / hop limit exceeded")]
    TtlExceeded,
    #[error("handshake challenge reused across directions or sessions")]
    ChallengeReused,
    #[error("handshake role mismatch")]
    RoleMismatch,
    #[error("peer store corrupted or hash mismatch: {0}")]
    StoreCorrupted(String),
    #[error("peer store version conflict: expected {expected}, actual {actual}")]
    VersionConflict { expected: u64, actual: u64 },
}
