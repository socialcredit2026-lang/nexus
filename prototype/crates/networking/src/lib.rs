//! NEXUS v0.8 — Standalone Decentralized Networking Core & Authenticated Transport.
//!
//! Milestone 1 + Milestone 2 (zero dependency on `validator-node`):
//! - [`identity`]: Ed25519 transport `PeerId` & rotatable `ValidatorLink`
//! - [`envelope`]: Domain-separated, epoch-bound `SignedEnvelope`
//! - [`framing`]: Bounded length-prefixed canonical CBOR framing
//! - [`dedup`]: Bounded digest & `(PeerId, nonce)` replay cache
//! - [`limits`]: Resource caps (`ConnectionBudget`, `PeerRateLimiter`)
//! - [`handshake`]: Mutual Ed25519 challenge–response authentication
//! - [`peer`]: Epoch-bound `PeerRegistry` with key revocation on rotation
//! - [`connection`]: Lifecycle states & exponential backoff policy
//! - [`transport`]: Authenticated framed async transport over Tokio TCP
//!   *(QUIC/`quinn` wire encryption adapter planned once offline cache is populated)*

pub mod connection;
pub mod dedup;
pub mod envelope;
pub mod error;
pub mod framing;
pub mod handshake;
pub mod identity;
pub mod limits;
pub mod peer;
pub mod transport;

pub use connection::{BackoffPolicy, ConnectionState};
pub use dedup::DedupCache;
pub use envelope::{
    NetworkEnvelopePayload, NetworkMessageKind, SignedEnvelope, MAX_PAYLOAD_BYTES,
    NET_ENVELOPE_DOMAIN, NET_PAYLOAD_DOMAIN, NET_PROTOCOL_VERSION,
};
pub use error::NetworkError;
pub use framing::{decode_frame, encode_frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES};
pub use handshake::{HandshakeAuth, HandshakeHello, HANDSHAKE_DOMAIN};
pub use identity::{
    PeerId, PeerIdentity, ValidatorLink, ValidatorLinkPayload, PEER_ID_DOMAIN,
    VALIDATOR_LINK_DOMAIN,
};
pub use limits::{ConnectionBudget, PeerRateLimiter, ResourceLimits};
pub use peer::{PeerEntry, PeerRegistry, PeerState};
pub use transport::{client_handshake, recv_envelope, send_envelope, server_handshake};
