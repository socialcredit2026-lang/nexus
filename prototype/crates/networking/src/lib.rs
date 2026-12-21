//! NEXUS v0.8 — Standalone Decentralized Networking Core.
//!
//! Milestone 1 provides the authenticated, canonically framed, replay-protected
//! message layer with zero dependency on `validator-node`:
//! - [`identity`]: Ed25519 transport `PeerId` & rotatable `ValidatorLink`
//! - [`envelope`]: Domain-separated, epoch-bound `SignedEnvelope`
//! - [`framing`]: Bounded length-prefixed canonical CBOR framing
//! - [`dedup`]: Bounded digest & `(PeerId, nonce)` replay cache
//! - [`error`]: Explicit fail-closed network errors

pub mod dedup;
pub mod envelope;
pub mod error;
pub mod framing;
pub mod identity;

pub use dedup::DedupCache;
pub use envelope::{
    NetworkEnvelopePayload, NetworkMessageKind, SignedEnvelope, MAX_PAYLOAD_BYTES,
    NET_ENVELOPE_DOMAIN, NET_PAYLOAD_DOMAIN, NET_PROTOCOL_VERSION,
};
pub use error::NetworkError;
pub use framing::{decode_frame, encode_frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES};
pub use identity::{
    PeerId, PeerIdentity, ValidatorLink, ValidatorLinkPayload, PEER_ID_DOMAIN,
    VALIDATOR_LINK_DOMAIN,
};
