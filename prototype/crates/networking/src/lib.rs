//! NEXUS v0.8 — Standalone Decentralized Networking Crate.
//!
//! Milestones 1–3 (zero dependency on `validator-node`):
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
//! - [`message_id`], [`backpressure`], [`peer_scoring`], [`inventory`],
//!   [`propagation`], [`sync`], [`gossip`]: Bounded, unprivileged gossip layer

pub mod backpressure;
pub mod connection;
pub mod dedup;
pub mod envelope;
pub mod error;
pub mod framing;
pub mod gossip;
pub mod handshake;
pub mod identity;
pub mod inventory;
pub mod limits;
pub mod message_id;
pub mod peer;
pub mod peer_scoring;
pub mod peer_store;
pub mod propagation;
pub mod quic_transport;
pub mod sync;
pub mod transport;

pub use backpressure::BoundedQueue;
pub use connection::{BackoffPolicy, ConnectionState};
pub use dedup::DedupCache;
pub use envelope::{
    NetworkEnvelopePayload, NetworkMessageKind, SignedEnvelope, MAX_PAYLOAD_BYTES,
    NET_ENVELOPE_DOMAIN, NET_PAYLOAD_DOMAIN, NET_PROTOCOL_VERSION,
};
pub use error::NetworkError;
pub use framing::{decode_frame, encode_frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES};
pub use gossip::{ForwardedEnvelope, GossipEngine};
pub use handshake::{
    generate_challenge_nonce, HandshakeAuth, HandshakeHello, HandshakeRole, HandshakeTranscript,
    DEFAULT_NEGOTIATED_PARAMS, HANDSHAKE_DOMAIN, HANDSHAKE_LINK_DOMAIN,
    HANDSHAKE_TRANSCRIPT_DOMAIN,
};
pub use identity::{
    PeerId, PeerIdentity, ValidatorLink, ValidatorLinkPayload, PEER_ID_DOMAIN,
    VALIDATOR_LINK_DOMAIN,
};
pub use inventory::{missing_from_inventory, InventoryMessage, PendingInventory};
pub use limits::{ConnectionBudget, PeerRateLimiter, ResourceLimits};
pub use message_id::{MessageId, GOSSIP_MSG_ID_DOMAIN};
pub use peer::{AttestedOperatorRecord, PeerEntry, PeerRegistry, PeerState, OPERATOR_ATTESTATION_DOMAIN};
pub use peer_scoring::{PeerMisbehavior, PeerScorer};
pub use peer_store::{PeerStore, PeerStoreSnapshot, PEER_STORE_DOMAIN};
pub use propagation::PropagationPolicy;
pub use quic_transport::{
    bind_quic_endpoint, bind_quic_endpoint_with_suites, build_quic_client_config,
    build_quic_server_config, cert_der_hash, nexus_crypto_provider, nexus_tls_policy_snapshot, quic_client_handshake, quic_recv_envelope,
    quic_send_envelope, quic_server_handshake, remote_cert_hash, validate_tls_provider_policy,
    validate_tls_provider_policy_against, AllowedCertSet, QuicPeerCert, TlsCertBinding, NEXUS_ALLOWED_TLS13_CIPHER_SUITES,
    NEXUS_QUIC_ALPN, TLS_CERT_BINDING_DOMAIN, TLS_CERT_HASH_DOMAIN,
};
pub use sync::SyncBuffer;
pub use transport::{client_handshake, recv_envelope, send_envelope, server_handshake};
