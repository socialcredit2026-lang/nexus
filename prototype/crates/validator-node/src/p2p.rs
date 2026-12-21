//! Controlled QUIC + mTLS 1.3 P2P adapter & strict Validator Ingress Boundary (`NEXUS v0.8` Step 7).
//!
//! Security invariant:
//!   **Networking transports bytes; it NEVER decides consensus validity.**
//! Every inbound QUIC envelope passes through:
//!   1. mTLS 1.3 (no TLS 1.2, no session-ticket resumption) + `AllowedCertSet`
//!   2. `TlsCertBinding` + full-transcript `HandshakeTranscript`
//!   3. `SignedEnvelope::verify(active_epoch)` + `PeerRegistry` / `PeerStore` revocation check
//!   4. Strict consensus-layer decoding & cryptographic verification (`committee_keys`,
//!      `epoch_id`, `object_id`, signatures, quorum, ancestry) before touching SQLite.

use certificates::{verify_certificate_for_scope, QuorumCertificate};
use crypto::PublicKeyBytes;
use networking::{
    bind_quic_endpoint, quic_recv_envelope, quic_server_handshake, remote_cert_hash,
    AllowedCertSet, NetworkError, NetworkMessageKind, PeerId, PeerIdentity, PeerRegistry,
    PeerStore, QuicPeerCert, SignedEnvelope, ValidatorLink,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressDecision {
    /// Accepted after passing BOTH networking auth AND consensus proof checks.
    AcceptedQc { epoch_id: u64, object_id: String, state_version: u64 },
    /// Rejected at transport, envelope, revocation, epoch, or consensus boundary.
    Rejected(String),
}

/// Pure ingress boundary function: verifies an inbound `SignedEnvelope` against
/// BOTH transport revocation/auth AND consensus committee/object/epoch rules.
/// Never trusts transport authentication as proof of consensus validity.
pub fn verify_inbound_qc_envelope(
    from_peer: &PeerId,
    env: &SignedEnvelope,
    active_epoch: u64,
    expected_object_id: &str,
    registry: &PeerRegistry,
    committee_keys: &BTreeMap<String, PublicKeyBytes>,
) -> IngressDecision {
    // 1. Transport auth & revocation check.
    if !registry.is_authenticated(from_peer) {
        return IngressDecision::Rejected("unauthenticated or revoked peer".into());
    }
    // 2. Envelope integrity, sender binding, and active epoch check.
    if let Err(err) = env.verify(active_epoch) {
        return IngressDecision::Rejected(format!("envelope rejected: {err}"));
    }
    if env.payload.kind != NetworkMessageKind::QuorumCertificate {
        return IngressDecision::Rejected("unexpected message kind for QC ingress".into());
    }
    // 3. Decode inner consensus payload and verify independently against committee_keys.
    let qc: QuorumCertificate = match serde_json::from_slice(&env.payload.payload_bytes) {
        Ok(q) => q,
        Err(err) => return IngressDecision::Rejected(format!("malformed QC payload: {err}")),
    };
    if let Err(err) =
        verify_certificate_for_scope(&qc, committee_keys, expected_object_id, active_epoch)
    {
        return IngressDecision::Rejected(format!("consensus QC rejected: {err}"));
    }
    IngressDecision::AcceptedQc {
        epoch_id: qc.epoch_id,
        object_id: qc.payload.object_id,
        state_version: qc.payload.state_version,
    }
}

/// Standalone P2P runtime bundle kept strictly separate from the consensus SQLite DB.
pub struct ValidatorP2pState {
    pub peer_identity: PeerIdentity,
    pub validator_link: ValidatorLink,
    pub cert: QuicPeerCert,
    pub allowed_certs: AllowedCertSet,
    pub peer_store: PeerStore,
    pub registry: PeerRegistry,
    pub epoch_id: u64,
    pub active_conns: BTreeMap<PeerId, quinn::Connection>,
}

impl ValidatorP2pState {
    pub fn init(
        validator_id: &str,
        validator_seed: [u8; 32],
        peer_seed: [u8; 32],
        epoch_id: u64,
        committee_keys: BTreeMap<String, PublicKeyBytes>,
        peer_db_path: impl AsRef<Path>,
    ) -> Result<Self, NetworkError> {
        let (vsk, vpk) = crypto::keypair_from_seed(validator_seed);
        let peer_identity = PeerIdentity::from_seed(peer_seed);
        let validator_link =
            ValidatorLink::create(validator_id, &vsk, vpk, &peer_identity, epoch_id)?;
        let cert = QuicPeerCert::generate_self_signed("localhost")?;
        let allowed_certs = AllowedCertSet::new([cert.cert_hash]);
        let (peer_store, _snap) =
            PeerStore::open_or_init(peer_db_path, epoch_id, committee_keys.clone())?;
        let registry = PeerRegistry::new(epoch_id, committee_keys, 32);

        Ok(Self {
            peer_identity,
            validator_link,
            cert,
            allowed_certs,
            peer_store,
            registry,
            epoch_id,
            active_conns: BTreeMap::new(),
        })
    }

    /// Revoke a peer's TLS cert AND immediately close any active QUIC connection.
    pub fn revoke_peer(&mut self, peer_id: &PeerId, cert_hash: &[u8; 32]) {
        self.allowed_certs.revoke(cert_hash);
        if let Some(conn) = self.active_conns.remove(peer_id) {
            conn.close(9u32.into(), b"peer revoked");
        }
        self.registry.mark_disconnected(peer_id);
    }

    /// Bind and spawn the QUIC + mTLS 1.3 ingress listener for a validator.
    pub fn bind_endpoint(&self, addr: SocketAddr) -> Result<quinn::Endpoint, NetworkError> {
        bind_quic_endpoint(addr, &self.cert, &self.allowed_certs)
    }
}

/// Spawn an accept loop on the validator's QUIC endpoint that authenticates peers
/// and strictly passes inbound envelopes through `verify_inbound_qc_envelope`.
pub fn spawn_p2p_ingress_loop(
    ep: quinn::Endpoint,
    p2p: Arc<Mutex<ValidatorP2pState>>,
    committee_keys: Arc<Mutex<BTreeMap<String, PublicKeyBytes>>>,
    peer_seed: [u8; 32],
    on_accept: Arc<dyn Fn(IngressDecision) + Send + Sync + 'static>,
) {
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            let p2p_c = p2p.clone();
            let ck_c = committee_keys.clone();
            let on_acc = on_accept.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                    return;
                };
                let (local_link, local_cert, epoch_id, auth) = {
                    let st = p2p_c.lock().unwrap();
                    (
                        st.validator_link.clone(),
                        QuicPeerCert {
                            cert_der: st.cert.cert_der.clone(),
                            key_der: st.cert.key_der.clone_key(),
                            cert_hash: st.cert.cert_hash,
                        },
                        st.epoch_id,
                        st.registry.authorized_validators().clone(),
                    )
                };
                let local_peer = PeerIdentity::from_seed(peer_seed);
                let Ok(_obs_cert) = remote_cert_hash(&conn) else {
                    conn.close(1u32.into(), b"missing cert");
                    return;
                };
                let Ok((rpid, rlink)) = quic_server_handshake(
                    &conn,
                    &mut send,
                    &mut recv,
                    &local_peer,
                    &local_link,
                    &local_cert,
                    epoch_id,
                    &auth,
                    Duration::from_secs(3),
                )
                .await
                else {
                    conn.close(2u32.into(), b"handshake failed");
                    return;
                };
                {
                    let mut st = p2p_c.lock().unwrap();
                    if st.registry.register_authenticated(&rlink).is_err() {
                        conn.close(3u32.into(), b"peer rejected");
                        return;
                    }
                    st.active_conns.insert(rpid, conn.clone());
                }
                while let Ok(env) = quic_recv_envelope(&mut recv, epoch_id).await {
                    let decision = {
                        let st = p2p_c.lock().unwrap();
                        let ck = ck_c.lock().unwrap();
                        verify_inbound_qc_envelope(
                            &rpid,
                            &env,
                            st.epoch_id,
                            "wallet:agent-A",
                            &st.registry,
                            &ck,
                        )
                    };
                    on_acc(decision);
                }
                p2p_c.lock().unwrap().active_conns.remove(&rpid);
            });
        }
    });
}
