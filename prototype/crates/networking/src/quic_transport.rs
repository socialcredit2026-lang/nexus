//! QUIC + mutual TLS 1.3 transport (`quinn` + `rustls` + `rcgen`) without centralized CA.
//!
//! Security layers (strictly separated):
//!   1. **QUIC + mTLS 1.3:** Mandatory TLS 1.3 (TLS 1.2 disabled at compile time & verifier),
//!      self-signed X.509 certificates pinned by canonical BLAKE3 digest in an authorized set
//!      that supports dynamic revocation.
//!   2. **TLS ↔ NEXUS binding (`TlsCertBinding`):** Signed by the peer's Ed25519 transport key
//!      binding `PeerId` to the exact TLS certificate DER hash.
//!   3. **Full-transcript NEXUS handshake:** OS-CSPRNG challenge–response signed over the
//!      complete `HandshakeTranscript` (`protocol_version`, `epoch_id`, both `ValidatorLink`s,
//!      both directional nonces, `negotiated_params`, `signer_role`).
//!   4. **Framed `SignedEnvelope`:** Reuses canonical length-prefixed CBOR framing and
//!      `MAX_FRAME_BYTES` limits.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use crate::framing::{decode_frame, encode_frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES};
use crate::handshake::{
    generate_challenge_nonce, HandshakeAuth, HandshakeHello, HandshakeRole, HandshakeTranscript,
    DEFAULT_NEGOTIATED_PARAMS,
};
use crate::identity::{PeerId, PeerIdentity, ValidatorLink};
use canonical_encoding::{decode_canonical, encode_canonical};
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub const NEXUS_QUIC_ALPN: &[u8] = b"nexus-p2p/1";
pub const TLS_CERT_HASH_DOMAIN: &str = "NEXUS:TLS_CERT_DER:v1";
pub const TLS_CERT_BINDING_DOMAIN: &str = "NEXUS:TLS_CERT_BINDING:v1";

/// Explicit NEXUS TLS 1.3 cipher-suite policy (TLS 1.2 suites are strictly forbidden).
pub const NEXUS_ALLOWED_TLS13_CIPHER_SUITES: &[rustls::CipherSuite] = &[
    rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
    rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
    rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Validate a `rustls::crypto::CryptoProvider` against an explicit list of allowed cipher suites.
pub fn validate_tls_provider_policy_against(
    provider: &rustls::crypto::CryptoProvider,
    allowed_suites: &[rustls::CipherSuite],
) -> Result<(), NetworkError> {
    if provider.cipher_suites.is_empty() {
        return Err(NetworkError::HandshakeFailed(
            "TLS provider contains zero cipher suites".into(),
        ));
    }
    for suite in &provider.cipher_suites {
        let cs = suite.suite();
        if !allowed_suites.contains(&cs) {
            return Err(NetworkError::HandshakeFailed(format!(
                "cipher suite {cs:?} is forbidden by NEXUS TLS 1.3 policy"
            )));
        }
    }
    Ok(())
}

/// Validate a `rustls::crypto::CryptoProvider` against the explicit NEXUS TLS 1.3 policy.
/// Rejects empty providers or any suite outside [`NEXUS_ALLOWED_TLS13_CIPHER_SUITES`].
pub fn validate_tls_provider_policy(
    provider: &rustls::crypto::CryptoProvider,
) -> Result<(), NetworkError> {
    validate_tls_provider_policy_against(provider, NEXUS_ALLOWED_TLS13_CIPHER_SUITES)
}

/// Single centralized TLS 1.3 `CryptoProvider` selection point for QUIC transport.
///
/// `rustls 0.23.49` deprecates `ring::default_provider()` because `ring` does not
/// bundle post-quantum hybrid key-exchange groups (e.g. X25519MLKEM768).
/// We retain `ring` explicitly for this prototype because:
///   1. `ring` is already pinned in `Cargo.lock` (zero new C/CMake/NASM toolchain deps).
///   2. Both `build_quic_server_config` and `build_quic_client_config` pass this provider
///      explicitly via `builder_with_provider(...)` rather than relying on global state.
///   3. Cipher suites are filtered strictly to [`NEXUS_ALLOWED_TLS13_CIPHER_SUITES`] and
///      verified by [`validate_tls_provider_policy`].
///   4. Post-quantum readiness of the full protocol (TLS key exchange, X.509 certs,
///      Ed25519 transport/consensus signatures, and BLS12-381 beacon) is evaluated separately
///      from this provider-selection warning.
pub fn nexus_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .cipher_suites
        .retain(|s| NEXUS_ALLOWED_TLS13_CIPHER_SUITES.contains(&s.suite()));
    Arc::new(provider)
}

/// Snapshot describing the active provider identity and policy-approved cipher suites
/// for verifying client/server configuration equivalence.
pub fn nexus_tls_policy_snapshot() -> (Vec<rustls::CipherSuite>, Vec<SignatureScheme>) {
    let p = nexus_crypto_provider();
    let suites = p.cipher_suites.iter().map(|s| s.suite()).collect();
    let schemes = p.signature_verification_algorithms.supported_schemes();
    (suites, schemes)
}

/// Optionally install the centralized provider as process default if no provider is set.
pub fn ensure_ring_provider() {
    let provider = nexus_crypto_provider();
    let _ = rustls::crypto::CryptoProvider::install_default((*provider).clone());
}

pub fn cert_der_hash(cert_der: &[u8]) -> Digest {
    domain_hash(TLS_CERT_HASH_DOMAIN, cert_der)
}

/// Self-signed X.509 peer certificate generated locally via `rcgen` (no CA).
pub struct QuicPeerCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
    pub cert_hash: Digest,
}

impl QuicPeerCert {
    pub fn generate_self_signed(peer_label: &str) -> Result<Self, NetworkError> {
        let certified = rcgen::generate_simple_self_signed(vec![
            peer_label.to_string(),
            "localhost".to_string(),
        ])
        .map_err(|e| NetworkError::HandshakeFailed(format!("rcgen error: {e}")))?;
        let cert_der = certified.cert.der().clone();
        let cert_hash = cert_der_hash(cert_der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));
        Ok(Self {
            cert_der,
            key_der,
            cert_hash,
        })
    }
}

/// Explicit binding signed by the peer's Ed25519 transport key proving that a TLS
/// certificate DER hash belongs to `peer_id` for `epoch_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertBinding {
    pub peer_id: PeerId,
    pub peer_public_key: PublicKeyBytes,
    pub epoch_id: u64,
    pub cert_hash: Digest,
    pub signature: Vec<u8>,
}

impl TlsCertBinding {
    pub fn sign(peer: &PeerIdentity, epoch_id: u64, cert_hash: Digest) -> Result<Self, NetworkError> {
        let payload = (peer.peer_id, peer.public_key, epoch_id, cert_hash);
        let bytes = encode_canonical(&payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let signature = sign_domain(peer.signing_key(), TLS_CERT_BINDING_DOMAIN, &bytes).to_vec();
        Ok(Self {
            peer_id: peer.peer_id,
            peer_public_key: peer.public_key,
            epoch_id,
            cert_hash,
            signature,
        })
    }

    pub fn verify(
        &self,
        expected_peer_id: PeerId,
        expected_epoch: u64,
        observed_cert_hash: &Digest,
    ) -> Result<(), NetworkError> {
        if self.peer_id != expected_peer_id
            || PeerId::from_public_key(&self.peer_public_key) != self.peer_id
        {
            return Err(NetworkError::PeerIdMismatch);
        }
        if self.epoch_id != expected_epoch {
            return Err(NetworkError::EpochMismatch {
                got: self.epoch_id,
                expected: expected_epoch,
            });
        }
        if self.cert_hash != *observed_cert_hash {
            return Err(NetworkError::HandshakeFailed(
                "TLS certificate hash does not match signed TlsCertBinding".into(),
            ));
        }
        let payload = (self.peer_id, self.peer_public_key, self.epoch_id, self.cert_hash);
        let bytes = encode_canonical(&payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetworkError::InvalidSignature)?;
        verify_domain(&self.peer_public_key, TLS_CERT_BINDING_DOMAIN, &bytes, &sig)
            .map_err(|_| NetworkError::InvalidSignature)
    }
}

/// Shared dynamic allow-list of authorized peer TLS certificate BLAKE3 digests.
/// Revoking a cert digest immediately rejects future TLS handshakes without restart.
#[derive(Clone, Default)]
pub struct AllowedCertSet {
    hashes: Arc<RwLock<BTreeSet<Digest>>>,
}

impl AllowedCertSet {
    pub fn new(initial: impl IntoIterator<Item = Digest>) -> Self {
        Self {
            hashes: Arc::new(RwLock::new(initial.into_iter().collect())),
        }
    }

    pub fn allow(&self, hash: Digest) {
        self.hashes.write().unwrap().insert(hash);
    }

    pub fn revoke(&self, hash: &Digest) {
        self.hashes.write().unwrap().remove(hash);
    }

    pub fn is_allowed(&self, hash: &Digest) -> bool {
        self.hashes.read().unwrap().contains(hash)
    }
}

#[derive(Debug)]
struct PinnedServerVerifier {
    allowed: Arc<RwLock<BTreeSet<Digest>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let h = cert_der_hash(end_entity.as_ref());
        if self.allowed.read().unwrap().contains(&h) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General("unauthorized server TLS certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is strictly disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinnedClientVerifier {
    allowed: Arc<RwLock<BTreeSet<Digest>>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let h = cert_der_hash(end_entity.as_ref());
        if self.allowed.read().unwrap().contains(&h) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::General("unauthorized client TLS certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is strictly disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_quic_server_config(
    local_cert: &QuicPeerCert,
    allowed_clients: &AllowedCertSet,
) -> Result<ServerConfig, NetworkError> {
    let provider = nexus_crypto_provider();
    validate_tls_provider_policy(&provider)?;
    let client_verifier = Arc::new(PinnedClientVerifier {
        allowed: allowed_clients.hashes.clone(),
        provider: provider.clone(),
    });
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![local_cert.cert_der.clone()], local_cert.key_der.clone_key())
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    tls.alpn_protocols = vec![NEXUS_QUIC_ALPN.to_vec()];
    // Disable TLS 1.3 session tickets/resumption so revoked certs can NEVER reconnect via cached tickets.
    tls.send_tls13_tickets = 0;
    let quic_crypto = QuicServerConfig::try_from(tls)
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    Ok(ServerConfig::with_crypto(Arc::new(quic_crypto)))
}

pub fn build_quic_client_config(
    local_cert: &QuicPeerCert,
    allowed_servers: &AllowedCertSet,
) -> Result<ClientConfig, NetworkError> {
    let provider = nexus_crypto_provider();
    validate_tls_provider_policy(&provider)?;
    let server_verifier = Arc::new(PinnedServerVerifier {
        allowed: allowed_servers.hashes.clone(),
        provider: provider.clone(),
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_client_auth_cert(vec![local_cert.cert_der.clone()], local_cert.key_der.clone_key())
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    tls.alpn_protocols = vec![NEXUS_QUIC_ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    let quic_crypto = QuicClientConfig::try_from(tls)
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    Ok(ClientConfig::new(Arc::new(quic_crypto)))
}

/// Bind a mutual-TLS-1.3 QUIC endpoint on `bind_addr`.
pub fn bind_quic_endpoint(
    bind_addr: SocketAddr,
    local_cert: &QuicPeerCert,
    allowed_peers: &AllowedCertSet,
) -> Result<Endpoint, NetworkError> {
    let server_cfg = build_quic_server_config(local_cert, allowed_peers)?;
    let client_cfg = build_quic_client_config(local_cert, allowed_peers)?;
    let mut ep = Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    ep.set_default_client_config(client_cfg);
    Ok(ep)
}

/// Bind a mutual-TLS-1.3 QUIC endpoint restricted to an explicit subset of
/// [`NEXUS_ALLOWED_TLS13_CIPHER_SUITES`]. Rejects empty lists or any suite outside
/// the NEXUS TLS 1.3 policy.
pub fn bind_quic_endpoint_with_suites(
    bind_addr: SocketAddr,
    local_cert: &QuicPeerCert,
    allowed_peers: &AllowedCertSet,
    suites: &[rustls::CipherSuite],
) -> Result<Endpoint, NetworkError> {
    if suites.is_empty() {
        return Err(NetworkError::HandshakeFailed(
            "TLS cipher suite list must not be empty".into(),
        ));
    }
    for cs in suites {
        if !NEXUS_ALLOWED_TLS13_CIPHER_SUITES.contains(cs) {
            return Err(NetworkError::HandshakeFailed(format!(
                "cipher suite {cs:?} is forbidden by NEXUS TLS 1.3 policy"
            )));
        }
    }
    let mut provider = (*nexus_crypto_provider()).clone();
    provider.cipher_suites.retain(|s| suites.contains(&s.suite()));
    validate_tls_provider_policy_against(&provider, suites)?;
    let provider = Arc::new(provider);

    let client_verifier = Arc::new(PinnedClientVerifier {
        allowed: allowed_peers.hashes.clone(),
        provider: provider.clone(),
    });
    let mut tls_srv = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![local_cert.cert_der.clone()], local_cert.key_der.clone_key())
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    tls_srv.alpn_protocols = vec![NEXUS_QUIC_ALPN.to_vec()];
    tls_srv.send_tls13_tickets = 0;
    let server_cfg = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls_srv)
            .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?,
    ));

    let server_verifier = Arc::new(PinnedServerVerifier {
        allowed: allowed_peers.hashes.clone(),
        provider: provider.clone(),
    });
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_client_auth_cert(vec![local_cert.cert_der.clone()], local_cert.key_der.clone_key())
        .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?;
    tls_cli.alpn_protocols = vec![NEXUS_QUIC_ALPN.to_vec()];
    tls_cli.resumption = rustls::client::Resumption::disabled();
    let client_cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls_cli)
            .map_err(|e| NetworkError::HandshakeFailed(e.to_string()))?,
    ));

    let mut ep = Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    ep.set_default_client_config(client_cfg);
    Ok(ep)
}

/// Extract the remote peer's verified TLS certificate DER hash from an established QUIC connection.
pub fn remote_cert_hash(conn: &Connection) -> Result<Digest, NetworkError> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| NetworkError::HandshakeFailed("missing peer TLS identity".into()))?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| NetworkError::HandshakeFailed("unexpected TLS identity type".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| NetworkError::HandshakeFailed("empty peer TLS certificate chain".into()))?;
    Ok(cert_der_hash(leaf.as_ref()))
}

async fn write_quic_canonical<T: Serialize>(send: &mut SendStream, msg: &T) -> Result<(), NetworkError> {
    let body = encode_canonical(msg).map_err(|e| NetworkError::Encoding(e.to_string()))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len: body.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = (body.len() as u32).to_be_bytes();
    send.write_all(&len)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    send.write_all(&body)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))
}

async fn read_quic_canonical<T: Serialize + DeserializeOwned>(
    recv: &mut RecvStream,
) -> Result<T, NetworkError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    recv.read_exact(&mut hdr)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 {
        return Err(NetworkError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    decode_canonical(&buf).map_err(|e| NetworkError::Encoding(e.to_string()))
}

/// Client-side NEXUS application handshake + `TlsCertBinding` verification over QUIC.
pub async fn quic_client_handshake(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_peer: &PeerIdentity,
    local_link: &ValidatorLink,
    local_cert: &QuicPeerCert,
    expected_epoch: u64,
    authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    timeout: Duration,
) -> Result<(PeerId, ValidatorLink), NetworkError> {
    let observed_server_cert = remote_cert_hash(conn)?;
    let client_nonce = generate_challenge_nonce()?;
    tokio::time::timeout(timeout, async {
        let binding = TlsCertBinding::sign(local_peer, expected_epoch, local_cert.cert_hash)?;
        let hello = HandshakeHello::new(local_peer, local_link.clone(), expected_epoch, client_nonce);
        write_quic_canonical(send, &(hello.clone(), binding)).await?;

        let (server_hello, server_binding): (HandshakeHello, TlsCertBinding) =
            read_quic_canonical(recv).await?;
        server_hello.verify(expected_epoch, authorized_validators)?;
        server_binding.verify(server_hello.peer_id, expected_epoch, &observed_server_cert)?;

        let client_tx = HandshakeTranscript::build(
            expected_epoch,
            &hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Client,
        )?;
        let client_auth = HandshakeAuth::sign_transcript(
            local_peer,
            local_link.clone(),
            &client_tx,
            server_hello.challenge_nonce,
        )?;
        write_quic_canonical(send, &client_auth).await?;

        let server_tx = HandshakeTranscript::build(
            expected_epoch,
            &hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Server,
        )?;
        let server_auth: HandshakeAuth = read_quic_canonical(recv).await?;
        server_auth.verify_transcript(
            &server_tx,
            expected_epoch,
            &client_nonce,
            authorized_validators,
        )?;
        Ok((server_auth.peer_id, server_auth.validator_link))
    })
    .await
    .map_err(|_| NetworkError::Timeout)?
}

/// Server-side NEXUS application handshake + `TlsCertBinding` verification over QUIC.
pub async fn quic_server_handshake(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_peer: &PeerIdentity,
    local_link: &ValidatorLink,
    local_cert: &QuicPeerCert,
    expected_epoch: u64,
    authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    timeout: Duration,
) -> Result<(PeerId, ValidatorLink), NetworkError> {
    let observed_client_cert = remote_cert_hash(conn)?;
    let server_nonce = generate_challenge_nonce()?;
    tokio::time::timeout(timeout, async {
        let (client_hello, client_binding): (HandshakeHello, TlsCertBinding) =
            read_quic_canonical(recv).await?;
        client_hello.verify(expected_epoch, authorized_validators)?;
        client_binding.verify(client_hello.peer_id, expected_epoch, &observed_client_cert)?;

        let binding = TlsCertBinding::sign(local_peer, expected_epoch, local_cert.cert_hash)?;
        let server_hello =
            HandshakeHello::new(local_peer, local_link.clone(), expected_epoch, server_nonce);
        write_quic_canonical(send, &(server_hello.clone(), binding)).await?;

        let client_tx = HandshakeTranscript::build(
            expected_epoch,
            &client_hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Client,
        )?;
        let client_auth: HandshakeAuth = read_quic_canonical(recv).await?;
        client_auth.verify_transcript(
            &client_tx,
            expected_epoch,
            &server_nonce,
            authorized_validators,
        )?;

        let server_tx = HandshakeTranscript::build(
            expected_epoch,
            &client_hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Server,
        )?;
        let server_auth = HandshakeAuth::sign_transcript(
            local_peer,
            local_link.clone(),
            &server_tx,
            client_hello.challenge_nonce,
        )?;
        write_quic_canonical(send, &server_auth).await?;
        Ok((client_auth.peer_id, client_auth.validator_link))
    })
    .await
    .map_err(|_| NetworkError::Timeout)?
}

pub async fn quic_send_envelope(
    send: &mut SendStream,
    envelope: &SignedEnvelope,
) -> Result<(), NetworkError> {
    let frame = encode_frame(envelope)?;
    send.write_all(&frame)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))
}

pub async fn quic_recv_envelope(
    recv: &mut RecvStream,
    expected_epoch: u64,
) -> Result<SignedEnvelope, NetworkError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    recv.read_exact(&mut hdr)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 {
        return Err(NetworkError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut full = Vec::with_capacity(FRAME_HEADER_LEN + len);
    full.extend_from_slice(&hdr);
    full.resize(FRAME_HEADER_LEN + len, 0);
    recv.read_exact(&mut full[FRAME_HEADER_LEN..])
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    let env = decode_frame(&full)?;
    env.verify(expected_epoch)?;
    Ok(env)
}
