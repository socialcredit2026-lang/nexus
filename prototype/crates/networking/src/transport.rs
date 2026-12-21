//! Authenticated async peer-to-peer transport (Milestone 2).
//!
//! **Transport honesty note:** This module currently runs over async Tokio TCP
//! streams with length-prefixed canonical CBOR framing and mutual Ed25519
//! challenge–response authentication (`handshake.rs`), behind a clean API ready
//! for QUIC (`quinn`) once external crate downloads are enabled. It does NOT yet
//! provide TLS 1.3 / QUIC wire encryption.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use crate::framing::{decode_frame, encode_frame, FRAME_HEADER_LEN, MAX_FRAME_BYTES};
use crate::handshake::{
    HandshakeAuth, HandshakeHello, HandshakeRole, HandshakeTranscript, DEFAULT_NEGOTIATED_PARAMS,
};
use crate::identity::{PeerId, PeerIdentity, ValidatorLink};
use canonical_encoding::{decode_canonical, encode_canonical};
use crypto::{Digest, PublicKeyBytes};
use serde::{de::DeserializeOwned, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn write_canonical<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), NetworkError> {
    let body = encode_canonical(msg).map_err(|e| NetworkError::Encoding(e.to_string()))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(NetworkError::FrameTooLarge {
            len: body.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = (body.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    stream
        .write_all(&body)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))
}

async fn read_canonical<T: Serialize + DeserializeOwned>(stream: &mut TcpStream) -> Result<T, NetworkError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    stream
        .read_exact(&mut hdr)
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
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    decode_canonical(&buf).map_err(|e| NetworkError::Encoding(e.to_string()))
}

/// Perform client-side mutual Ed25519 handshake over a connected stream.
pub async fn client_handshake(
    stream: &mut TcpStream,
    local_peer: &PeerIdentity,
    local_link: &ValidatorLink,
    expected_epoch: u64,
    client_nonce: Digest,
    authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    timeout: Duration,
) -> Result<(PeerId, ValidatorLink), NetworkError> {
    tokio::time::timeout(timeout, async {
        let hello = HandshakeHello::new(local_peer, local_link.clone(), expected_epoch, client_nonce);
        write_canonical(stream, &hello).await?;

        let server_hello: HandshakeHello = read_canonical(stream).await?;
        server_hello.verify(expected_epoch, authorized_validators)?;

        let client_transcript = HandshakeTranscript::build(
            expected_epoch,
            &hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Client,
        )?;
        let client_auth = HandshakeAuth::sign_transcript(
            local_peer,
            local_link.clone(),
            &client_transcript,
            server_hello.challenge_nonce,
        )?;
        write_canonical(stream, &client_auth).await?;

        let server_transcript = HandshakeTranscript::build(
            expected_epoch,
            &hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Server,
        )?;
        let server_auth: HandshakeAuth = read_canonical(stream).await?;
        server_auth.verify_transcript(
            &server_transcript,
            expected_epoch,
            &client_nonce,
            authorized_validators,
        )?;
        if server_auth.peer_id != server_hello.peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }
        Ok((server_auth.peer_id, server_auth.validator_link))
    })
    .await
    .map_err(|_| NetworkError::Timeout)?
}

/// Perform server-side mutual Ed25519 handshake over an accepted stream.
pub async fn server_handshake(
    stream: &mut TcpStream,
    local_peer: &PeerIdentity,
    local_link: &ValidatorLink,
    expected_epoch: u64,
    server_nonce: Digest,
    authorized_validators: &BTreeMap<String, PublicKeyBytes>,
    timeout: Duration,
) -> Result<(PeerId, ValidatorLink), NetworkError> {
    tokio::time::timeout(timeout, async {
        let client_hello: HandshakeHello = read_canonical(stream).await?;
        client_hello.verify(expected_epoch, authorized_validators)?;

        let server_hello =
            HandshakeHello::new(local_peer, local_link.clone(), expected_epoch, server_nonce);
        write_canonical(stream, &server_hello).await?;

        let client_transcript = HandshakeTranscript::build(
            expected_epoch,
            &client_hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Client,
        )?;
        let client_auth: HandshakeAuth = read_canonical(stream).await?;
        client_auth.verify_transcript(
            &client_transcript,
            expected_epoch,
            &server_nonce,
            authorized_validators,
        )?;
        if client_auth.peer_id != client_hello.peer_id {
            return Err(NetworkError::PeerIdMismatch);
        }

        let server_transcript = HandshakeTranscript::build(
            expected_epoch,
            &client_hello,
            &server_hello,
            DEFAULT_NEGOTIATED_PARAMS,
            HandshakeRole::Server,
        )?;
        let server_auth = HandshakeAuth::sign_transcript(
            local_peer,
            local_link.clone(),
            &server_transcript,
            client_hello.challenge_nonce,
        )?;
        write_canonical(stream, &server_auth).await?;
        Ok((client_auth.peer_id, client_auth.validator_link))
    })
    .await
    .map_err(|_| NetworkError::Timeout)?
}

/// Send a framed `SignedEnvelope` over an authenticated stream.
pub async fn send_envelope(
    stream: &mut TcpStream,
    envelope: &SignedEnvelope,
) -> Result<(), NetworkError> {
    let frame = encode_frame(envelope)?;
    stream
        .write_all(&frame)
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))
}

/// Receive and decode a framed `SignedEnvelope` over an authenticated stream.
pub async fn recv_envelope(
    stream: &mut TcpStream,
    expected_epoch: u64,
) -> Result<SignedEnvelope, NetworkError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    stream
        .read_exact(&mut hdr)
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
    stream
        .read_exact(&mut full[FRAME_HEADER_LEN..])
        .await
        .map_err(|e| NetworkError::Io(e.to_string()))?;
    let env = decode_frame(&full)?;
    env.verify(expected_epoch)?;
    Ok(env)
}
