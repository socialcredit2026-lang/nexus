//! Persistent, integrity-verified peer whitelist & revocation store (`SQLite WAL`).
//!
//! Strictly separate from peer discovery (addresses/routes). This store is the
//! authoritative durable record of WHO is authorized, which transport key is
//! active, and which `PeerId`s have been permanently revoked.
//!
//! Fails closed if:
//! - SQLite `PRAGMA integrity_check` fails
//! - Persisted `state_hash` does not match the canonical BLAKE3 hash of the snapshot
//! - Concurrent rotation passes a stale `expected_version` (optimistic CAS)

use crate::error::NetworkError;
use crate::identity::{PeerId, ValidatorLink};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, Digest, PublicKeyBytes};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const PEER_STORE_DOMAIN: &str = "NEXUS:PEER_STORE_STATE:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStoreSnapshot {
    pub epoch_id: u64,
    pub config_version: u64,
    pub authorized_validators: BTreeMap<String, PublicKeyBytes>,
    pub active_peers: BTreeMap<String, PeerId>,
    pub active_transport_keys: BTreeMap<String, PublicKeyBytes>,
    pub revoked_peers: BTreeSet<PeerId>,
}

impl PeerStoreSnapshot {
    pub fn compute_state_hash(&self) -> Result<Digest, NetworkError> {
        let bytes = encode_canonical(self).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        Ok(domain_hash(PEER_STORE_DOMAIN, &bytes))
    }
}

pub struct PeerStore {
    conn: Connection,
}

impl PeerStore {
    /// Open or initialize the persistent peer store, verifying structural SQLite
    /// integrity and canonical `state_hash` on every open (fail closed).
    pub fn open_or_init(
        path: impl AsRef<Path>,
        initial_epoch: u64,
        initial_authorized: BTreeMap<String, PublicKeyBytes>,
    ) -> Result<(Self, PeerStoreSnapshot), NetworkError> {
        let conn = Connection::open(path).map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let check: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(NetworkError::StoreCorrupted(check));
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS peer_store_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                snapshot_json TEXT NOT NULL,
                state_hash_json TEXT NOT NULL
            );",
        )
        .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;

        let store = Self { conn };
        if let Some(existing) = store.load_snapshot()? {
            Ok((store, existing))
        } else {
            let init_snap = PeerStoreSnapshot {
                epoch_id: initial_epoch,
                config_version: 0,
                authorized_validators: initial_authorized,
                active_peers: BTreeMap::new(),
                active_transport_keys: BTreeMap::new(),
                revoked_peers: BTreeSet::new(),
            };
            store.write_snapshot_tx(&init_snap)?;
            Ok((store, init_snap))
        }
    }

    pub fn load_snapshot(&self) -> Result<Option<PeerStoreSnapshot>, NetworkError> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT snapshot_json, state_hash_json FROM peer_store_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let Some((snap_json, hash_json)) = row else {
            return Ok(None);
        };
        let snap: PeerStoreSnapshot = serde_json::from_str(&snap_json)
            .map_err(|e| NetworkError::StoreCorrupted(format!("invalid snapshot JSON: {e}")))?;
        let stored_hash: Digest = serde_json::from_str(&hash_json)
            .map_err(|e| NetworkError::StoreCorrupted(format!("invalid hash JSON: {e}")))?;
        let recomputed = snap.compute_state_hash()?;
        if stored_hash != recomputed {
            return Err(NetworkError::StoreCorrupted(
                "persisted state_hash does not match snapshot content".into(),
            ));
        }
        Ok(Some(snap))
    }

    fn write_snapshot_tx(&self, snap: &PeerStoreSnapshot) -> Result<(), NetworkError> {
        let snap_json =
            serde_json::to_string(snap).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let hash_json = serde_json::to_string(&snap.compute_state_hash()?)
            .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        self.conn
            .execute(
                "INSERT INTO peer_store_state (id, snapshot_json, state_hash_json)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                   snapshot_json = excluded.snapshot_json,
                   state_hash_json = excluded.state_hash_json",
                params![snap_json, hash_json],
            )
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        Ok(())
    }

    /// Atomically register or rotate a validator's transport peer using optimistic
    /// CAS (`expected_version`) inside `BEGIN IMMEDIATE`.
    /// Immediately revokes any prior `PeerId` bound to the same validator.
    pub fn register_or_rotate(
        &mut self,
        link: &ValidatorLink,
        expected_version: u64,
    ) -> Result<PeerStoreSnapshot, NetworkError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let (snap_json, hash_json): (String, String) = tx
            .query_row(
                "SELECT snapshot_json, state_hash_json FROM peer_store_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;

        let mut snap: PeerStoreSnapshot = serde_json::from_str(&snap_json)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let stored_hash: Digest = serde_json::from_str(&hash_json)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        if stored_hash != snap.compute_state_hash()? {
            return Err(NetworkError::StoreCorrupted("state_hash mismatch".into()));
        }
        if snap.config_version != expected_version {
            return Err(NetworkError::VersionConflict {
                expected: expected_version,
                actual: snap.config_version,
            });
        }

        link.verify(snap.epoch_id)?;
        let vid = &link.payload.validator_id;
        let Some(expected_pk) = snap.authorized_validators.get(vid) else {
            return Err(NetworkError::UnauthorizedValidator);
        };
        if *expected_pk != link.payload.validator_public_key {
            return Err(NetworkError::UnauthorizedValidator);
        }
        let new_peer = link.payload.peer_id;
        if snap.revoked_peers.contains(&new_peer) {
            return Err(NetworkError::RevokedPeer);
        }

        if let Some(old_peer) = snap.active_peers.insert(vid.clone(), new_peer) {
            if old_peer != new_peer {
                snap.revoked_peers.insert(old_peer);
            }
        }
        snap.active_transport_keys
            .insert(vid.clone(), link.payload.peer_public_key);
        snap.config_version = snap.config_version.saturating_add(1);

        let new_snap_json =
            serde_json::to_string(&snap).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let new_hash_json = serde_json::to_string(&snap.compute_state_hash()?)
            .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        tx.execute(
            "UPDATE peer_store_state SET snapshot_json = ?1, state_hash_json = ?2 WHERE id = 1",
            params![new_snap_json, new_hash_json],
        )
        .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        tx.commit()
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        Ok(snap)
    }

    /// Atomically rotate to a new epoch whitelist, revoking all prior active peer IDs.
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_authorized: BTreeMap<String, PublicKeyBytes>,
        expected_version: u64,
    ) -> Result<PeerStoreSnapshot, NetworkError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let (snap_json, hash_json): (String, String) = tx
            .query_row(
                "SELECT snapshot_json, state_hash_json FROM peer_store_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let mut snap: PeerStoreSnapshot = serde_json::from_str(&snap_json)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        let stored_hash: Digest = serde_json::from_str(&hash_json)
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        if stored_hash != snap.compute_state_hash()? {
            return Err(NetworkError::StoreCorrupted("state_hash mismatch".into()));
        }
        if snap.config_version != expected_version {
            return Err(NetworkError::VersionConflict {
                expected: expected_version,
                actual: snap.config_version,
            });
        }
        for (_, old_pid) in std::mem::take(&mut snap.active_peers) {
            snap.revoked_peers.insert(old_pid);
        }
        snap.active_transport_keys.clear();
        snap.epoch_id = new_epoch;
        snap.authorized_validators = new_authorized;
        snap.config_version = snap.config_version.saturating_add(1);

        let new_snap_json =
            serde_json::to_string(&snap).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        let new_hash_json = serde_json::to_string(&snap.compute_state_hash()?)
            .map_err(|e| NetworkError::Encoding(e.to_string()))?;
        tx.execute(
            "UPDATE peer_store_state SET snapshot_json = ?1, state_hash_json = ?2 WHERE id = 1",
            params![new_snap_json, new_hash_json],
        )
        .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        tx.commit()
            .map_err(|e| NetworkError::StoreCorrupted(e.to_string()))?;
        Ok(snap)
    }
}
