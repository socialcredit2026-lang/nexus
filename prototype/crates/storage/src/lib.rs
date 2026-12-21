//! SQLite persistence and atomic multi-object commits for NEXUS Core v0.1.
//!
//! Persists:
//! - `objects`: materialized `ObjectState` snapshots and commitments
//! - `events`: signed event outcomes and `QuorumCertificate` JSON
//! - `validator_locks`: `(validator_id, object_id, state_version) -> event_id`
//!   so validators preserve equivocation locks across restarts.

use certificates::QuorumCertificate;
use crypto::Digest;
use object_state::ObjectState;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("conflicting lock already persisted for {validator_id} at {object_id}@v{state_version}")]
    ConflictingLock {
        validator_id: String,
        object_id: String,
        state_version: u64,
    },
    #[error("invalid epoch transition: current={current}, requested_from={requested_from}, requested_to={requested_to}")]
    InvalidEpochTransition {
        current: u64,
        requested_from: u64,
        requested_to: u64,
    },
    #[error("storage integrity check failed: {0}")]
    IntegrityFailure(String),
}

/// Outcome of [`SqliteStore::apply_epoch_transition_atomic`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochTransitionApplyResult {
    /// Transition committed atomically and advanced `epoch_id`.
    Applied,
    /// Identical certificate was already applied at `to_epoch`; state left untouched.
    AlreadyApplied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub event_id: String,
    pub source_object_id: String,
    pub dest_object_id: String,
    pub amount_minor: u64,
    pub category: String,
    pub status: String,
    pub reason: Option<String>,
    pub source_new_version: Option<u64>,
    pub dest_new_version: Option<u64>,
    pub created_at_unix: u64,
}

pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS objects (
                object_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                balance_minor INTEGER NOT NULL,
                spent_today_minor INTEGER NOT NULL,
                state_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                source_object_id TEXT NOT NULL,
                dest_object_id TEXT NOT NULL,
                amount_minor INTEGER NOT NULL,
                category TEXT NOT NULL,
                status TEXT NOT NULL,
                reason TEXT,
                source_new_version INTEGER,
                dest_new_version INTEGER,
                qc_json TEXT,
                created_at_unix INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS validator_locks (
                validator_id TEXT NOT NULL,
                object_id TEXT NOT NULL,
                state_version INTEGER NOT NULL,
                event_id_json TEXT NOT NULL,
                PRIMARY KEY (validator_id, object_id, state_version)
            );

            CREATE TABLE IF NOT EXISTS consensus_meta (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn load_object(&self, object_id: &str) -> Result<Option<ObjectState>, StorageError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT state_json FROM objects WHERE object_id = ?1",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    pub fn save_object(&self, state: &ObjectState) -> Result<(), StorageError> {
        let state_json = serde_json::to_string(state)?;
        self.conn.execute(
            "INSERT INTO objects (object_id, version, balance_minor, spent_today_minor, state_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(object_id) DO UPDATE SET
               version = excluded.version,
               balance_minor = excluded.balance_minor,
               spent_today_minor = excluded.spent_today_minor,
               state_json = excluded.state_json",
            params![
                state.object_id,
                state.version as i64,
                state.balance_minor as i64,
                state.spent_today_minor as i64,
                state_json
            ],
        )?;
        Ok(())
    }

    /// Atomically check and persist a validator lock inside `BEGIN IMMEDIATE`.
    /// Returns `StorageError::ConflictingLock` if a different `event_id` was already
    /// locked for `(validator_id, object_id, state_version)`.
    pub fn try_lock_vote(
        &mut self,
        validator_id: &str,
        object_id: &str,
        state_version: u64,
        event_id: &Digest,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT event_id_json FROM validator_locks
                 WHERE validator_id = ?1 AND object_id = ?2 AND state_version = ?3",
                params![validator_id, object_id, state_version as i64],
                |row| row.get(0),
            )
            .optional()?;

        let ev_json = serde_json::to_string(event_id)?;
        if let Some(existing_json) = existing {
            if existing_json != ev_json {
                return Err(StorageError::ConflictingLock {
                    validator_id: validator_id.to_string(),
                    object_id: object_id.to_string(),
                    state_version,
                });
            }
            tx.commit()?;
            return Ok(());
        }

        tx.execute(
            "INSERT INTO validator_locks (validator_id, object_id, state_version, event_id_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![validator_id, object_id, state_version as i64, ev_json],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically commit a vote lock together with `last_lock` and `current_round`
    /// in a single SQLite `BEGIN IMMEDIATE` transaction (closes split-write crash window).
    /// When `unlock_deadlocked` is true (ONLY after verifying a safe-node TC), any prior
    /// uncommitted lock at `(object_id, state_version)` is replaced atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_vote_atomic<L: Serialize>(
        &mut self,
        validator_id: &str,
        object_id: &str,
        state_version: u64,
        event_id: &Digest,
        last_lock: &L,
        current_round: u64,
        unlock_deadlocked: bool,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if unlock_deadlocked {
            tx.execute(
                "DELETE FROM validator_locks
                 WHERE validator_id = ?1 AND object_id = ?2 AND state_version = ?3",
                params![validator_id, object_id, state_version as i64],
            )?;
        }

        let existing: Option<String> = tx
            .query_row(
                "SELECT event_id_json FROM validator_locks
                 WHERE validator_id = ?1 AND object_id = ?2 AND state_version = ?3",
                params![validator_id, object_id, state_version as i64],
                |row| row.get(0),
            )
            .optional()?;

        let ev_json = serde_json::to_string(event_id)?;
        if let Some(existing_json) = existing {
            if existing_json != ev_json {
                return Err(StorageError::ConflictingLock {
                    validator_id: validator_id.to_string(),
                    object_id: object_id.to_string(),
                    state_version,
                });
            }
        } else {
            tx.execute(
                "INSERT INTO validator_locks (validator_id, object_id, state_version, event_id_json)
                 VALUES (?1, ?2, ?3, ?4)",
                params![validator_id, object_id, state_version as i64, ev_json],
            )?;
        }

        let lock_json = serde_json::to_string(last_lock)?;
        tx.execute(
            "INSERT INTO consensus_meta (key, value_json) VALUES ('last_lock', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![lock_json],
        )?;

        let round_json = serde_json::to_string(&current_round)?;
        tx.execute(
            "INSERT INTO consensus_meta (key, value_json) VALUES ('current_round', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![round_json],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// Release a deadlocked version lock ONLY after verifying a TimeoutCertificate
    /// whose `highest_qc_state_version` confirms no commit exists for that version.
    pub fn release_lock_on_tc(
        &self,
        validator_id: &str,
        object_id: &str,
        state_version: u64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM validator_locks
             WHERE validator_id = ?1 AND object_id = ?2 AND state_version = ?3",
            params![validator_id, object_id, state_version as i64],
        )?;
        Ok(())
    }

    pub fn save_validator_lock(
        &self,
        validator_id: &str,
        object_id: &str,
        state_version: u64,
        event_id: &Digest,
    ) -> Result<(), StorageError> {
        let ev_json = serde_json::to_string(event_id)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO validator_locks (validator_id, object_id, state_version, event_id_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![validator_id, object_id, state_version as i64, ev_json],
        )?;
        Ok(())
    }

    pub fn load_validator_locks(
        &self,
        validator_id: &str,
    ) -> Result<BTreeMap<(String, u64), Digest>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT object_id, state_version, event_id_json
             FROM validator_locks WHERE validator_id = ?1",
        )?;
        let rows = stmt.query_map(params![validator_id], |row| {
            let object_id: String = row.get(0)?;
            let version: i64 = row.get(1)?;
            let event_id_json: String = row.get(2)?;
            Ok((object_id, version as u64, event_id_json))
        })?;
        let mut locks = BTreeMap::new();
        for row in rows {
            let (object_id, version, event_id_json) = row?;
            let digest: Digest = serde_json::from_str(&event_id_json)?;
            locks.insert((object_id, version), digest);
        }
        Ok(locks)
    }

    /// Atomically commit a multi-object transfer (`source` debit + `dest` credit)
    /// along with the event record, QuorumCertificate, and validator locks.
    ///
    /// Either every write succeeds together or the entire SQLite transaction rolls back.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_atomic_transfer(
        &mut self,
        source: &ObjectState,
        dest: &ObjectState,
        event_id_hex: &str,
        amount_minor: u64,
        category: &str,
        qc: &QuorumCertificate,
        validator_locks: &[(&str, &BTreeMap<(String, u64), Digest>)],
        created_at_unix: u64,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Update source object state
        let src_json = serde_json::to_string(source)?;
        tx.execute(
            "INSERT INTO objects (object_id, version, balance_minor, spent_today_minor, state_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(object_id) DO UPDATE SET
               version = excluded.version,
               balance_minor = excluded.balance_minor,
               spent_today_minor = excluded.spent_today_minor,
               state_json = excluded.state_json",
            params![
                source.object_id,
                source.version as i64,
                source.balance_minor as i64,
                source.spent_today_minor as i64,
                src_json
            ],
        )?;

        // 2. Update destination object state
        let dst_json = serde_json::to_string(dest)?;
        tx.execute(
            "INSERT INTO objects (object_id, version, balance_minor, spent_today_minor, state_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(object_id) DO UPDATE SET
               version = excluded.version,
               balance_minor = excluded.balance_minor,
               spent_today_minor = excluded.spent_today_minor,
               state_json = excluded.state_json",
            params![
                dest.object_id,
                dest.version as i64,
                dest.balance_minor as i64,
                dest.spent_today_minor as i64,
                dst_json
            ],
        )?;

        // 3. Persist event & Quorum Certificate
        let qc_json = serde_json::to_string(qc)?;
        tx.execute(
            "INSERT INTO events (
                event_id, source_object_id, dest_object_id, amount_minor, category,
                status, reason, source_new_version, dest_new_version, qc_json, created_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'committed', NULL, ?6, ?7, ?8, ?9)",
            params![
                event_id_hex,
                source.object_id,
                dest.object_id,
                amount_minor as i64,
                category,
                source.version as i64,
                dest.version as i64,
                qc_json,
                created_at_unix as i64
            ],
        )?;

        // 4. Persist validator equivocation locks
        for (validator_id, locks) in validator_locks {
            for ((obj_id, ver), ev_id) in *locks {
                let ev_json = serde_json::to_string(ev_id)?;
                tx.execute(
                    "INSERT OR IGNORE INTO validator_locks (validator_id, object_id, state_version, event_id_json)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![validator_id, obj_id, *ver as i64, ev_json],
                )?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    pub fn record_non_committed_event(
        &self,
        event_id_hex: &str,
        source_object_id: &str,
        dest_object_id: &str,
        amount_minor: u64,
        category: &str,
        status: &str,
        reason: &str,
        created_at_unix: u64,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO events (
                event_id, source_object_id, dest_object_id, amount_minor, category,
                status, reason, source_new_version, dest_new_version, qc_json, created_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, NULL, ?8)",
            params![
                event_id_hex,
                source_object_id,
                dest_object_id,
                amount_minor as i64,
                category,
                status,
                reason,
                created_at_unix as i64
            ],
        )?;
        Ok(())
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<EventRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT event_id, source_object_id, dest_object_id, amount_minor, category,
                    status, reason, source_new_version, dest_new_version, created_at_unix
             FROM events ORDER BY seq DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(EventRecord {
                event_id: row.get(0)?,
                source_object_id: row.get(1)?,
                dest_object_id: row.get(2)?,
                amount_minor: row.get::<_, i64>(3)? as u64,
                category: row.get(4)?,
                status: row.get(5)?,
                reason: row.get(6)?,
                source_new_version: row.get::<_, Option<i64>>(7)?.map(|v| v as u64),
                dest_new_version: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                created_at_unix: row.get::<_, i64>(9)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_consensus_meta<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StorageError> {
        let json = serde_json::to_string(value)?;
        self.conn.execute(
            "INSERT INTO consensus_meta (key, value_json) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![key, json],
        )?;
        Ok(())
    }

    pub fn load_consensus_meta<T: for<'de> Deserialize<'de>>(
        &self,
        key: &str,
    ) -> Result<Option<T>, StorageError> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT value_json FROM consensus_meta WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        match json {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    /// Atomically persist both source & destination replicated objects plus consensus metadata.
    pub fn commit_replicated_pair(
        &mut self,
        source: &ObjectState,
        dest: &ObjectState,
        current_round: u64,
        highest_qc: &QuorumCertificate,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for obj in [source, dest] {
            let state_json = serde_json::to_string(obj)?;
            tx.execute(
                "INSERT INTO objects (object_id, version, balance_minor, spent_today_minor, state_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(object_id) DO UPDATE SET
                   version = excluded.version,
                   balance_minor = excluded.balance_minor,
                   spent_today_minor = excluded.spent_today_minor,
                   state_json = excluded.state_json",
                params![
                    obj.object_id,
                    obj.version as i64,
                    obj.balance_minor as i64,
                    obj.spent_today_minor as i64,
                    state_json
                ],
            )?;
        }
        let round_json = serde_json::to_string(&current_round)?;
        tx.execute(
            "INSERT INTO consensus_meta (key, value_json) VALUES ('current_round', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![round_json],
        )?;
        let qc_json = serde_json::to_string(highest_qc)?;
        tx.execute(
            "INSERT INTO consensus_meta (key, value_json) VALUES ('highest_qc', ?1)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
            params![qc_json],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn journal_mode(&self) -> Result<String, StorageError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        Ok(mode)
    }

    pub fn synchronous_mode(&self) -> Result<i64, StorageError> {
        let mode: i64 = self
            .conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))?;
        Ok(mode)
    }

    /// Run `PRAGMA wal_checkpoint(FULL)` and return `(busy, log_frames, checkpointed_frames)`.
    pub fn checkpoint_wal_full(&self) -> Result<(i64, i64, i64), StorageError> {
        let res = self
            .conn
            .query_row("PRAGMA wal_checkpoint(FULL)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        Ok(res)
    }

    /// Verify B-tree and page consistency with `PRAGMA integrity_check`.
    pub fn verify_integrity(&self) -> Result<(), StorageError> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result.eq_ignore_ascii_case("ok") {
            Ok(())
        } else {
            Err(StorageError::IntegrityFailure(result))
        }
    }

    /// Verify that persisted `epoch_history` forms a contiguous, rollback-free chain
    /// matching `epoch_id` (and fails closed on corrupted JSON, gaps, or duplicates).
    pub fn verify_epoch_history_chain(&self) -> Result<usize, StorageError> {
        let current_epoch = self.load_epoch_id()?;
        let history: Vec<serde_json::Value> = self
            .load_consensus_meta("epoch_history")?
            .unwrap_or_default();

        if current_epoch == 0 && history.is_empty() {
            return Ok(0);
        }
        if history.len() as u64 != current_epoch {
            return Err(StorageError::IntegrityFailure(format!(
                "epoch_history length {} does not match persisted epoch_id {}",
                history.len(),
                current_epoch
            )));
        }

        let mut prev_to_hash: Option<serde_json::Value> = None;
        for (idx, item) in history.iter().enumerate() {
            let payload = item.get("payload").unwrap_or(item);
            let from_epoch = payload
                .get("from_epoch")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| {
                    StorageError::IntegrityFailure(format!("missing from_epoch at index {idx}"))
                })?;
            let to_epoch = payload
                .get("to_epoch")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| {
                    StorageError::IntegrityFailure(format!("missing to_epoch at index {idx}"))
                })?;
            let expected_from = idx as u64;
            let expected_to = expected_from.saturating_add(1);
            if from_epoch != expected_from || to_epoch != expected_to {
                return Err(StorageError::IntegrityFailure(format!(
                    "non-contiguous epoch_history at index {idx}: got {from_epoch}->{to_epoch}, expected {expected_from}->{expected_to}"
                )));
            }
            if let (Some(prev_h), Some(curr_from_h)) = (prev_to_hash.as_ref(), payload.get("from_committee_hash")) {
                if prev_h != curr_from_h {
                    return Err(StorageError::IntegrityFailure(format!(
                        "committee_hash discontinuity at index {idx}"
                    )));
                }
            }
            prev_to_hash = payload.get("to_committee_hash").cloned();
        }
        Ok(history.len())
    }

    pub fn load_epoch_id(&self) -> Result<u64, StorageError> {
        Ok(self.load_consensus_meta::<u64>("epoch_id")?.unwrap_or(0))
    }

    /// Atomically apply a verified `EpochTransitionCertificate`:
    /// - rejects stale/wrong `expected_from_epoch`
    /// - rejects epoch jumps (`to_epoch > current + 1`) and rollbacks (`to_epoch <= current`)
    /// - updates `epoch_id`, resets `current_round = 0`, and records `committee_hash` + ETC JSON
    ///   in a single `BEGIN IMMEDIATE` transaction.
    pub fn apply_epoch_transition(
        &mut self,
        expected_from_epoch: u64,
        to_epoch: u64,
        committee_hash_hex: &str,
        etc_json: &str,
    ) -> Result<(), StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_json: Option<String> = tx
            .query_row(
                "SELECT value_json FROM consensus_meta WHERE key = 'epoch_id'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let current: u64 = match current_json {
            Some(s) => serde_json::from_str(&s)?,
            None => 0,
        };
        if current != expected_from_epoch || to_epoch != current.saturating_add(1) {
            return Err(StorageError::InvalidEpochTransition {
                current,
                requested_from: expected_from_epoch,
                requested_to: to_epoch,
            });
        }

        let epoch_json = serde_json::to_string(&to_epoch)?;
        let round_json = serde_json::to_string(&0u64)?;
        let hash_json = serde_json::to_string(&committee_hash_hex)?;
        let etc_meta_json = serde_json::to_string(&etc_json)?;

        for (k, v) in [
            ("epoch_id", epoch_json),
            ("current_round", round_json),
            ("committee_hash", hash_json),
            ("last_etc_json", etc_meta_json),
        ] {
            tx.execute(
                "INSERT INTO consensus_meta (key, value_json) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![k, v],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// Atomically apply an already-verified `EpochTransitionCertificate` and rotate
    /// committee metadata inside a SINGLE SQLite `BEGIN IMMEDIATE` transaction.
    ///
    /// Guarantees all-or-nothing persistence across:
    /// `epoch_id`, `active_committee_keys`, `prev_committee_keys`, `epoch_history`,
    /// `committee_hash`, `last_etc_json`, `current_round` (reset to 0), and `highest_qc` (cleared).
    ///
    /// Idempotent: replaying the exact same `etc_json` at the current `to_epoch`
    /// returns `Ok(EpochTransitionApplyResult::AlreadyApplied)` with zero state change.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_epoch_transition_atomic<K: Serialize + for<'de> Deserialize<'de>, E: Serialize + for<'de> Deserialize<'de>>(
        &mut self,
        expected_from_epoch: u64,
        to_epoch: u64,
        current_committee_keys: &K,
        new_committee_keys: &K,
        to_committee_hash_hex: &str,
        etc: &E,
        etc_json: &str,
    ) -> Result<EpochTransitionApplyResult, StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let current_json: Option<String> = tx
            .query_row(
                "SELECT value_json FROM consensus_meta WHERE key = 'epoch_id'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let current: u64 = match current_json {
            Some(s) => serde_json::from_str(&s)?,
            None => 0,
        };

        // Idempotency check: exact same ETC already committed for current epoch.
        if current == to_epoch {
            let last_etc_meta: Option<String> = tx
                .query_row(
                    "SELECT value_json FROM consensus_meta WHERE key = 'last_etc_json'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(meta_json) = last_etc_meta {
                let stored_etc: String = serde_json::from_str(&meta_json)?;
                if stored_etc == etc_json {
                    tx.commit()?;
                    return Ok(EpochTransitionApplyResult::AlreadyApplied);
                }
            }
        }

        if current != expected_from_epoch || to_epoch != current.saturating_add(1) {
            return Err(StorageError::InvalidEpochTransition {
                current,
                requested_from: expected_from_epoch,
                requested_to: to_epoch,
            });
        }

        // Load existing history inside the SAME transaction so concurrent calls cannot lose entries.
        let history_meta: Option<String> = tx
            .query_row(
                "SELECT value_json FROM consensus_meta WHERE key = 'epoch_history'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let mut history: Vec<serde_json::Value> = match history_meta {
            Some(s) => serde_json::from_str(&s)?,
            None => Vec::new(),
        };
        history.push(serde_json::to_value(etc)?);

        // Preserve previous committee keys directly from SQLite if present, otherwise use caller's verified current keys.
        let prev_keys_json: String = match tx
            .query_row(
                "SELECT value_json FROM consensus_meta WHERE key = 'active_committee_keys'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            Some(existing_active) => existing_active,
            None => serde_json::to_string(current_committee_keys)?,
        };

        let new_keys_json = serde_json::to_string(new_committee_keys)?;
        let history_json = serde_json::to_string(&history)?;
        let epoch_json = serde_json::to_string(&to_epoch)?;
        let round_json = serde_json::to_string(&0u64)?;
        let hash_json = serde_json::to_string(&to_committee_hash_hex)?;
        let etc_meta_json = serde_json::to_string(&etc_json)?;

        for (k, v) in [
            ("epoch_id", epoch_json),
            ("active_committee_keys", new_keys_json),
            ("prev_committee_keys", prev_keys_json),
            ("epoch_history", history_json),
            ("committee_hash", hash_json),
            ("last_etc_json", etc_meta_json),
            ("current_round", round_json),
        ] {
            tx.execute(
                "INSERT INTO consensus_meta (key, value_json) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json",
                params![k, v],
            )?;
        }

        // Clear previous epoch's highest_qc so stale QCs cannot leak into the new epoch.
        tx.execute("DELETE FROM consensus_meta WHERE key = 'highest_qc'", [])?;

        tx.commit()?;
        Ok(EpochTransitionApplyResult::Applied)
    }

    pub fn reset_all(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "DELETE FROM events; DELETE FROM validator_locks; DELETE FROM objects; DELETE FROM consensus_meta;",
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use certificates::{LocalCommittee, ValidatorNode};
    use crypto::keypair_from_seed;
    use event_model::{EventBody, TransferOp, PROTOCOL_VERSION};
    use policy_engine::AgentPolicy;
    use std::collections::BTreeSet;

    #[test]
    fn atomic_multi_object_commit_persists_both_wallets_and_locks() {
        let mut store = SqliteStore::open_in_memory().unwrap();
        let (sk_a, pk_a) = keypair_from_seed([1u8; 32]);
        let (_, pk_b) = keypair_from_seed([2u8; 32]);

        let mut wallet_a = ObjectState::new("wallet:agent-A", pk_a, "TEST-USD", 10_000);
        let mut wallet_b = ObjectState::new("wallet:agent-B", pk_b, "TEST-USD", 0);
        store.save_object(&wallet_a).unwrap();
        store.save_object(&wallet_b).unwrap();

        let policy = AgentPolicy {
            policy_id: "policy:v1".into(),
            asset: "TEST-USD".into(),
            daily_limit_minor: 10_000,
            per_transaction_limit_minor: 2_000,
            allowed_categories: BTreeSet::from(["api".to_string()]),
            allow_unknown_recipients: false,
            allowed_recipients: BTreeSet::from(["agent-B".to_string()]),
            human_approval_above_minor: 1_000,
            expires_at_unix: 2_000_000_000,
        };

        let mut committee = LocalCommittee::new(
            vec![
                ValidatorNode::new("V1", [11u8; 32]),
                ValidatorNode::new("V2", [12u8; 32]),
                ValidatorNode::new("V3", [13u8; 32]),
                ValidatorNode::new("V4", [14u8; 32]),
            ],
            1,
        );

        let operation = TransferOp {
            recipient: "agent-B".into(),
            asset: "TEST-USD".into(),
            amount_minor: 750,
            category: "api".into(),
        };
        let payload_commitment = operation.commitment().unwrap();
        let policy_commitment = policy.commitment().unwrap();
        let ev = EventBody {
            protocol_version: PROTOCOL_VERSION,
            object_id: wallet_a.object_id.clone(),
            actor_public_key: pk_a,
            operation,
            expected_state_version: wallet_a.version,
            previous_state_commitment: wallet_a.commitment().unwrap(),
            causal_references: vec![],
            payload_commitment,
            policy_id: "policy:v1".into(),
            policy_commitment,
            nonce: 1,
            timestamp_hint_unix: 1_797_786_000,
        }
        .sign(&sk_a)
        .unwrap();

        let receipt = committee.process_event(&mut wallet_a, &ev, &policy, 1_797_786_000, false);
        let qc = receipt.certificate.unwrap();

        // Credit destination wallet atomically
        wallet_b.balance_minor += 750;
        wallet_b.version += 1;
        wallet_b.last_event_id = Some(ev.event_id);

        let lock_refs: Vec<(&str, &BTreeMap<(String, u64), Digest>)> = committee
            .validators
            .iter()
            .map(|v| (v.id.as_str(), v.export_locks()))
            .collect();

        store
            .commit_atomic_transfer(
                &wallet_a,
                &wallet_b,
                "ev1",
                750,
                "api",
                &qc,
                &lock_refs,
                1_797_786_000,
            )
            .unwrap();

        let reloaded_a = store.load_object("wallet:agent-A").unwrap().unwrap();
        let reloaded_b = store.load_object("wallet:agent-B").unwrap().unwrap();
        assert_eq!(reloaded_a.balance_minor, 9_250);
        assert_eq!(reloaded_a.version, 1);
        assert_eq!(reloaded_b.balance_minor, 750);
        assert_eq!(reloaded_b.version, 1);

        let v1_locks = store.load_validator_locks("V1").unwrap();
        assert_eq!(v1_locks.get(&("wallet:agent-A".to_string(), 0)), Some(&ev.event_id));
        assert_eq!(store.list_events(10).unwrap().len(), 1);
    }
}
