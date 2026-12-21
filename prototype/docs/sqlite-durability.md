# NEXUS Core v0.5 — SQLite Durability & Filesystem Assumptions

SQLite persistence in `crates/storage/src/lib.rs` configures:
- `journal_mode = WAL`
- `synchronous = FULL`
- `TransactionBehavior::Immediate` for atomic state/lock/metadata commits (`commit_vote_atomic`, `commit_replicated_pair`, `commit_atomic_transfer`).

## What Is Guaranteed
- **Process crash atomicity:** If the `validator-node` or `agent-api` process exits or is killed between individual SQL statements inside a transaction, SQLite rolls back the entire transaction upon reopening. No partial `last_lock` / `current_round` / `objects` split state is visible.
- **No silent write failures:** Callers fail closed (`HTTP 503` / `Err`) whenever SQLite returns an error.

## What Depends on OS, Filesystem, and Hardware
The disk restart test (`scenario_5_disk_restart_recovers_all_durable_consensus_state`) closes and reopens the database file normally. It does **not** by itself prove durability under sudden OS panic or power loss. Actual crash-safety under power loss additionally depends on:
1. The OS faithfully honoring `fsync` / `FlushFileBuffers` calls on both `.db` and `.db-wal`.
2. The filesystem preserving write-ordering and directory-entry durability on file creation/checkpoint.
3. The storage device (SSD/NVMe/HDD) actually flushing volatile write caches to non-volatile media when requested.
4. No external process modifying, truncating, or deleting the `.db-wal` / `.db-shm` sidecar files while the node runs.
5. Proper `WAL` checkpointing and disk-space monitoring (`SQLITE_FULL` causes fail-closed `HTTP 503` halts).
