# NEXUS Core v0.6.1 — SQLite Durability & Platform Matrix

SQLite persistence in `crates/storage/src/lib.rs` configures:
- `journal_mode = WAL`
- `synchronous = FULL` (`PRAGMA synchronous == 2`)
- `TransactionBehavior::Immediate` for atomic state/lock/epoch commits (`commit_vote_atomic`, `commit_replicated_pair`, `commit_atomic_transfer`, `apply_epoch_transition_atomic`).

## Three Levels of Durability Assurance

| Level | Guarantee | Verification Status (`v0.6.1`) |
|---|---|---|
| **1. Logical SQLite Atomicity** | All-or-nothing commit/rollback inside `BEGIN IMMEDIATE` across `epoch_id`, `active_committee_keys`, `prev_committee_keys`, `epoch_history`, `committee_hash`, `current_round`, `highest_qc` | **Verified** via mid-transaction SQLite `ABORT` trigger fault injection (`durability.rs`) |
| **2. Process Crash Consistency** | Process `kill()`, repeated close/reopen cycles, and torn trailing `-wal` frame recovery without partial state or lost vote locks | **Verified** (`epoch_rotation_live.rs`, `durability.rs`, `conformance.rs`) |
| **3. Physical Power-Loss Durability** | Sudden kernel panic, power cut, controller/SSD volatile write-cache loss | **NOT proven in software tests alone** — depends on OS/filesystem/hardware below |

## Platform Durability Matrix

| Platform / Filesystem | SQLite Flush Call | Notes & Caveats |
|---|---|---|
| **Windows 11 / NTFS** *(current dev/test host)* | `FlushFileBuffers` | Tested for `WAL`, `synchronous=FULL`, `wal_checkpoint(FULL)`, and `integrity_check`. Real power-loss safety still requires NVMe/SSD power-loss protection or disabled volatile write cache. |
| **Linux / ext4, XFS** *(target validator host)* | `fsync` / `fdatasync` | Requires standard barriers enabled (`barrier=1` / no `nobarrier`). Not yet executed in CI on Linux. |
| **macOS / APFS** | `F_FULLFSYNC` (when enabled) | `fsync` alone may only flush to drive cache; `PRAGMA fullfsync = ON` recommended for production deployments. |

## Explicit Fail-Closed Rules
- Any SQLite error during vote locking, timeout round advance, or epoch transition returns `Err` / `HTTP 503` without mutating in-memory state.
- `verify_epoch_history_chain()` rejects gaps, duplicate entries, non-consecutive epoch steps, and `committee_hash` discontinuities.
- `verify_integrity()` exposes `PRAGMA integrity_check`; `checkpoint_wal_full()` exposes `PRAGMA wal_checkpoint(FULL)`.
- No external process may modify, truncate, or delete `.db-wal` / `.db-shm` sidecar files while the validator is running.
