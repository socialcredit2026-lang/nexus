# NEXUS v0.5 — Rust ↔ TLA+ Conformance Matrix & Baseline

> **Baseline status:** Experimental research prototype. **NOT** production-ready.
> **TLC version:** `TLC2 Version 2026.12.16.022133 (rev: 7c00e6c)`
> **TLC result:** `NexusConsensus_Fast.cfg` — **5,278,025** states generated, **362,784** distinct, depth **20**, **0 errors** (`results/v0.5-fast-check.txt`).
> **Rust tests:** `cargo test --workspace` — **19/19 passed**, 0 warnings.

## 1. Frozen File Hashes (SHA-256)

| File | SHA-256 |
|---|---|
| `formal/NexusConsensus.tla` | `21C3F8A46F3FEF32D21A5E6C33AB24C21625059FE057EEA61BA6119ECA960C02` |
| `formal/NexusConsensus.cfg` | `7413216444BB60672762A89A4D046F2F9D081627062E5AE3DE64CE6B93D19F55` |
| `formal/NexusConsensus_Fast.cfg` | `BAB5D1F46F7273AE9EB27A9137D133A1DDD481349EF21755614E1453E04D8773` |
| `formal/NexusConsensus_Extended.cfg` | `4F132318B9988B0F9B9703A9F9A1641BA0913BCA5450360B155D82A1276731A3` |
| `crates/certificates/src/lib.rs` | `4E3FE731BB324F6CD811EE0B705D67F34CEE14FB0E251F72248EC210C0270C40` |
| `crates/validator-node/src/main.rs` | `067060169394B979A75894478ABC934360790C9CDA5CEAEDD625FD5D818FC874` |
| `crates/certificates/tests/adversarial.rs` | `63ADA0F6EA31F06B01CF29126975F275EB8996CBFBE58F07DD2CE58A67406A43` |

## 2. TLA+ ↔ Rust Conformance Matrix

| TLA+ Action / Invariant | Rust Implementation | Verification / Test | Known Divergence |
|---|---|---|---|
| `QuorumIntersection` | `trusted_quorum()` in `crates/certificates/src/lib.rs` | `rejects_forged_low_quorum_threshold` | Exact match for `n = 3f + 1`, `q = 2f + 1` |
| `HonestVote` & `SafeToVote` | `vote_handler()` (`POST /vote`) + `prepare_atomic_vote_for_round()` | `double_spend_race_conflicts_second_event`, `cluster-demo` Split-Brain | Rust also checks `SignedProposal`, `AgentPolicy`, `payload_commitment`, `policy_commitment`, `causal_references` |
| `HonestNonEquivocation` | `try_lock_vote()` (SQLite `BEGIN IMMEDIATE`) before returning vote | `NexusConsensus_NEG.tla`, `cluster-demo` crash/restart cross-vote `HTTP 409` | Exact durable lock-before-vote match |
| `SendTimeout` | `timeout_handler()` (`POST /timeout`) + `sign_timeout_vote_with_lock()` | `tc_rejects_conflicting_locked_events_at_same_round` | Rust persists `current_round := r + 1` before returning signature; mid-write crash injection not yet tested |
| `FormTC` (`noConflict`) | `verify_timeout_certificate()` + `highest_qc_from_tc()` | `tc_detects_conflicting_qcs_at_same_round`, `tc_rejects_conflicting_locked_events_at_same_round` | Fails closed on conflicting QCs **and** conflicting `locked_event` at same `(ver, r)`; cross-version ancestry still open |
| `FormQC` | `verify_certificate_for_object()` | `qc_rejects_object_scope_and_committee_replay`, `parent_qc_commitment_binds_causal_ancestry` | `parent_qc_commitment` enforced on `v > 0`; TLA+ model currently checks `MaxVersion = 1` |
| `Commit` & `CommitSafety` | `commit_handler()` (`POST /commit`) + `commit_replicated_pair()` | `cluster-demo` Scenarios 1–4 + Split-Brain recovery | Local SQLite atomicity covers both wallets on one node; cross-committee distributed atomicity not implemented |
| `CrashAndRestart` | `SqliteStore::open()` reloads `objects`, `validator_locks`, `current_round`, `highest_qc`, `last_lock` | `cluster-demo` Scenario 4 (`V3`, `V4`) & Split-Brain (`V1`) | `last_lock` reloaded in memory; no formal crash-injection harness across every write boundary yet |

## 3. Subtle Divergences & Next Targets
1. **Cross-version QC ancestry in TLA+:** Extend `NexusConsensus.tla` to `MaxVersion >= 2` with explicit `parent_qc_commitment` links.
2. **Crash injection:** Inject faults between lock write, `last_lock` write, `current_round` advance, signing, and HTTP response.
3. **Liveness under GST:** Add temporal properties (`<>`) to `NexusConsensus.tla` under explicit fairness and partial-synchrony assumptions.
4. **Epoch & deterministic time:** Add `epoch_id` to all signed wire payloads and define bounded clock skew / daily rollover rules.
