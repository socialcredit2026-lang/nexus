# NEXUS v0.5 — Formal Verification Draft (TLA+)

This directory holds the standalone mathematical model for **NEXUS Core v0.5** (`v0.4 Frozen Draft` remains untouched).

## Files
- `NexusConsensus.tla`: TLA+ state machine modeling `n = 3f + 1`, `q = 2f + 1`, asynchronous messages, Byzantine equivocation, durable crash/restart, `QC`, `TC`, `SafeToVote`, and `CommitSafety`.
- `NexusConsensus.cfg`: Initial finite configuration (`V1..V4`, `Byzantine = {V4}`, `F = 1`, `QuorumSize = 3`, `Events = {A, B}`, `MaxRound = 2`, `MaxVersion = 1`).
- `NexusConsensus_Extended.cfg`: Extended configuration (`MaxRound = 3`, `MaxVersion = 2`) to explore cross-version QC interactions.

## Status
> **Draft — NOT yet model-checked.** `java` is available on this machine, but `tla2tools.jar` / `tlc` and `apalache-mc` are not yet installed.

## Running with TLC (`tla2tools.jar`)
```powershell
# Initial config
java -cp tla2tools.jar tlc2.TLC -config NexusConsensus.cfg NexusConsensus.tla

# Extended multi-version config
java -cp tla2tools.jar tlc2.TLC -config NexusConsensus_Extended.cfg NexusConsensus.tla
```

## Negative Test (Required Before Declaring v0.5 Verified)
Temporarily comment out `~HasVotedAt(v, ver, r)` (or the `locked[v]` guard) in `SafeToVote` and re-run TLC: TLC **must** report an invariant violation (`HonestNonEquivocation` or `CommitSafety`) and save the counterexample trace.

## Running with Apalache (symbolic model checker)
```powershell
apalache-mc check --config=NexusConsensus.cfg --inv=CommitSafety NexusConsensus.tla
```

## Next Formal Step
Add `parent_qc_commitment` causal ancestry across `MaxVersion >= 2`, split durable vs. volatile validator state in `CrashAndRestart`, and add explicit fairness/GST assumptions for **Liveness** (`<> \E v \in Honest : committed[v] /= {}`).
