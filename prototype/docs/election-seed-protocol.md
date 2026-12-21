# NEXUS v0.7 — Election Seed Generation Protocol

**Status:** Draft specification for `crates/admission` (Phase A).  
**Frozen baselines:** `v0.5`, `v0.6`, `v0.6.1` untouched.

> **Core Risk:** A deterministic function `Elect(E_e, S_e)` is NOT bias-resistant by itself. If any single participant can choose, grind, or withhold inputs to `S_e` after seeing others' contributions, it can skew committee selection.

---

## 1. Seven-Step Protocol Lifecycle

### 1. Immutable Registration Cutoff (`C_join`)
- Before any random contribution is opened, the active committee finalizes `eligible_set = sorted(admitted_candidates)` and commits:
  `eligible_set_root = H("NEXUS:ELIGIBLE:v1", epoch_id, sorted(candidates))`
- No candidate registration or removal is accepted for epoch `e -> e+1` after `C_join`.

### 2. Commit Phase (`SeedCommit`)
- During the commit window, each authorized contributor `i` (from the active committee for epoch `e`) samples a secret 32-byte entropy value `r_i` and publishes a signed, domain-separated commitment:
  `commit_i = H("NEXUS:SEED_COMMIT:v1", epoch_id, contributor_id, r_i)`
- Only the **first** valid commit per `(epoch_id, contributor_id)` is accepted (duplicates rejected).

### 3. Verifiable Reveal Phase (`SeedReveal`)
- Only **after** the commit window closes, each contributor `i` publishes its signed `SeedReveal { epoch_id, contributor_id, entropy: r_i }`.
- A reveal is valid **iff**:
  1. `contributor_id` submitted a `SeedCommit` during Phase 2,
  2. `H("NEXUS:SEED_COMMIT:v1", epoch_id, contributor_id, r_i) == commit_i`, and
  3. the contributor's Ed25519 signature verifies over domain `NEXUS:SEED_REVEAL:v1`.

### 4. Rules for Missing or Invalid Reveals
- An invalid reveal (commitment mismatch or bad signature) is **rejected** and treated as a missing reveal (and may be logged as a fault/inactivity signal).
- Missing reveals after the reveal timeout `T_reveal` do **not** stall the epoch transition forever: they are excluded from the entropy fold, and their omission is deterministically recorded in the `ElectionProof` contributor bitmap.
- **Minimum quorum:** At least `q = 2f + 1` valid commits AND at least `f + 1` valid reveals are required (with `f + 1`, at least one honest contributor is present when at most `f` validators are Byzantine).

### 5. Deterministic Final Seed Derivation
Given the canonically sorted list of valid reveals `[(id_1, r_1), ..., (id_k, r_k)]` and the frozen `eligible_set_root`:
```
S_e = H("NEXUS:SEED_FINAL:v1", epoch_id, eligible_set_root, prev_epoch_seed, sorted_reveals)
```
Binding `eligible_set_root` and `prev_epoch_seed` guarantees cross-epoch domain separation and prevents replaying an old seed into a different candidate set.

### 6. Last-Revealer Bias Resistance — Explicit Limitation
- **Honest caveat:** Plain commit–reveal provides **unpredictability before `C_join`**, NOT full last-revealer bias resistance! The last Byzantine validator to reveal can still evaluate **two** outcomes: reveal `r_k` or withhold `r_k` (obtaining 1 bit of grinding power per withheld Byzantine contributor).
- **Phase A mitigation (`v0.7`):**
  1. Requiring `>= f + 1` reveals guarantees at least one honest entropy input.
  2. Withholding a committed reveal is publicly attributable and can disqualify the validator from the next eligible set.
- **Phase B upgrade path (future):** Replace or wrap the seed source behind the same `ElectionProof` interface with a **threshold randomness beacon (t-of-n threshold signatures / VRF)** so that no single last revealer can abort or choose between revealing vs. withholding.

### 7. Deterministic Recovery on Unavailability
- If fewer than `f + 1` reveals arrive before `T_reveal`, the protocol falls back deterministically to:
  `S_e_fallback = H("NEXUS:SEED_FALLBACK:v1", epoch_id, eligible_set_root, prev_epoch_seed, commit_root)`
  where `commit_root` binds the already-sealed commitments from Phase 2.
- Because `commit_root` is frozen before reveals begin, even complete withholding stalls cannot let any attacker pick an arbitrary seed; recovery remains deterministic and publicly verifiable.
