# NEXUS v0.7 (Draft) — Decentralized Committee Admission & Verifiable Election Specification

**Status:** Mechanism-neutral protocol specification draft. **No implementation code yet.**  
**Base checkpoint:** `v0.6.1` (`7a89ad8`, frozen & untouched).

> **Core Problem Statement:** An `EpochTransitionCertificate` (verified in `v0.6`–`v0.6.1`) proves that the **previous** committee authorized rotating to `to_epoch = from_epoch + 1` with `to_committee_hash`. It does **not** prove that the **new** committee was legitimately elected or that it is resistant to Sybil capture. This specification defines the protocol interface and security requirements required to close that trust gap.

---

## 1. The Five Fundamental Questions

### 1.1 Participation — Who May Apply to Become a Validator?
A candidate validator submits a canonical, domain-separated `CandidateRegistration` bound to:
- `validator_id` and Ed25519 `public_key` (distinct identity per slot)
- `admission_proof` (mechanism-specific, publicly verifiable against epoch `e` state)
- `effective_epoch` (`>= e + 2` delay window to prevent last-second election grinding)
- `exit_policy` / contact metadata hash (optional, non-authoritative)

A candidate is **eligible** for epoch `e` iff its `admission_proof` satisfies the active admission rule **purely from committed, publicly verifiable state** — with zero discretionary approval by a single operator.

### 1.2 Identity & Sybil Resistance — What Makes Multiple Identities Costly?
A protocol MUST bind voting weight / committee eligibility to a resource that cannot be minted cheaply at zero marginal cost. The protocol interface abstracts this as an `AdmissionVerifier`:

```
verify_candidate(candidate, epoch_state) -> Result<Weight, AdmissionError>
```

Without a binding cost or verifiable scarcity, any adversary can spawn arbitrarily many `(validator_id, public_key)` pairs and dominate `q = 2f + 1` inside the next committee.

### 1.3 Deterministic & Verifiable Election — How Is the Committee Selected?
Given the canonical, committed eligible set `E_e` (sorted by canonical `validator_id` / `public_key` commitment) and an unbiasable epoch seed `S_e`:

```
Committee_{e+1} = Elect(E_e, S_e, target_size = 3f + 1)
committee_hash_{e+1} = H("NEXUS:COMMITTEE:v1", n, q, sorted(Committee_{e+1}))
```

Requirements on `Elect(...)`:
1. **Determinism:** Every honest node given `(E_e, S_e)` computes the **exact same** ordered committee and `committee_hash`.
2. **Public verifiability:** Any external verifier or lagging node can recompute `Elect(E_e, S_e)` without trusting any leader.
3. **Bias / grinding resistance:** The seed `S_e` MUST NOT be freely manipulable by the outgoing leader or last validator to act (e.g., threshold randomness beacon, VRF-chained commit–reveal with strict timeouts, or delayed hash of a finalized checkpoint).
4. **Weight/slot caps:** Optional per-entity or per-cluster caps (noting that soft identity caps alone do not defeat Sybil splitting).

### 1.4 Rotation, Entry, Exit, Expulsion & Replacement
Every membership change takes effect strictly at an epoch boundary (`from_epoch -> from_epoch + 1`) via the existing `EpochTransitionCertificate` mechanism:
- **Entry (Join):** A candidate registered by cutoff `C_join` enters a cooldown/delay window (`>= 1` epoch) before becoming eligible in `E_e`.
- **Voluntary Exit:** A validator submits a signed `ExitNotice`; it remains accountable (and bound by locks) until the end of the active epoch, leaving cleanly in `e + 1` with unbonding/grace delay.
- **Fault / Inactivity Expulsion:** Prolonged non-participation (missing quorum votes/timeouts across `K` epochs) can trigger verifiable replacement or weight decay in the next election.
- **Byzantine Expulsion (Equivocation Proof):** Two conflicting signed votes/proposals/timeouts for the same `(epoch_id, object_id, state_version, round)` constitute an **objective, self-contained fraud proof** (`EquivocationEvidence`). Any node can submit it to disqualify the offender from `E_{e+1}` and trigger immediate penalty rules (mechanism-dependent).
- **Safe Replacement Cap (Churn Bound):** To preserve BFT safety across transitions and prevent sudden takeover, the fraction of committee seats allowed to rotate per epoch SHOULD be bounded (e.g., at most `f` seats per transition during normal rotation).

### 1.5 Security Guarantees Under Adversarial Admission
An admission & election design MUST explicitly state its assumptions and guarantee:
1. **No unilateral committee replacement:** Neither an outgoing leader nor an operator can substitute an unauthorized committee hash.
2. **Bounded adversary power:** Provided the adversary controls less than `f / (3f + 1)` (< 1/3) of the **Sybil-resistant resource** (not merely < 1/3 of raw identities), the probability that it captures `>= f + 1` seats in any elected committee remains bounded by the election's cryptographic parameters.
3. **No retroactive election rewrite (Long-Range Safety):** Historical `EpochTransitionCertificate` chains bind `from_committee_hash -> to_committee_hash` together with the election proof `(E_e, S_e)` so old retired keys cannot rewrite history from an earlier epoch.
4. **Election-state consistency:** A node's `EpochTransitionCertificate` is only valid if `to_committee_hash` matches **both** the outgoing committee's quorum signature **and** `committee_hash(Elect(E_e, S_e))`.

---

## 2. Comparison of Sybil-Resistance Model Families

No mechanism is pre-selected (including Proof of Stake).

| Family | Sybil Cost / Anchor | Main Advantages | Primary Risks & Weaknesses | Requires Native Token? |
|---|---|---|---|---|
| **A. Economic / Stake** | Locked capital / bond subject to slashing on `EquivocationEvidence` | Directly measurable Sybil cost; clean objective slashing; fast verifiable election | Capital concentration; plutocratic governance; nothing-at-stake / long-range key compromise | Usually yes (or external collateral) |
| **B. Physical / Computational** | Verifiable compute, memory-hard PoW, or space/time proofs | No native token strictly required; open entry tied to hardware expenditure | Hardware/ASIC/cloud centralization; energy cost; harder to slash objectively without collateral | No |
| **C. Distributed Admission / Verifiable Reputation** | Web-of-trust, multi-party verifiable attestations, or stake-free institutional/community membership | Low energy; no token required; aligns with early federated or mission-driven networks | Collusion, Sybil-friendly onboarding, bootstrap centralization, governance capture | No |
| **D. Hybrid (Multi-Signal)** | Weighted combination of e.g. bounded reputation + refundable bond, or verifiable compute + uptime history | Reduces single-point failure mode of any one resource | Higher protocol complexity; harder formal analysis; weakest-signal attack surfaces | Optional |

---

## 3. First Architectural Decision (ADR — Open)

Before writing any Rust code or selecting a Sybil-resistance family, the project MUST explicitly choose one of the two governance models below:

### Option 1 — Permissionless (Objective Verifiable Criteria)
- Anyone satisfying publicly verifiable rules in `AdmissionVerifier` can register without discretionary approval from existing validators.
- **Implication:** Strongly requires an objective, unforgeable scarce resource (Family A, Family B, or a rigorous Hybrid D). Safety bounds rest on resource distribution assumptions.

### Option 2 — Distributed Permissioned (Verifiable Multi-Party Governance)
- Admission is controlled by a distributed set of independent participants via quorum-verified governance transactions (no single admin).
- **Implication:** Avoids launching a token prematurely and simplifies early adversarial testing, **but** explicitly retains a social/governance trust assumption against collusion and cartelization.

### Option 3 — Phased Transition *(Candidate Path)*
- **Phase 1 (Current → `v0.7`):** Implement the **mechanism-neutral** `AdmissionVerifier` + `Elect(E_e, S_e)` + `ElectionProof` embedded in `EpochTransitionCertificate` using **Option 2** (verifiable multi-party governance with churn bound and `EquivocationEvidence`) as the first concrete adapter.
- **Phase 2 (Later):** Swap or compose the `AdmissionVerifier` adapter with an objective permissionless resource model (Family A, B, or D) once economic/threat modeling is complete.

> **Decision status:** `ACCEPTED — Option 3 (Progressive Admission Architecture)`
>
> **Architecture:** Replaceable two-phase adapter design (never permanently permissioned by inertia):
> - **Phase A (`v0.7`):** Distributed permissioned adapter behind the abstract `AdmissionVerifier` interface (multi-party governance quorum, no single admin, deterministic `Elect(E_e, S_e)`, independently verifiable `ElectionProof`).
> - **Phase B (Permissionless Evolution):** Swap or compose `AdmissionVerifier` with objective verifiable-resource adapters without modifying consensus safety rules or mandating a native token.
>
> **Three Non-Negotiable Constraints:**
> 1. **Strict separation of admission vs. election:** Being admitted does not guarantee election; being elected does not automatically grant authority to admit others.
> 2. **Non-manipulable election seed:** `S_e` must be unpredictable before registration cutoff `C_join`, unbiasable by any single participant, and publicly verifiable after finalization.
> 3. **No retroactive election rewrite:** Once finalized for epoch `e`, neither the outgoing nor the incoming committee can retroactively alter `(E_e, S_e, Committee_{e+1})`.
>
> **Explicit Sybil Disclaimer:** Distributed permissioned governance does **not** solve Sybil resistance in general — it explicitly shifts the trust assumption to governance quorum honesty and independence.

---

## 4. Planned Protocol Extensions (No Code Yet)

Once the governance decision in Section 3 is locked:
1. Bind `election_seed: Digest` and `eligible_set_root: Digest` into `EpochTransitionPayload`.
2. Add `EquivocationEvidence` (self-contained conflicting vote/proposal proof).
3. Update `verify_epoch_transition_certificate(...)` to verify **both**:
   - Outgoing quorum signatures (`from_committee_keys`), **and**
   - `to_committee_hash == committee_hash(Elect(E_e, S_e))`.
4. Add a **TLA+ model** (`NexusAdmission.tla`) modeling honest & Byzantine candidate registration, churn bounds, election manipulation attempts, and committee capture bounds.

## 5. Planned Negative Test Matrix

| Test Case | Expected Outcome |
|---|---|
| Outgoing committee signs `to_committee_hash` that does **not** match `Elect(E_e, S_e)` | **Rejected** (prevents unauthorized committee substitution even by a rogue outgoing quorum) |
| Candidate registers after cutoff `C_join` or skips cooldown window | **Rejected** from `E_e` |
| Leader attempts to grind or replace `S_e` with an unauthorized seed | **Rejected** by deterministic seed verification |
| Sybil attacker spawns `100` zero-cost identities under the same admission budget | **Rejected** / total weight capped by verified resource |
| Rotation attempts to replace `> max_churn` seats in one epoch | **Rejected** |
| Byzantine validator submits conflicting votes for same `(epoch, object, version, round)` | `EquivocationEvidence` verifies and disqualifies the offender for `e + 1` |
| Historical epoch-0 keys attempt to sign a competing chain at epoch `e >= 2` | **Rejected** by continuous `EpochTransitionCertificate` + `election_seed` chain |
