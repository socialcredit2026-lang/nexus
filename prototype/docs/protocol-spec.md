# NEXUS Core v0.4 — Protocol Specification (Frozen Draft)

> **Status:** Preliminary research specification aligned 1:1 with `prototype/` Rust workspace.
> **NOT** formally verified, **NOT** independently audited, **NOT** production-ready.

## 1. System Model & Assumptions

- **Committee:** Fixed set of $n = 3f + 1$ validators with independent Ed25519 signing keys.
- **Fault threshold:** At most $f$ Byzantine validators. Quorum size is computed strictly from trusted committee configuration: $q = 2f + 1$.
- **Quorum intersection:** Any two quorums $Q_1, Q_2$ satisfy $|Q_1 \cap Q_2| \ge 2q - n = f + 1$, which guarantees at least **1 honest validator** in the intersection when at most $f$ are Byzantine.
  > **Important distinction:** Quorum intersection alone does **not** prove safety. Safety requires the conjunction of four distinct properties:
  > 1. *Quorum intersection* ($|Q_1 \cap Q_2| \ge f + 1$).
  > 2. *Honest-validator non-equivocation* (durable lock-before-vote prevents an honest node from signing conflicting votes in the same round).
  > 3. *Safe-node rule* (unlocking/advancing rounds respects the highest verified QC and its causal ancestry).
  > 4. *Commit safety* (no two incompatible transitions can both satisfy the formal definition of `Commit`).
- **Timing model:** Partial synchrony required for **liveness**; **safety** holds regardless of message delays or partitions.
- **Cryptography:**
  - Signatures: Ed25519 (RFC 8032) with explicit domain separation (`DOMAIN || 0x00 || canonical_bytes`).
  - Hashing: BLAKE3.
  - Encoding: Deterministic CBOR (`ciborium`, shortest-length integer/string vectors checked against RFC 8949 §4.2.1).

## 2. Domain Separators

| Purpose | Domain Separator |
|---|---|
| Signed Event | `NEXUS:EVENT:v1` |
| Operation Payload Commitment | `NEXUS:PAYLOAD:v1` |
| Object State Commitment | `NEXUS:STATE:v1` |
| Policy Commitment | `NEXUS:POLICY:v1` |
| Leader Proposal | `NEXUS:PROPOSAL:v1` |
| Validator Vote | `NEXUS:VOTE:v1` |
| Timeout / View-Change Vote | `NEXUS:TIMEOUT:v1` |
| Human Approval Signature | `NEXUS:APPROVAL:v1` |

## 3. Core Rules

### 3.1 Event Validity (`validate_transition`)
An event `e` on state `S_v` with policy `P` is valid iff:
1. `e.body.protocol_version == 1`.
2. `e.body.payload_commitment == H("NEXUS:PAYLOAD:v1", CBOR(e.body.operation))`.
3. `e.event_id == H("NEXUS:EVENT:v1", CBOR(e.body))` and Ed25519 signature verifies against `e.body.actor_public_key`.
4. `e.body.actor_public_key == S_v.owner_public_key`.
5. `e.body.policy_id == P.policy_id` and `e.body.policy_commitment == H("NEXUS:POLICY:v1", CBOR(P))`.
6. Policy checks pass using the validator's **local clock** and **cryptographically verified human approval** when `amount_minor > human_approval_above_minor`.
7. `e.body.nonce` not in `S_v.used_nonces`.
8. `e.body.expected_state_version == S_v.version` and `e.body.previous_state_commitment == H("NEXUS:STATE:v1", CBOR(S_v))`.
9. `causal_references`: empty if `v == 0`; otherwise non-empty, duplicate-free, no self-reference, and must contain `S_v.last_event_id`.
10. `0 < amount_minor <= S_v.balance_minor`.

### 3.2 Quorum Certificate (`verify_certificate_for_object`)
- Never trusts `qc.committee_size` or `qc.quorum_threshold`.
- Computes `trusted_n = committee_keys.len()`, verifies `trusted_n == 3f + 1`, `trusted_q = 2f + 1`.
- Enforces `qc.committee_size == trusted_n`, `qc.quorum_threshold == trusted_q`, `qc.votes.len() >= trusted_q`.
- Enforces unique known validators, identical `VotePayload`, valid Ed25519 signatures, and matching `object_id`.
- For multi-object transfers, `VotePayload` binds **both** source (`object_id`, `state_version`, `next_state_commitment`) and destination (`dest_object_id`, `dest_state_version`, `dest_next_state_commitment`).

### 3.3 Timeout Certificate (`verify_timeout_certificate`) & Safe-Node Rule
- Each `TimeoutVote` signs `TimeoutVoteBody { payload: { timed_out_round, next_round }, highest_qc }`.
- Every embedded `highest_qc` is independently verified via `verify_certificate`.
- `highest_qc_from_tc(tc)` returns `Err(ConflictingQuorumCertificates)` if any two embedded QCs share the same `state_version` with different `event_id` or `next_state_commitment`.
- Advancing `round > current_round` requires a valid `TC` with `tc.payload.next_round == round`.
- A validator **never unlocks** if `highest_qc_from_tc(tc)` or local `highest_qc` references `expected_state_version + 1` with a different `event_id`.

### 3.4 Durable Lock-Before-Vote
- Before updating in-memory locks or returning a signed vote, `validator-node` executes `try_lock_vote` in a SQLite `BEGIN IMMEDIATE` transaction (`synchronous = FULL`, `journal_mode = WAL`).
- On commit, `commit_replicated_pair` atomically persists both source/destination objects, `current_round`, and `highest_qc`.

## 4. Formal Definition of `Commit` & Safety Invariant

A transition $T$ (with source state $S_v \to S_{v+1}$ and optional destination state $D_w \to D_{w+1}$) is **`Committed`** iff:
1. **Required certificate:** There exists a valid `QuorumCertificate` verified against the trusted committee keys (`n = 3f + 1`, `q = 2f + 1`) binding `event_id`, `round`, `object_id`, `state_version = v + 1`, `next_state_commitment`, and (for multi-object transfers) the destination object's version and commitment.
2. **Who can declare `Commit`:** Any node or independent verifier holding the valid `QC` (never a single leader or coordinator without a verified `QC`).
3. **Irreversibility:** Under $\le f$ Byzantine validators and the safe-node/locking invariants, a valid `QC` is treated as final and irreversible for `(object_id, v + 1)`.
4. **Recovery verification:** A restarted node independently re-verifies the `QC`, re-executes the deterministic transition against its persisted local state, confirms matching commitments, and atomically persists both state and `highest_qc`.
5. **Scope distinction:** Local SQLite `BEGIN IMMEDIATE` guarantees **local crash atomicity** on a single validator. Cross-committee **distributed atomicity** across distinct validator sets is **not** yet implemented.

For any single object $O$ and state version $v$ under the assumptions above:

$$\neg(\operatorname{Commit}(A) \land \operatorname{Commit}(B)) \quad \forall A \neq B$$

## 5. Known Open Gaps (Not Yet Implemented)
- **Causal ancestry between QCs at different `state_version` values:** Comparing numeric `state_version` is insufficient (`QC_B` at `v5` could sit on a conflicting branch relative to `QC_A` at `v4`). A `parent_qc_commitment` hash link must be embedded in `VotePayload` and verified recursively.
- **Explicit `epoch_id` binding:** Not yet included in signed wire payloads (`VotePayload`, `TimeoutPayload`, `ProposalPayload`, `EventBody`).
- **Deterministic time & clock-skew model:** Using each validator's local `SystemTime::now()` can cause honest validators to disagree near policy expiry boundaries or during partitions. Bounded skew, consensus timestamps, or grace windows must be specified.
- **Human approval scoping:** Current `NEXUS:APPROVAL:v1` signs `event_id`, but delegation expiry, revocability, approver key rotation, and explicit replay scope need normative rules.
- **Daily rollover consensus:** `spent_today_minor` lacks a deterministic period boundary agreed upon by all validators.
- **Crash-injection & property-based network simulation:** Deterministic simulator for arbitrary delays, reorderings, duplications, and mid-write crashes.
- **P2P transport & Sybil resistance:** `QUIC`/`libp2p`, committee admission, and cross-committee atomic commits across distinct validator sets.
