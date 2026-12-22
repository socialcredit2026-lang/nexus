# NEXUS v0.17 — Distributed Key Generation (DKG) & Beacon Protocol Specification

**Status:** Frozen verifiable specification (`v0.17`). **Prototype execution** lives in `admission/src/dkg.rs` over $\mathbb{F}_{2^{127}-1}$; **production target** is an interactive Feldman/Pedersen DKG over **BLS12-381** threshold BLS.

---

## 1. Threshold & Byzantine Parameters

For committee size $n = 3f + 1$:
- **Max Byzantine faults:** $f = (n - 1) / 3$
- **Reconstruction threshold:** $t = 2f + 1$
- **Case $n = 4, f = 1$:** **$t = 3$** (any 3 of 4 honest/participating validators reconstruct the unique beacon output; 1 Byzantine participant can neither forge, bias, nor stall reconstruction).
- **Dealerless invariant:** No single participant ever knows the combined group secret $S = \sum_{i \in \text{QUAL}} f_i(0)$.

## 2. Interactive DKG Rounds

1. **Round 1 — Polynomial Commitment Broadcast:**
   Each participant $i \in \{1..n\}$ samples a private polynomial $f_i(x) = a_{i,0} + a_{i,1}x + \dots + a_{i,t-1}x^{t-1}$ of degree $t - 1$ and broadcasts a signed `DkgCommitment` bound to `(protocol_domain, epoch_id, committee_hash, participant_id, share_commitments[1..=n])` (or Feldman curve commitments $C_{i,k} = g^{a_{i,k}}$ in BLS12-381 production).
2. **Round 2 — Share Distribution & Independent Verification:**
   Each participant $i$ delivers share $s_{i \to j} = f_i(j)$ privately to peer $j$ over the mTLS 1.3 QUIC channel. Peer $j$ independently verifies $s_{i \to j}$ against $i$'s Round-1 commitment.
3. **Round 3 — Complaints & Disqualification:**
   If share $s_{i \to j}$ fails verification (or is malformed), peer $j$ broadcasts a signed `DkgComplaint { epoch_id, committee_hash, complainant_id, accused_id, share_index }`. If complaints against $i$ are upheld (and cannot be justified), $i$ is excluded from `QUAL`.
4. **Round 4 — Qualified Set (`QUAL`) & Share Aggregation:**
   If $|\text{QUAL}| \ge t$, each participant $j$ computes its long-lived epoch share:
   \[
   S_j = \sum_{i \in \text{QUAL}} s_{i \to j}
   \]
   Since $\deg(f_i) < t$ for every $i \in \text{QUAL}$, the sum polynomial $F(x) = \sum_{i \in \text{QUAL}} f_i(x)$ also has degree $< t$, and **no party knows $F(0)$**.

## 3. Canonical Epoch-Bound Beacon Message

Every emitted beacon share MUST sign the canonical CBOR encoding of:

```
BeaconMessage {
    protocol_domain: "NEXUS:DKG_BEACON:v1",
    epoch_id: u64,
    committee_hash: [u8; 32],
    beacon_round: u64,
}
```

Any share with a mismatched `protocol_domain`, `epoch_id`, `committee_hash`, or `beacon_round` is **strictly rejected** before entering the share pool (blocks cross-epoch and cross-committee replay).

## 4. Strict Fail-Closed Rule (NO Participant-Controlled Fallback)

If fewer than $t$ valid shares are collected for `(epoch_id, committee_hash, beacon_round)`:
- The protocol **MUST HALT** the election (`Err(InsufficientThreshold)`).
- **NO** deterministic fallback over participant-controlled commits or reveals is permitted, because any participant-influenced fallback can reintroduce the withholding bias eliminated in `v0.16`.
- **Safety takes precedence over Liveness.**

## 5. P2P Gossip, Rotation & Recovery

- **Deduplication:** messages keyed by canonical BLAKE3 digest `(epoch_id, sender_id, kind, beacon_round)`.
- **Resource limits:** bounded per-epoch buffers; at most 1 commitment and 1 share per `(epoch_id, participant_id, beacon_round)`.
- **Epoch rotation & resharing:** each new epoch runs a fresh dealerless DKG (or proactive resharing) bound to the new `committee_hash`; old-epoch shares are revoked atomically on epoch activation.
- **Disconnect recovery:** offline participants re-fetch missing verified Round-1 commitments and signed shares over mTLS 1.3 QUIC sync without altering the unique output of any valid $t$-subset.

## 6. Acceptance Criteria Matrix

| Property | Acceptance Condition | Verified In |
|---|---|---|
| **Dealerless** | No single party knows combined secret $F(0)$ | `v017_dkg_spec::dealerless_dkg_4_participants_t3_no_single_party_knows_secret` |
| **Verificabilità** | Every share independently verified against commitment | `v017_dkg_spec::invalid_share_triggers_signed_complaint_and_disqualification` |
| **Unicità** | Every valid $t$-subset produces identical beacon output | `v017_dkg_spec::all_quorum_subsets_produce_unique_beacon_output` |
| **Epoch binding** | Zero share reuse across epochs or committees | `v017_dkg_spec::beacon_message_enforces_epoch_and_committee_hash_binding` |
| **Byzantine tolerance** | Up to $f = 1$ malicious participant tolerated ($n = 4, t = 3$) | `v017_dkg_spec` + `NexusDkgBeacon.tla` |
| **Recovery** | Catch-up never changes unique beacon output | `v017_dkg_spec::all_quorum_subsets_produce_unique_beacon_output` |
| **Liveness** | Available whenever $\ge t$ honest signers participate | `v017_dkg_spec::dealerless_dkg_4_participants_t3_no_single_party_knows_secret` |
| **Decentralizzazione** | Measured via HHI / entropy (`v0.16`); no single org holds $\ge t$ | `v016_crypto_randomness` |
| **No-bias fallback** | `< t` shares HALTS election instead of falling back | `v017_dkg_spec::no_fallback_when_quorum_unavailable_halts_election` |
