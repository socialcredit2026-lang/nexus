# NEXUS Core v0.4 — Threat Model & Known Limitations

| Threat | Current Mitigation in v0.4 | Status / Remaining Gap |
|---|---|---|
| Forged low quorum threshold in QC | `trusted_quorum()` derived from trusted `committee_keys` | Mitigated & unit tested |
| Unverified QC committed by coordinator | Fail-closed `verify_certificate()` before SQLite write | Mitigated |
| Validator equivocation across crash/restart | `try_lock_vote()` in SQLite `BEGIN IMMEDIATE` before returning vote | Mitigated & tested in 4-process split-brain demo |
| Spoofed policy / clock / human approval | Authoritative validator policy, local clock, Ed25519 `NEXUS:APPROVAL:v1` signature | Mitigated (demo approver key) |
| Arbitrary round-jump without timeout | Verified `TimeoutCertificate` with `next_round == round` | Mitigated & tested |
| Hidden QC(A) suppressed during view-change | Per-vote signed `highest_qc` verified inside `TC` + same-version conflict detection | Partially mitigated; **open:** cross-version causal ancestry (`parent_qc_commitment`) |
| Replay across objects or committees | `verify_certificate_for_object` + committee key check | Partially mitigated; **open:** explicit `epoch_id` in all signed payloads |
| Clock skew near policy expiry | Local validator `SystemTime::now()` | **Open:** requires bounded-skew / consensus time model |
| Human approval delegation abuse | Ed25519 signature over `event_id` (`NEXUS:APPROVAL:v1`) | Partially mitigated; **open:** expiry, revocation & approver rotation |
| Accounting period manipulation | `spent_today_minor` tracked monotonically | **Open:** deterministic daily rollover boundary |
| Unauthorized leader proposal | Ed25519 `SignedProposal` verified against `leader_for_round` | Mitigated |
| Unauthenticated admin endpoints | `x-nexus-admin-token` required; default forbidden when `NEXUS_ENV=production` | Mitigated |
| Sybil attacks / committee capture | Static 4-node demo committee | Open research problem |
| Network transport attacks (eclipse, DoS) | Localhost HTTP/JSON demo only | Not implemented (`QUIC`/`libp2p` pending) |
