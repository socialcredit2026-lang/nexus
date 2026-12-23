# NEXUS — Beyond Blockchain

> **Status:** Experimental research prototype (`v0.5` → **`v0.33-protocol`**).
> **External multi-host deployment:** **`PENDING_EXTERNAL_INFRASTRUCTURE`** (4 independent hosts/operators not yet executed).
> **NOT** production-ready, **NO** native token, **NO** airdrop, **NO** external cryptographic audit yet.

NEXUS explores an **event-centric and object-centric** decentralized architecture combining:
- BFT quorum-certificate (`QC`) consensus, view-change (`TC`), and verified epoch/committee rotation (`ETC`)
- **QUIC + mutual TLS 1.3** (`quinn` + `rustls`, TLS 1.3 only, explicit cipher-suite policy, session tickets disabled)
- **Dealerless Feldman DKG & Threshold BLS12-381** (`3-of-4`) with proactive resharing (`PK_old == PK_new`)
- **Atomic Share-Erasure Barrier** (`ShareErasureCertificate`, 6-state monotonic machine, explicit `ErasureAssuranceLevel`) driven by a **TLA+/TLC counterexample (`EC=12`)** found during formal modeling
- **External high-water mark rollback protection** (`AnchorStatus::{Available(u64), Unavailable}`)
- **Rust–TLA+ differential conformance** and reproducible SHA-256 evidence manifests

---

## Current Milestone Progression

| Milestone | Scope |
|---|---|
| `v0.5`–`v0.8` | Core prototype, object model, epoch binding, QUIC mTLS 1.3 networking |
| `v0.9` | 4-OS-process P2P consensus, epoch rotation, crash-recovery fault matrix |
| `v0.10`–`v0.13` | Rust–TLA+ differential conformance, mutation testing, Byzantine & network stress |
| `v0.14`–`v0.19.1` | Decentralization trust audit (F1–F5), remediation, DKG spec, QUAL agreement, live 4-process DKG over QUIC |
| `v0.20`–`v0.24` | Pure-Rust Threshold BLS12-381, live 4-process BLS over QUIC, proactive resharing, election bridge, 100-epoch E2E stress |
| `v0.25`–`v0.26.4` | Independent security review (`SEC-01`–`SEC-08`), full fail-closed remediation, 6D decentralization matrix, centralized TLS 1.3 provider & negotiation matrix (`0` warnings) |
| `v0.27`–`v0.28.1` | Formal mobile-adversary TLA+ model (discovered `EC=12` rotation/erasure race), atomic erasure barrier, external HWM anchor, `required_validators` binding, min assurance |
| `v0.29`–`v0.31` | Operational barrier E2E, distributed recovery & mixed-generation restore, live 4-process QUIC regression, explicit `AnchorStatus` |
| `v0.32`–`v0.33-protocol` | Four-host independent deployment kit, locally signed canonical evidence bundle schema, and `AUD-01`–`AUD-16` external audit protocol (**execution pending external hosts**) |

---

## What's Inside

| Path | Description |
|---|---|
| `index.html`, `styles.css`, `app.js` | Bilingual (IT / EN) landing page with PDF downloads and interactive explorers |
| `NEXUS_Beyond_Blockchain_Whitepaper_v1.0_IT.pdf` / `_EN.pdf` | Whitepaper v1.0 (Italian / English) |
| `prototype/crates/` | Pure-Rust workspace: `canonical-encoding`, `crypto`, `event-model`, `policy-engine`, `object-state`, `certificates`, `storage`, `admission`, `networking`, `conformance`, `threshold-bls`, `agent-api`, `validator-node`, `cluster-demo` |
| `prototype/formal/` | TLA+ models (`NexusConsensus*.tla`, `NexusDkgBeacon.tla`, `NexusMobileAdversary.tla`, `NexusErasureBarrier.tla`), `.cfg` files (positive & negative counterexamples), TLC logs, and release manifests |
| `prototype/docs/v0.25-independent-security-review.md` | Security review report & 6-dimension decentralization matrix |
| `prototype/docs/v0.32-four-host-deployment-runbook.md` | Runbook for running 4 independent hosts with local key generation (zero private-key transfer) |
| `prototype/docs/v0.33-external-evidence-audit-protocol.md` | Deterministic `ACCEPT` / `REJECT` / `INCONCLUSIVE` audit protocol (`AUD-01`–`AUD-16`) |
| `prototype/deploy/v0.32/` & `prototype/deploy/v0.33/` | Host config template, signed bundle schema, audit verdict schema, and SHA-256 evidence verifier (`verify-deployment-evidence.ps1`) |

---

## Quickstart

Run Cargo commands from the repository root:

### 1. Run Core Threshold BLS12-381, Erasure Barrier & Security Regressions (`0` warnings)
```bash
cargo test --manifest-path prototype/Cargo.toml --release -p threshold-bls
```

### 2. Run Networking & TLS 1.3 Negotiation Tests (`0` warnings)
```bash
cargo test --manifest-path prototype/Cargo.toml --release -p networking
```

### 3. Run Live 4-OS-Process Threshold BLS over QUIC mTLS 1.3 (`0` warnings)
```bash
cargo test --manifest-path prototype/Cargo.toml --release -p validator-node --test v021_live_bls_quic
```

### 4. Run Local Performance Benchmark (`--release`)
```bash
cargo test --manifest-path prototype/Cargo.toml --release -p threshold-bls --test perf_benchmark -- --nocapture
```

Measured single-host Windows baseline (`--release`, excludes WAN latency):
- **Ed25519 sign / verify:** `~47,000 ops/s` (`p50 = 21 µs`) / `~26,700 ops/s` (`p50 = 37 µs`)
- **Threshold BLS12-381 `3/4` full cycle:** `avg = 32.2 ms` (`p50 = 30.7 ms`, beacon/epoch only — not per user tx)
- **SQLite `WAL` + `synchronous=FULL`:** `batch=1`: `~216 tx/s` | `batch=50`: `~11,131 tx/s` | `batch=200`: `~48,054 tx/s` | `batch=1000`: `~156,971 tx/s`

### 5. TLA+ Model Checking (`NexusErasureBarrier.tla` / `NexusMobileAdversary.tla`)
Requires **Java** and `tla2tools.jar` placed in `prototype/formal/tools/tla2tools.jar` (excluded from Git via `.gitignore`):
```bash
cd prototype/formal
java -XX:+UseParallelGC -cp tools/tla2tools.jar tlc2.TLC -workers 4 -cleanup -deadlock -config NexusErasureBarrier_Safe.cfg NexusErasureBarrier.tla
```

---

## Want to Help Run `v0.33` (4-Host Independent Test)?

We are looking for **3 independent volunteers** on distinct cloud providers / ASNs / regions (~1 hour, small Linux VM, 1 open UDP port e.g. `4433/udp`, isolated/sandboxed is fine):
- **All keys are generated locally on your host** — private keys never leave your machine.
- You submit only your public keys, signed logs, and locally signed evidence bundle (`bundle-Vi.json`).
- See [`prototype/docs/v0.32-four-host-deployment-runbook.md`](prototype/docs/v0.32-four-host-deployment-runbook.md) and [`prototype/docs/v0.33-external-evidence-audit-protocol.md`](prototype/docs/v0.33-external-evidence-audit-protocol.md).

---

## Explicit Open Limits

- **Physical multi-host deployment:** `PENDING_EXTERNAL_INFRASTRUCTURE` (local tests do not prove real-world operator/ASN independence).
- **Physical erasure & power-loss durability:** software attestations do not prove physical destruction of out-of-process backups/HSM keys; app crash tests do not replace hardware power-loss tests.
- **`NexusDkgBeacon.tla`:** checked via controlled simulation (`200,001` states per config), not exhaustive BFS.
- **Post-quantum cryptography:** zero compiler warnings do **not** imply PQ security; TLS key exchange, X.509 certs, Ed25519, and BLS12-381 are not post-quantum.
- **No smart-contract VM / native token / wallet UX** yet (research prototype only).
