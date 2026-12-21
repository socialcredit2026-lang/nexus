# NEXUS — Beyond Blockchain

> **Status:** Experimental research prototype & specification (**v0.5 baseline**).
> **NOT** audited, **NOT** formally proven for unbounded parameters, **NO** native token, **NOT** production-ready.

NEXUS explores an **event-centric and object-centric** decentralized architecture where independent objects progress in parallel and localized Byzantine Fault Tolerant (BFT) committees (`n = 3f + 1`, `q = 2f + 1`) resolve conflicting state transitions.

## What's Inside

| Path | Description |
|---|---|
| `index.html`, `styles.css`, `app.js` | Bilingual (IT / EN) landing page with PDF downloads, interactive causal graph, 8-layer architecture explorer, BFT calculator, and 4-node fault simulator |
| `NEXUS_Beyond_Blockchain_Whitepaper_v1.0_IT.pdf` | Whitepaper v1.0 (Italian, 15 pages) |
| `NEXUS_Beyond_Blockchain_Whitepaper_v1.0_EN.pdf` | Whitepaper v1.0 (English, 9 pages) |
| `prototype/` | Pure-Rust `NEXUS Core` workspace (`canonical-encoding`, `crypto`, `event-model`, `policy-engine`, `object-state`, `certificates`, `storage`, `agent-api`, `validator-node`, `cluster-demo`) |
| `prototype/docs/protocol-spec.md` | Protocol specification draft (`v0.4 Frozen Draft`) |
| `prototype/docs/threat-model.md` | Threat model & open limitations |
| `prototype/docs/sqlite-durability.md` | SQLite WAL durability & filesystem/hardware assumptions |
| `prototype/docs/v0.5-security-verification-report.md` | Full v0.5 verification report (TLC exhaustive vs simulation vs Rust tests) |
| `prototype/formal/` | TLA+ models (`NexusConsensus.tla`, `NexusConsensus_Ancestry.tla`), negative tests, preserved counterexamples (`bug-01..03`), TLC logs, and `CONFORMANCE.md` |

## Quickstart

### 1. Landing Page
Open `index.html` directly in a browser (or serve locally with `npx serve .` / `python -m http.server`).

### 2. Rust Workspace Tests (28/28 passing on `v0.5`)
```powershell
cd prototype
cargo test --workspace
```

### 3. Local Agent API & Web Console (`:8080`)
```powershell
cd prototype
cargo run -p agent-api
# Open http://127.0.0.1:8080/
```

### 4. Replicated 4-Process BFT Demo & Split-Brain Test
```powershell
cd prototype
cargo build -p validator-node -p cluster-demo
cargo run -p cluster-demo
```

### 5. TLA+ Model Checking (requires Java + `tla2tools.jar`)
```powershell
cd prototype/formal
java -XX:+UseParallelGC -cp tools/tla2tools.jar tlc2.TLC -workers auto -config NexusConsensus_Fast.cfg NexusConsensus.tla
```

## Immutable `v0.5` Baseline Checksum
- Archive: `nexus-v0.5-baseline.zip` (excluded from Git via `.gitignore`)
- SHA-256: `BA7782DA268489B3BEB8FBC96F4B68A10D8ECB2AA4721DDAA13A688101111763` (`nexus-v0.5-baseline.zip.sha256`)

## Key Open Areas (`v0.6+`)
- Wire-level `epoch_id` in all signed payloads
- Crash-injection harness during SQLite WAL writes & checkpoints
- Differential Rust ↔ TLA+ testing & formal liveness proof under GST
- Real P2P transport (`QUIC`/`libp2p`), Sybil-resistant validator admission, and cross-committee atomic commits
- Independent external security audit before any real-value deployment
