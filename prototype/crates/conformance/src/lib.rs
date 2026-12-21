//! NEXUS v0.10 — Rust–TLA+ Differential Conformance Crate.
//!
//! Connects concrete Rust runtime execution traces to the unmodified
//! `prototype/formal/NexusConsensus_Epoch.tla` reference model without
//! mutating the TLA+ specification.

pub mod adapter;
pub mod checker;
pub mod trace;

pub use adapter::{render_tla_trace_module, tla_committee_hash, TraceAdapter, ROGUE_HASH_BASE};
pub use checker::{
    check_trace, verify_trace_completeness, CheckReport, ConformanceError, EtcCert, EtcVoteMsg,
    QcMsg, TlaEpochModel, VoteMsg,
};
pub use trace::{
    CanonicalAction, CanonicalTrace, CommitRef, LockRef, ModelParams, NodeStateSnapshot, QcRef,
    TraceStep, TRACE_DOMAIN,
};
