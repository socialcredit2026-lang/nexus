//! NEXUS v0.10 — Rust–TLA+ Differential Conformance Crate.
//!
//! Connects concrete Rust runtime execution traces to the unmodified
//! `prototype/formal/NexusConsensus_Epoch.tla` reference model without
//! mutating the TLA+ specification.

pub mod trace;

pub use trace::{
    CanonicalAction, CanonicalTrace, CommitRef, LockRef, ModelParams, NodeStateSnapshot, QcRef,
    TraceStep, TRACE_DOMAIN,
};
