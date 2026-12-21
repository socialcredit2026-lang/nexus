//! Standalone independent trace replay binary (`NEXUS v0.10`).
//!
//! Reads a canonical JSON trace from disk in an isolated OS process with
//! ZERO shared runtime state, runs `verify_trace_completeness` + `check_trace`,
//! prints the BLAKE3 digest & JSON report, and exits non-zero on any violation.

use conformance::{check_trace, verify_trace_completeness, CanonicalTrace};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(path_str) = args.get(1) else {
        eprintln!("usage: replay_trace <trace.json>");
        std::process::exit(2);
    };
    let path = PathBuf::from(path_str);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read trace {}: {e}", path.display());
            std::process::exit(2);
        }
    };
    let trace: CanonicalTrace = match serde_json::from_str(&raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to parse canonical trace JSON: {e}");
            std::process::exit(2);
        }
    };
    let digest = match trace.digest() {
        Ok(d) => hex::encode(d),
        Err(e) => {
            eprintln!("failed to compute canonical trace digest: {e}");
            std::process::exit(2);
        }
    };

    if let Err(e) = verify_trace_completeness(&trace) {
        eprintln!("TRACE_COMPLETENESS_FAILED: {e}");
        std::process::exit(1);
    }

    match check_trace(&trace) {
        Ok(report) => {
            let out = serde_json::json!({
                "ok": true,
                "trace_name": report.trace_name,
                "trace_digest_hex": digest,
                "steps_checked": report.steps_checked,
                "final_epochs": report.final_epochs,
                "final_rounds": report.final_rounds,
                "final_commits": report.final_commits,
                "explicit_abstraction_notes": report.explicit_abstraction_notes,
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        Err(e) => {
            eprintln!("CONFORMANCE_FAILED: {e}");
            std::process::exit(1);
        }
    }
}
