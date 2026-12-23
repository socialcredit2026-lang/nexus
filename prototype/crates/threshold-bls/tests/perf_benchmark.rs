//! NEXUS — Local Performance Benchmark (Ed25519, Threshold BLS12-381, SQLite WAL+FULL batching).
//!
//! Run with:
//!   cargo test --manifest-path prototype/Cargo.toml --release -p threshold-bls --test perf_benchmark -- --nocapture

use crypto::{domain_hash, sign_domain, verify_domain, SigningKey};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use storage::SqliteStore;
use threshold_bls::bls12_381::Scalar;
use threshold_bls::{
    aggregate_group_public_keys, combine_context_certificate, feldman_deal_participant,
    scalar_from_seed, sign_context_partial, verify_bls_certificate_for_committee,
    verify_context_partial, BeaconContext,
};

fn percentile_us(samples: &mut [u128], pct: usize) -> u128 {
    samples.sort_unstable();
    let idx = ((samples.len() - 1) * pct) / 100;
    samples[idx]
}

#[test]
fn run_local_performance_benchmark() {
    println!("\n=== NEXUS LOCAL BENCHMARK (--release, single Windows host) ===");

    // 1. Ed25519 sign + verify (used for transactions & consensus votes)
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"nexus-tx-bench-payload-v1";
    let iters = 2_000usize;
    let mut ed_sign_us = Vec::with_capacity(iters);
    let mut ed_ver_us = Vec::with_capacity(iters);
    let mut last_sig;
    for _ in 0..iters {
        let t0 = Instant::now();
        last_sig = sign_domain(&sk, "NEXUS:BENCH:ED", msg);
        ed_sign_us.push(t0.elapsed().as_micros());
        let t1 = Instant::now();
        verify_domain(&pk, "NEXUS:BENCH:ED", msg, &last_sig).unwrap();
        ed_ver_us.push(t1.elapsed().as_micros());
    }
    let ed_sign_tps = 1_000_000.0 / (ed_sign_us.iter().sum::<u128>() as f64 / iters as f64).max(1.0);
    let ed_ver_tps = 1_000_000.0 / (ed_ver_us.iter().sum::<u128>() as f64 / iters as f64).max(1.0);
    println!(
        "Ed25519 sign   : p50={}us p95={}us (~{:.0} ops/s)",
        percentile_us(&mut ed_sign_us, 50),
        percentile_us(&mut ed_sign_us, 95),
        ed_sign_tps
    );
    println!(
        "Ed25519 verify : p50={}us p95={}us (~{:.0} ops/s)",
        percentile_us(&mut ed_ver_us, 50),
        percentile_us(&mut ed_ver_us, 95),
        ed_ver_tps
    );

    // 2. Threshold BLS12-381 (3-of-4) — used for beacon / epoch election (NOT per user tx)
    let indices = [1u64, 2, 3, 4];
    let ch = domain_hash("NEXUS:BENCH:BLS", b"c0");
    let sid = [0x44u8; 32];
    let mut commits = Vec::new();
    let mut shares: BTreeMap<u64, Scalar> =
        indices.iter().map(|&j| (j, Scalar::from(0u64))).collect();
    for &dealer in &indices {
        let coeffs: Vec<Scalar> = (0..3)
            .map(|k| scalar_from_seed(&[19u8; 32], &[dealer as u8, k as u8]))
            .collect();
        let (c, s) = feldman_deal_participant(0, ch, dealer, &coeffs, 4);
        for (&j, v) in &s {
            *shares.get_mut(&j).unwrap() += v;
        }
        commits.push(c);
    }
    let qual: BTreeSet<u64> = indices.into_iter().collect();
    let group = aggregate_group_public_keys(0, ch, 3, &indices, &commits, &qual).unwrap();

    let bls_iters = 50usize;
    let mut bls_full_ms = Vec::with_capacity(bls_iters);
    for r in 0..bls_iters as u64 {
        let ctx = BeaconContext::new(0, ch, sid, r, [r as u8; 32]);
        let t0 = Instant::now();
        let mut partials = BTreeMap::new();
        for idx in [1u64, 2, 3] {
            let sig = sign_context_partial(&ctx, shares[&idx]).unwrap();
            let pt = verify_context_partial(&group.pk_shares[&idx], &ctx, &sig).unwrap();
            partials.insert(idx, pt);
        }
        let cert = combine_context_certificate(&group, &ctx, &partials).unwrap();
        verify_bls_certificate_for_committee(&cert, &group.group_pk, 0, &ch, &sid, 3, &qual)
            .unwrap();
        bls_full_ms.push(t0.elapsed().as_micros());
    }
    let bls_avg_ms = (bls_full_ms.iter().sum::<u128>() as f64) / (bls_iters as f64 * 1000.0);
    println!(
        "BLS12-381 3/4  : avg={:.2}ms p50={:.2}ms p95={:.2}ms (full sign+3x pair+combine+verify)",
        bls_avg_ms,
        percentile_us(&mut bls_full_ms, 50) as f64 / 1000.0,
        percentile_us(&mut bls_full_ms, 95) as f64 / 1000.0,
    );

    // 3. SQLite WAL + synchronous=FULL batch throughput (in-memory vs disk)
    let total_tx = 1_000usize;
    let db_path = std::env::temp_dir().join(format!("nexus_perf_bench_{}.db", std::process::id()));
    let _ = std::fs::remove_file(&db_path);
    for batch_size in [1usize, 50, 200, 1_000] {
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
        let store = SqliteStore::open(&db_path).unwrap();
        let t0 = Instant::now();
        let mut done = 0usize;
        let mut batch_id = 0u64;
        while done < total_tx {
            let chunk = (total_tx - done).min(batch_size);
            let payload = vec![format!("tx-batch-{chunk}"); chunk];
            store
                .save_consensus_meta(&format!("batch_{batch_id}"), &payload)
                .unwrap();
            done += chunk;
            batch_id += 1;
        }
        let secs = t0.elapsed().as_secs_f64();
        println!(
            "SQLite WAL+FULL batch={batch_size:>4} : {total_tx} tx in {secs:.3}s (~{:.0} tx/s, {batch_id} fsync commits)",
            total_tx as f64 / secs
        );
    }

    // In-memory baseline (no disk fsync)
    let mem_store = SqliteStore::open_in_memory().unwrap();
    let t0 = Instant::now();
    for i in 0..total_tx {
        mem_store
            .save_consensus_meta(&format!("m_{i}"), &"tx-mem")
            .unwrap();
    }
    let mem_secs = t0.elapsed().as_secs_f64();
    println!(
        "SQLite in-mem   batch=   1 : {total_tx} tx in {mem_secs:.3}s (~{:.0} tx/s, no fsync)",
        total_tx as f64 / mem_secs
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    println!("=== END BENCHMARK (local single-host upper bound; WAN latency excluded) ===\n");
}
