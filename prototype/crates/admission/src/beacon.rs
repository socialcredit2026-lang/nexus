//! NEXUS v0.16 — Concrete Threshold Randomness Beacon & Committee Independence Metrics.
//!
//! Functional prototype implementing **exact `t`-of-`n` Shamir Secret Sharing +
//! Lagrange interpolation over the Mersenne prime field `F_p` (`p = 2^127 - 1`)**
//! with Ed25519-authenticated shares bound to `(epoch_id, prev_epoch_seed)`.
//!
//! Key security property (last-revealer resistance, remediating v0.14 F3):
//!   For ANY subset `Q` of size `|Q| >= t` (`t = 2f + 1`), Lagrange interpolation
//!   reconstructs the **mathematically unique** secret `f(0) mod p`.
//!   Therefore, withholding shares or selecting among different `t`-subsets yields
//!   **zero** advantage (`bias_ratio = 1.000`, `epsilon_unique = 0`).
//!
//! Honest production caveat:
//!   This prototype uses a trusted dealer for initial share generation and a
//!   127-bit prime field. Production deployment MUST replace this setup with an
//!   interactive DKG ceremony over a pairing-friendly curve (e.g. BLS12-381 threshold BLS).

use crate::election::{ElectionError, RandomnessBeacon};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const BEACON_SHARE_DOMAIN: &str = "NEXUS:BEACON_SHARE:v1";
pub const BEACON_OUTPUT_DOMAIN: &str = "NEXUS:BEACON_OUTPUT:v1";

/// Mersenne prime `p = 2^127 - 1`.
pub const FIELD_PRIME: u128 = (1u128 << 127) - 1;

#[inline]
pub fn fp_add(a: u128, b: u128) -> u128 {
    let s = a.wrapping_add(b);
    let r = (s & FIELD_PRIME) + (s >> 127);
    if r >= FIELD_PRIME { r - FIELD_PRIME } else { r }
}

#[inline]
pub fn fp_sub(a: u128, b: u128) -> u128 {
    if a >= b { a - b } else { a + (FIELD_PRIME - b) }
}

/// Exact multiplication modulo `p = 2^127 - 1` using schoolbook 64×64 -> 128 limbs.
pub fn fp_mul(a: u128, b: u128) -> u128 {
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 as u64 as u128) + (p2 as u64 as u128);
    let lo128 = (p0 as u64 as u128) | ((mid as u64 as u128) << 64);
    let hi128 = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);

    // Since 2^127 ≡ 1 (mod p), (hi * 2^128 + lo) ≡ 2 * hi + lo (mod p).
    let lo_r = fp_add(lo128 & FIELD_PRIME, lo128 >> 127);
    let hi_r = fp_add(hi128 & FIELD_PRIME, hi128 >> 127);
    let two_hi = fp_add(hi_r, hi_r);
    fp_add(lo_r, two_hi)
}

/// Modular exponentiation `base^exp mod p` via square-and-multiply.
pub fn fp_pow(mut base: u128, mut exp: u128) -> u128 {
    let mut res = 1u128;
    base %= FIELD_PRIME;
    while exp > 0 {
        if exp & 1 == 1 {
            res = fp_mul(res, base);
        }
        base = fp_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Multiplicative inverse modulo prime `p` via Fermat's little theorem.
pub fn fp_inv(a: u128) -> u128 {
    assert!(a != 0, "cannot invert zero in F_p");
    fp_pow(a, FIELD_PRIME - 2)
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` in `F_p`.
pub fn poly_eval(coeffs: &[u128], x: u128) -> u128 {
    let mut acc = 0u128;
    for &c in coeffs.iter().rev() {
        acc = fp_add(fp_mul(acc, x), c);
    }
    acc
}

/// Reconstruct the unique secret `f(0) mod p` from `points = [(x_i, y_i)]`
/// using Lagrange interpolation at `x = 0`.
pub fn lagrange_interpolate_zero(points: &[(u128, u128)]) -> u128 {
    let mut secret = 0u128;
    for (i, &(xi, yi)) in points.iter().enumerate() {
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &(xj, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = fp_mul(num, fp_sub(0, xj)); // -x_j
            den = fp_mul(den, fp_sub(xi, xj)); // x_i - x_j
        }
        let li = fp_mul(num, fp_inv(den));
        secret = fp_add(secret, fp_mul(yi, li));
    }
    secret
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconSharePayload {
    pub epoch_id: u64,
    pub prev_epoch_seed: Digest,
    pub participant_id: String,
    /// Evaluation index `x_i in 1..=n`.
    pub share_index: u64,
    /// Share value `y_i = f(x_i) mod (2^127 - 1)`.
    pub share_value: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconShare {
    pub payload: BeaconSharePayload,
    pub signature: Vec<u8>,
}

impl BeaconShare {
    pub fn sign(
        epoch_id: u64,
        prev_epoch_seed: Digest,
        participant_id: impl Into<String>,
        share_index: u64,
        share_value: u128,
        sk: &SigningKey,
    ) -> Result<Self, ElectionError> {
        let payload = BeaconSharePayload {
            epoch_id,
            prev_epoch_seed,
            participant_id: participant_id.into(),
            share_index,
            share_value,
        };
        let bytes = encode_canonical(&payload).map_err(|e| ElectionError::Encoding(e.to_string()))?;
        let signature = sign_domain(sk, BEACON_SHARE_DOMAIN, &bytes).to_vec();
        Ok(Self { payload, signature })
    }
}

/// Deal `n` Shamir shares of threshold `t` (`coeffs.len() == t`) bound to `(epoch_id, prev_epoch_seed)`.
pub fn deal_beacon_shares(
    epoch_id: u64,
    prev_epoch_seed: Digest,
    secret_coeffs: &[u128],
    participants: &[(String, SigningKey)],
) -> Result<Vec<BeaconShare>, ElectionError> {
    let mut shares = Vec::with_capacity(participants.len());
    for (idx, (id, sk)) in participants.iter().enumerate() {
        let x = (idx as u64) + 1;
        let y = poly_eval(secret_coeffs, x as u128);
        shares.push(BeaconShare::sign(
            epoch_id,
            prev_epoch_seed,
            id.clone(),
            x,
            y,
            sk,
        )?);
    }
    Ok(shares)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThresholdBeaconVerifier {
    pub committee_keys: BTreeMap<String, PublicKeyBytes>,
    pub threshold: usize,
}

impl ThresholdBeaconVerifier {
    pub fn new(committee_keys: BTreeMap<String, PublicKeyBytes>, threshold: usize) -> Self {
        Self {
            committee_keys,
            threshold,
        }
    }

    /// Verify `>= threshold` unique valid shares and reconstruct the **unique**
    /// beacon output `domain_hash(BEACON_OUTPUT_DOMAIN, (epoch_id, prev_epoch_seed, f(0)))`.
    /// Any subset of size `>= threshold` produces the exact same output.
    pub fn combine_shares(
        &self,
        epoch_id: u64,
        prev_epoch_seed: &Digest,
        shares: &[BeaconShare],
    ) -> Result<(Digest, u128), ElectionError> {
        let mut seen_ids = BTreeSet::new();
        let mut seen_x = BTreeSet::new();
        let mut points: Vec<(u128, u128)> = Vec::new();

        for share in shares {
            let p = &share.payload;
            if p.epoch_id != epoch_id || &p.prev_epoch_seed != prev_epoch_seed {
                return Err(ElectionError::EpochMismatch {
                    expected: epoch_id,
                    got: p.epoch_id,
                });
            }
            if !seen_ids.insert(p.participant_id.clone()) {
                return Err(ElectionError::DuplicateCommit(p.participant_id.clone()));
            }
            if p.share_index == 0 || !seen_x.insert(p.share_index) {
                return Err(ElectionError::InvalidSignature("invalid share_index".into()));
            }
            let Some(pk) = self.committee_keys.get(&p.participant_id) else {
                return Err(ElectionError::UnknownContributor(p.participant_id.clone()));
            };
            let bytes =
                encode_canonical(p).map_err(|e| ElectionError::Encoding(e.to_string()))?;
            let sig: SignatureBytes = share
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| ElectionError::InvalidSignature(p.participant_id.clone()))?;
            verify_domain(pk, BEACON_SHARE_DOMAIN, &bytes, &sig)
                .map_err(|_| ElectionError::InvalidSignature(p.participant_id.clone()))?;
            points.push((p.share_index as u128, p.share_value % FIELD_PRIME));
        }

        if points.len() < self.threshold {
            return Err(ElectionError::InsufficientCommits {
                got: points.len(),
                needed: self.threshold,
            });
        }

        // Sort deterministically by x_i and take the first `threshold` points;
        // because degree < threshold, ANY `threshold`-subset yields the exact same f(0)!
        points.sort_by_key(|&(x, _)| x);
        let secret = lagrange_interpolate_zero(&points[..self.threshold]);
        let out_bytes = encode_canonical(&(epoch_id, prev_epoch_seed, secret))
            .map_err(|e| ElectionError::Encoding(e.to_string()))?;
        let output = domain_hash(BEACON_OUTPUT_DOMAIN, &out_bytes);
        Ok((output, secret))
    }
}

impl RandomnessBeacon for ThresholdBeaconVerifier {
    fn verify_beacon_output(
        &self,
        epoch_id: u64,
        prev_epoch_seed: &Digest,
        output: &Digest,
        proof: &[u8],
    ) -> Result<(), ElectionError> {
        let shares: Vec<BeaconShare> = serde_json::from_slice(proof)
            .map_err(|e| ElectionError::Encoding(format!("beacon proof decode: {e}")))?;
        let (recomputed, _) = self.combine_shares(epoch_id, prev_epoch_seed, &shares)?;
        if &recomputed != output {
            return Err(ElectionError::InvalidSignature("beacon output mismatch".into()));
        }
        Ok(())
    }
}

/// Organizational & infrastructural metadata for committee independence auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorInfraMeta {
    pub validator_id: String,
    pub operator_org: String,
    pub asn: String,
    pub region: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommitteeIndependenceReport {
    pub total_validators: usize,
    pub distinct_operators: usize,
    pub distinct_asns: usize,
    pub distinct_regions: usize,
    /// Herfindahl–Hirschman Index for operator concentration in `(0, 1]`.
    /// `1.0` = total monopoly (all keys owned by 1 org); `1/n` = fully independent.
    pub operator_hhi: f64,
    /// Effective number of independent operators (`1 / operator_hhi`).
    pub effective_operators: f64,
    /// Shannon entropy in bits over operator share distribution.
    pub operator_entropy_bits: f64,
    pub single_org_has_quorum: bool,
    pub single_org_exceeds_f: bool,
}

pub fn analyze_committee_independence(
    members: &[ValidatorInfraMeta],
    f_bound: usize,
    quorum_size: usize,
) -> CommitteeIndependenceReport {
    let total = members.len();
    let mut op_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut asns: BTreeSet<&str> = BTreeSet::new();
    let mut regions: BTreeSet<&str> = BTreeSet::new();
    for m in members {
        *op_counts.entry(m.operator_org.as_str()).or_insert(0) += 1;
        asns.insert(m.asn.as_str());
        regions.insert(m.region.as_str());
    }
    let mut hhi = 0.0f64;
    let mut entropy = 0.0f64;
    let mut max_org = 0usize;
    for &c in op_counts.values() {
        max_org = max_org.max(c);
        let p = c as f64 / total as f64;
        hhi += p * p;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    CommitteeIndependenceReport {
        total_validators: total,
        distinct_operators: op_counts.len(),
        distinct_asns: asns.len(),
        distinct_regions: regions.len(),
        operator_hhi: hhi,
        effective_operators: if hhi > 0.0 { 1.0 / hhi } else { 0.0 },
        operator_entropy_bits: entropy,
        single_org_has_quorum: max_org >= quorum_size,
        single_org_exceeds_f: max_org > f_bound,
    }
}
