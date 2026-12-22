//! NEXUS v0.20 — Real Threshold BLS12-381 & Dealerless Feldman DKG.
//!
//! Pure-Rust cryptographic implementation on **BLS12-381** (zkcrypto `bls12_381`):
//!   - Public keys & Feldman polynomial commitments on **G1** (48-byte compressed)
//!   - Hash-to-curve (RFC 9380 `ExpandMsgXmd<Sha256>`) & signatures on **G2** (96-byte compressed)
//!   - Real bilinear **pairing verification**: `e(PK, H(m)) == e(G1, sig)`
//!   - Dealerless **Feldman DKG** over `F_r`: every share verified on G1 without a dealer
//!   - **Lagrange interpolation in G2**: ANY `t`-subset yields the **exact same unique
//!     compressed 96-byte BLS12-381 signature** (zero last-revealer bias!)
//!   - **Strict NO-fallback policy**: `< t` valid shares return `InsufficientThreshold`
//!   - **Cross-epoch & cross-committee binding** via canonical `BlsBeaconMessage`

pub mod election_bridge;
pub mod erasure_barrier;
pub mod resharing;
pub use bls12_381;
pub use erasure_barrier::{
    derive_required_validators_from_committee, AnchorStatus, ErasureAssuranceLevel,
    ErasureBarrierState, ExternalHighWaterMark, RotationBarrierPhase, ShareErasureAttestation,
    ShareErasureAttestationPayload, ShareErasureCertificate, ERASURE_POLICY_VERSION_V1,
    SHARE_ERASURE_ATTESTATION_DOMAIN,
};
pub use election_bridge::{
    build_bls_election_proof, derive_election_seed_from_bls, verify_bls_election_proof,
    verify_bls_election_proof_with_root, BlsElectionProof, BEACON_ELECTION_SEED_DOMAIN,
};
pub use resharing::{
    apply_resharing_commitments, deal_zero_constant_reshare, group_pk_hash,
    reshare_commitments_root, reshare_qual_hash, verify_share_rotation_certificate,
    BlsShareRotationCertificate, BlsShareRotationPayload, BlsShareRotationVote, RotationOutcome,
    VersionedBlsState,
};
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{pairing, G1Affine, G1Projective, G2Affine, G2Projective, Scalar};
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, Digest};
use ff::Field;
use group::Curve;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const BLS_PROTOCOL_DOMAIN: &str = "NEXUS:BLS12_381_BEACON:v1";
pub const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_NEXUS_V20";
pub const BLS_OUT_DOMAIN: &str = "NEXUS:BLS12_381_BEACON_OUT:v1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BlsError {
    #[error("insufficient threshold: got {got}, need {needed} (NO fallback permitted)")]
    InsufficientThreshold { got: usize, needed: usize },
    #[error("invalid Feldman polynomial commitment degree: got {got}, need {expected}")]
    InvalidCommitmentDegree { got: usize, expected: usize },
    #[error("share failed Feldman G1 verification for index {share_index}")]
    InvalidFeldmanShare { share_index: u64 },
    #[error("invalid partial BLS signature (pairing check failed) for index {share_index}")]
    InvalidPartialSignature { share_index: u64 },
    #[error("invalid aggregated BLS signature (pairing check failed)")]
    InvalidSignature,
    #[error("epoch, committee_hash, or domain binding mismatch")]
    BindingMismatch,
    #[error("duplicate share index: {0}")]
    DuplicateShareIndex(u64),
    #[error("unknown or unqualified share index: {0}")]
    UnknownShareIndex(u64),
    #[error("malformed compressed curve point")]
    InvalidPoint,
    #[error("encoding error: {0}")]
    Encoding(String),
}

/// Canonical epoch-, committee-, and round-bound beacon signing message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsBeaconMessage {
    pub protocol_domain: String,
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub beacon_round: u64,
}

impl BlsBeaconMessage {
    pub fn new(epoch_id: u64, committee_hash: Digest, beacon_round: u64) -> Self {
        Self {
            protocol_domain: BLS_PROTOCOL_DOMAIN.to_string(),
            epoch_id,
            committee_hash,
            beacon_round,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BlsError> {
        encode_canonical(self).map_err(|e| BlsError::Encoding(e.to_string()))
    }
}

/// RFC 9380 hash-to-curve into G2 using `ExpandMsgXmd<Sha256>`.
pub fn hash_to_g2(msg: &[u8]) -> G2Projective {
    <G2Projective as HashToCurve<ExpandMsgXmd<Sha256>>>::hash_to_curve(msg, BLS_DST)
}

/// Derive a deterministic non-zero `Scalar` from a seed + label (used for testing & DKG dealing).
pub fn scalar_from_seed(seed: &[u8; 32], label: &[u8]) -> Scalar {
    let mut wide = [0u8; 64];
    let h1 = domain_hash("NEXUS:BLS_SCALAR_1:v1", &[seed.as_slice(), label].concat());
    let h2 = domain_hash("NEXUS:BLS_SCALAR_2:v1", &[seed.as_slice(), label].concat());
    wide[..32].copy_from_slice(&h1);
    wide[32..].copy_from_slice(&h2);
    Scalar::from_bytes_wide(&wide)
}

pub fn encode_g1(p: &G1Projective) -> [u8; 48] {
    p.to_affine().to_compressed()
}

pub fn decode_g1(bytes: &[u8; 48]) -> Result<G1Projective, BlsError> {
    let opt = G1Affine::from_compressed(bytes);
    if opt.is_some().into() {
        let aff = opt.unwrap();
        // Reject point-at-infinity (identity) explicitly; `from_compressed` already
        // enforces canonical compression and prime-order subgroup membership.
        if bool::from(aff.is_identity()) {
            return Err(BlsError::InvalidPoint);
        }
        Ok(G1Projective::from(aff))
    } else {
        Err(BlsError::InvalidPoint)
    }
}

pub fn encode_g2(p: &G2Projective) -> [u8; 96] {
    p.to_affine().to_compressed()
}

pub fn decode_g2(bytes: &[u8; 96]) -> Result<G2Projective, BlsError> {
    let opt = G2Affine::from_compressed(bytes);
    if opt.is_some().into() {
        let aff = opt.unwrap();
        if bool::from(aff.is_identity()) {
            return Err(BlsError::InvalidPoint);
        }
        Ok(G2Projective::from(aff))
    } else {
        Err(BlsError::InvalidPoint)
    }
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` in BLS12-381 scalar field `F_r`.
pub(crate) fn eval_poly_scalar(coeffs: &[Scalar], x: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Evaluate Feldman commitment polynomial `sum_k x^k * C_k` in G1.
pub(crate) fn eval_commitment_g1(commitments: &[G1Projective], x: Scalar) -> G1Projective {
    let mut acc = G1Projective::identity();
    for c in commitments.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

/// Lagrange coefficient `lambda_i(0)` for index `xi` over set `xs` in `F_r`.
fn lagrange_coeff_zero(xi: Scalar, xs: &[Scalar]) -> Scalar {
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    for &xj in xs {
        if xj == xi {
            continue;
        }
        num *= -xj;
        den *= xi - xj;
    }
    num * den.invert().expect("distinct non-zero indices")
}

/// Dealerless Feldman DKG participant's public Round-1 commitment: `C_{i,k} = a_{i,k} * G1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeldmanCommitment {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dealer_index: u64,
    pub commitments: Vec<G1Projective>,
}

/// Verify a share `s_{i -> j}` against dealer `i`'s Feldman G1 commitment:
/// `s_{i -> j} * G1 == sum_k j^k * C_{i,k}`.
pub fn verify_feldman_share(
    commit: &FeldmanCommitment,
    expected_threshold: usize,
    recipient_index: u64,
    share: Scalar,
) -> Result<(), BlsError> {
    if commit.commitments.len() != expected_threshold {
        return Err(BlsError::InvalidCommitmentDegree {
            got: commit.commitments.len(),
            expected: expected_threshold,
        });
    }
    let x = Scalar::from(recipient_index);
    let lhs = G1Projective::generator() * share;
    let rhs = eval_commitment_g1(&commit.commitments, x);
    if lhs != rhs {
        return Err(BlsError::InvalidFeldmanShare {
            share_index: recipient_index,
        });
    }
    Ok(())
}

/// Deal one participant's private degree-`(t-1)` polynomial in Feldman DKG.
pub fn feldman_deal_participant(
    epoch_id: u64,
    committee_hash: Digest,
    dealer_index: u64,
    poly_coeffs: &[Scalar],
    n: usize,
) -> (FeldmanCommitment, BTreeMap<u64, Scalar>) {
    let commitments: Vec<G1Projective> = poly_coeffs
        .iter()
        .map(|c| G1Projective::generator() * c)
        .collect();
    let mut shares = BTreeMap::new();
    for j in 1..=(n as u64) {
        shares.insert(j, eval_poly_scalar(poly_coeffs, Scalar::from(j)));
    }
    (
        FeldmanCommitment {
            epoch_id,
            committee_hash,
            dealer_index,
            commitments,
        },
        shares,
    )
}

/// Independently aggregated public material after a completed dealerless Feldman DKG.
#[derive(Debug, Clone)]
pub struct GroupPublicKeys {
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub threshold: usize,
    pub qual_indices: BTreeSet<u64>,
    pub group_pk: G1Projective,
    pub pk_shares: BTreeMap<u64, G1Projective>,
}

/// Aggregate Feldman commitments from `QUAL` to derive `PK` and every `PK_j` independently.
pub fn aggregate_group_public_keys(
    epoch_id: u64,
    committee_hash: Digest,
    threshold: usize,
    all_indices: &[u64],
    commits: &[FeldmanCommitment],
    qual: &BTreeSet<u64>,
) -> Result<GroupPublicKeys, BlsError> {
    if qual.len() < threshold {
        return Err(BlsError::InsufficientThreshold {
            got: qual.len(),
            needed: threshold,
        });
    }
    let mut group_pk = G1Projective::identity();
    let mut combined_coeffs = vec![G1Projective::identity(); threshold];
    let mut seen_dealers = BTreeSet::new();

    for c in commits {
        if !qual.contains(&c.dealer_index) {
            continue;
        }
        // SEC-01 fix: reject duplicate dealer_index entries.
        if !seen_dealers.insert(c.dealer_index) {
            return Err(BlsError::DuplicateShareIndex(c.dealer_index));
        }
        if c.epoch_id != epoch_id || c.committee_hash != committee_hash {
            return Err(BlsError::BindingMismatch);
        }
        if c.commitments.len() != threshold {
            return Err(BlsError::InvalidCommitmentDegree {
                got: c.commitments.len(),
                expected: threshold,
            });
        }
        group_pk += c.commitments[0];
        for (k, ck) in c.commitments.iter().enumerate() {
            combined_coeffs[k] += ck;
        }
    }

    // SEC-02 fix: require every index in `qual` to have a matching commitment.
    if seen_dealers.len() != qual.len() {
        let missing = qual
            .difference(&seen_dealers)
            .next()
            .copied()
            .unwrap_or(0);
        return Err(BlsError::UnknownShareIndex(missing));
    }

    let mut pk_shares = BTreeMap::new();
    for &j in all_indices {
        pk_shares.insert(j, eval_commitment_g1(&combined_coeffs, Scalar::from(j)));
    }
    Ok(GroupPublicKeys {
        epoch_id,
        committee_hash,
        threshold,
        qual_indices: qual.clone(),
        group_pk,
        pk_shares,
    })
}

/// A partial BLS12-381 signature share `sigma_j = S_j * H(m)` on G2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialBlsSignature {
    pub message: BlsBeaconMessage,
    pub share_index: u64,
    pub sig_bytes: [u8; 96],
}

/// Sign a canonical `BlsBeaconMessage` with a validator's secret share `S_j`.
pub fn sign_partial_bls(
    message: BlsBeaconMessage,
    share_index: u64,
    secret_share: Scalar,
) -> Result<PartialBlsSignature, BlsError> {
    let bytes = message.canonical_bytes()?;
    let h = hash_to_g2(&bytes);
    let sig = h * secret_share;
    Ok(PartialBlsSignature {
        message,
        share_index,
        sig_bytes: encode_g2(&sig),
    })
}

/// Verify a single BLS12-381 signature (partial or aggregated) via real bilinear pairing:
/// `e(pk, H(msg)) == e(G1, sig)`.
pub fn verify_bls_pairing(pk: &G1Projective, msg_bytes: &[u8], sig: &G2Projective) -> bool {
    let pk_a = pk.to_affine();
    let sig_a = sig.to_affine();
    let h_a = hash_to_g2(msg_bytes).to_affine();
    let g1_a = G1Affine::generator();
    pairing(&pk_a, &h_a) == pairing(&g1_a, &sig_a)
}

/// Verify each partial signature via pairing and combine ANY `t` valid shares
/// into the **unique** aggregated BLS12-381 signature via Lagrange interpolation in G2.
///
/// **NO FALLBACK:** fewer than `t` valid shares return `Err(InsufficientThreshold)`.
pub fn combine_threshold_bls(
    group: &GroupPublicKeys,
    expected_msg: &BlsBeaconMessage,
    shares: &[PartialBlsSignature],
) -> Result<([u8; 96], Digest), BlsError> {
    if expected_msg.protocol_domain != BLS_PROTOCOL_DOMAIN
        || expected_msg.epoch_id != group.epoch_id
        || expected_msg.committee_hash != group.committee_hash
    {
        return Err(BlsError::BindingMismatch);
    }
    let msg_bytes = expected_msg.canonical_bytes()?;
    let mut seen = BTreeSet::new();
    let mut valid: Vec<(u64, G2Projective)> = Vec::new();

    for s in shares {
        if &s.message != expected_msg {
            return Err(BlsError::BindingMismatch);
        }
        if !seen.insert(s.share_index) {
            return Err(BlsError::DuplicateShareIndex(s.share_index));
        }
        let Some(pk_j) = group.pk_shares.get(&s.share_index) else {
            return Err(BlsError::UnknownShareIndex(s.share_index));
        };
        let sig_j = decode_g2(&s.sig_bytes)?;
        if !verify_bls_pairing(pk_j, &msg_bytes, &sig_j) {
            return Err(BlsError::InvalidPartialSignature {
                share_index: s.share_index,
            });
        }
        valid.push((s.share_index, sig_j));
    }

    if valid.len() < group.threshold {
        return Err(BlsError::InsufficientThreshold {
            got: valid.len(),
            needed: group.threshold,
        });
    }

    valid.sort_by_key(|&(i, _)| i);
    let chosen = &valid[..group.threshold];
    let xs: Vec<Scalar> = chosen.iter().map(|&(i, _)| Scalar::from(i)).collect();
    let mut agg = G2Projective::identity();
    for (idx, (_, sig_j)) in chosen.iter().enumerate() {
        let lambda = lagrange_coeff_zero(xs[idx], &xs);
        agg += sig_j * lambda;
    }

    // Independent pairing verification of the reconstructed group signature against group PK!
    if !verify_bls_pairing(&group.group_pk, &msg_bytes, &agg) {
        return Err(BlsError::InvalidSignature);
    }

    let sig_bytes = encode_g2(&agg);
    let out = domain_hash(BLS_OUT_DOMAIN, &sig_bytes);
    Ok((sig_bytes, out))
}

// ---------------------------------------------------------------------------
// NEXUS v0.21 — Live Protocol Context & Typed QUIC Wire Messages
// ---------------------------------------------------------------------------

/// Canonical signing context binding every BLS share and certificate to an exact
/// `(protocol_domain, epoch_id, committee_hash, dkg_session_id, beacon_round, message_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BeaconContext {
    pub protocol_domain: String,
    pub epoch_id: u64,
    pub committee_hash: Digest,
    pub dkg_session_id: Digest,
    pub beacon_round: u64,
    pub message_hash: Digest,
}

impl BeaconContext {
    pub fn new(
        epoch_id: u64,
        committee_hash: Digest,
        dkg_session_id: Digest,
        beacon_round: u64,
        message_hash: Digest,
    ) -> Self {
        Self {
            protocol_domain: BLS_PROTOCOL_DOMAIN.to_string(),
            epoch_id,
            committee_hash,
            dkg_session_id,
            beacon_round,
            message_hash,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, BlsError> {
        encode_canonical(self).map_err(|e| BlsError::Encoding(e.to_string()))
    }

    /// Anti-replay slot key: `(epoch_id, committee_hash, dkg_session_id, beacon_round)`.
    /// Exactly ONE `message_hash` may ever be signed per slot.
    pub fn slot_key(&self) -> String {
        let mut raw = Vec::with_capacity(8 + 32 + 32 + 8);
        raw.extend_from_slice(&self.epoch_id.to_be_bytes());
        raw.extend_from_slice(&self.committee_hash);
        raw.extend_from_slice(&self.dkg_session_id);
        raw.extend_from_slice(&self.beacon_round.to_be_bytes());
        raw.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Complete, independently verifiable threshold BLS12-381 signature certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlsSignatureCertificate {
    pub context: BeaconContext,
    pub group_pk_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub signer_indices: Vec<u64>,
    pub beacon_output: Digest,
}

/// Explicitly typed v0.21 live QUIC protocol messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlsWireMessage {
    BlsSessionInit {
        context: BeaconContext,
    },
    PartialBlsSignature {
        context: BeaconContext,
        share_index: u64,
        sig_bytes: Vec<u8>,
    },
    PartialBlsSignatureResponse {
        context: BeaconContext,
        share_index: u64,
        accepted: bool,
        reason: Option<String>,
    },
    BlsSignatureCertificate {
        cert: BlsSignatureCertificate,
    },
    BlsSessionStatus {
        context: BeaconContext,
        shares_collected: usize,
        threshold: usize,
        finalized: bool,
        beacon_output: Option<Digest>,
    },
}

/// Sign a canonical `BeaconContext` using validator's secret share `S_j`.
pub fn sign_context_partial(
    context: &BeaconContext,
    secret_share: Scalar,
) -> Result<Vec<u8>, BlsError> {
    let bytes = context.canonical_bytes()?;
    let h = hash_to_g2(&bytes);
    Ok(encode_g2(&(h * secret_share)).to_vec())
}

/// Verify a single partial BLS12-381 signature over `BeaconContext` against `PK_j`.
pub fn verify_context_partial(
    pk_j: &G1Projective,
    context: &BeaconContext,
    sig_bytes: &[u8],
) -> Result<G2Projective, BlsError> {
    if context.protocol_domain != BLS_PROTOCOL_DOMAIN {
        return Err(BlsError::BindingMismatch);
    }
    let arr: [u8; 96] = sig_bytes.try_into().map_err(|_| BlsError::InvalidPoint)?;
    let sig_pt = decode_g2(&arr)?;
    let bytes = context.canonical_bytes()?;
    if !verify_bls_pairing(pk_j, &bytes, &sig_pt) {
        return Err(BlsError::InvalidSignature);
    }
    Ok(sig_pt)
}

/// Combine `t` verified partial signatures over `BeaconContext` into a `BlsSignatureCertificate`.
pub fn combine_context_certificate(
    group: &GroupPublicKeys,
    context: &BeaconContext,
    partials: &BTreeMap<u64, G2Projective>,
) -> Result<BlsSignatureCertificate, BlsError> {
    if context.protocol_domain != BLS_PROTOCOL_DOMAIN
        || context.epoch_id != group.epoch_id
        || context.committee_hash != group.committee_hash
    {
        return Err(BlsError::BindingMismatch);
    }
    if partials.len() < group.threshold {
        return Err(BlsError::InsufficientThreshold {
            got: partials.len(),
            needed: group.threshold,
        });
    }
    let chosen: Vec<(u64, G2Projective)> = partials
        .iter()
        .take(group.threshold)
        .map(|(&k, &v)| (k, v))
        .collect();
    let xs: Vec<Scalar> = chosen.iter().map(|&(i, _)| Scalar::from(i)).collect();
    let mut agg = G2Projective::identity();
    for (idx, (_, sig_j)) in chosen.iter().enumerate() {
        agg += sig_j * lagrange_coeff_zero(xs[idx], &xs);
    }
    let bytes = context.canonical_bytes()?;
    if !verify_bls_pairing(&group.group_pk, &bytes, &agg) {
        return Err(BlsError::InvalidSignature);
    }
    let sig_bytes = encode_g2(&agg);
    let beacon_output = domain_hash(BLS_OUT_DOMAIN, &sig_bytes);
    Ok(BlsSignatureCertificate {
        context: context.clone(),
        group_pk_bytes: encode_g1(&group.group_pk).to_vec(),
        signature_bytes: sig_bytes.to_vec(),
        signer_indices: chosen.iter().map(|&(i, _)| i).collect(),
        beacon_output,
    })
}

/// Independently verify a `BlsSignatureCertificate` using ONLY `expected_group_pk`
/// and canonical `BeaconContext` (zero trust in the combiner node!).
pub fn verify_bls_certificate(
    cert: &BlsSignatureCertificate,
    expected_group_pk: &G1Projective,
    expected_epoch: u64,
    expected_committee_hash: &Digest,
    expected_session_id: &Digest,
    expected_threshold: usize,
) -> Result<(), BlsError> {
    let c = &cert.context;
    if c.protocol_domain != BLS_PROTOCOL_DOMAIN
        || c.epoch_id != expected_epoch
        || c.committee_hash != *expected_committee_hash
        || c.dkg_session_id != *expected_session_id
    {
        return Err(BlsError::BindingMismatch);
    }
    if cert.signer_indices.len() < expected_threshold {
        return Err(BlsError::InsufficientThreshold {
            got: cert.signer_indices.len(),
            needed: expected_threshold,
        });
    }
    let mut uniq = BTreeSet::new();
    for &idx in &cert.signer_indices {
        if idx == 0 {
            return Err(BlsError::UnknownShareIndex(0));
        }
        if !uniq.insert(idx) {
            return Err(BlsError::DuplicateShareIndex(idx));
        }
    }
    let pk_arr: [u8; 48] = cert
        .group_pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| BlsError::InvalidPoint)?;
    let cert_pk = decode_g1(&pk_arr)?;
    if cert_pk != *expected_group_pk {
        return Err(BlsError::BindingMismatch);
    }
    let sig_arr: [u8; 96] = cert
        .signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| BlsError::InvalidPoint)?;
    let sig_pt = decode_g2(&sig_arr)?;
    let bytes = c.canonical_bytes()?;
    if !verify_bls_pairing(expected_group_pk, &bytes, &sig_pt) {
        return Err(BlsError::InvalidSignature);
    }
    if domain_hash(BLS_OUT_DOMAIN, &sig_arr) != cert.beacon_output {
        return Err(BlsError::BindingMismatch);
    }
    Ok(())
}

/// Strict variant of [`verify_bls_certificate`] that additionally verifies every
/// attributed signer index belongs to `expected_committee_indices` (fixes SEC-04).
pub fn verify_bls_certificate_for_committee(
    cert: &BlsSignatureCertificate,
    expected_group_pk: &G1Projective,
    expected_epoch: u64,
    expected_committee_hash: &Digest,
    expected_session_id: &Digest,
    expected_threshold: usize,
    expected_committee_indices: &BTreeSet<u64>,
) -> Result<(), BlsError> {
    for &idx in &cert.signer_indices {
        if !expected_committee_indices.contains(&idx) {
            return Err(BlsError::UnknownShareIndex(idx));
        }
    }
    verify_bls_certificate(
        cert,
        expected_group_pk,
        expected_epoch,
        expected_committee_hash,
        expected_session_id,
        expected_threshold,
    )
}
