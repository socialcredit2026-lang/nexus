//! Commit–reveal seed derivation and deterministic, churn-bounded committee election.

use crate::committee::CommitteeConfig;
use canonical_encoding::encode_canonical;
use certificates::trusted_quorum;
use crypto::{
    domain_hash, sign_domain, verify_domain, Digest, PublicKeyBytes, SignatureBytes, SigningKey,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const ELIGIBLE_DOMAIN: &str = "NEXUS:ELIGIBLE:v1";
pub const SEED_COMMIT_DOMAIN: &str = "NEXUS:SEED_COMMIT:v1";
pub const SEED_REVEAL_DOMAIN: &str = "NEXUS:SEED_REVEAL:v1";
pub const SEED_FINAL_DOMAIN: &str = "NEXUS:SEED_FINAL:v1";
pub const SEED_FALLBACK_DOMAIN: &str = "NEXUS:SEED_FALLBACK:v1";
pub const ELECT_SCORE_DOMAIN: &str = "NEXUS:ELECT_SCORE:v1";

#[derive(Debug, Error)]
pub enum ElectionError {
    #[error("insufficient seed commits: got {got}, need {needed}")]
    InsufficientCommits { got: usize, needed: usize },
    #[error("unknown contributor: {0}")]
    UnknownContributor(String),
    #[error("duplicate seed commit from: {0}")]
    DuplicateCommit(String),
    #[error("epoch mismatch in seed message: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },
    #[error("invalid signature from contributor: {0}")]
    InvalidSignature(String),
    #[error("eligible set too small: got {got}, need {needed}")]
    InsufficientEligible { got: usize, needed: usize },
    #[error("churn bound violated: cannot select {target} members while keeping at least {min_incumbents} incumbents (max_churn={max_churn})")]
    ChurnBoundUnsatisfiable {
        target: usize,
        min_incumbents: usize,
        max_churn: usize,
    },
    #[error("invalid committee size: {0}")]
    InvalidCommitteeSize(String),
    #[error("encoding error: {0}")]
    Encoding(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedCommitPayload {
    pub epoch_id: u64,
    pub contributor_id: String,
    pub commitment: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedCommit {
    pub payload: SeedCommitPayload,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedRevealPayload {
    pub epoch_id: u64,
    pub contributor_id: String,
    pub entropy: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedReveal {
    pub payload: SeedRevealPayload,
    pub signature: Vec<u8>,
}

impl SeedCommit {
    pub fn compute_commitment(
        epoch_id: u64,
        contributor_id: &str,
        entropy: &Digest,
    ) -> Result<Digest, ElectionError> {
        let bytes = encode_canonical(&(epoch_id, contributor_id, entropy))
            .map_err(|e| ElectionError::Encoding(e.to_string()))?;
        Ok(domain_hash(SEED_COMMIT_DOMAIN, &bytes))
    }

    pub fn sign(
        epoch_id: u64,
        contributor_id: impl Into<String>,
        entropy: &Digest,
        sk: &SigningKey,
    ) -> Result<Self, ElectionError> {
        let cid = contributor_id.into();
        let commitment = Self::compute_commitment(epoch_id, &cid, entropy)?;
        let payload = SeedCommitPayload {
            epoch_id,
            contributor_id: cid,
            commitment,
        };
        let bytes =
            encode_canonical(&payload).map_err(|e| ElectionError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(sk, SEED_COMMIT_DOMAIN, &bytes);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }
}

impl SeedReveal {
    pub fn sign(
        epoch_id: u64,
        contributor_id: impl Into<String>,
        entropy: Digest,
        sk: &SigningKey,
    ) -> Result<Self, ElectionError> {
        let payload = SeedRevealPayload {
            epoch_id,
            contributor_id: contributor_id.into(),
            entropy,
        };
        let bytes =
            encode_canonical(&payload).map_err(|e| ElectionError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = sign_domain(sk, SEED_REVEAL_DOMAIN, &bytes);
        Ok(Self {
            payload,
            signature: sig.to_vec(),
        })
    }
}

/// Deterministic root binding the sealed eligible candidate set after cutoff `C_join`.
pub fn eligible_set_root(
    epoch_id: u64,
    eligible: &BTreeMap<String, PublicKeyBytes>,
) -> Result<Digest, ElectionError> {
    let entries: Vec<(&String, &PublicKeyBytes)> = eligible.iter().collect();
    let bytes = encode_canonical(&(epoch_id, entries))
        .map_err(|e| ElectionError::Encoding(e.to_string()))?;
    Ok(domain_hash(ELIGIBLE_DOMAIN, &bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedOutcome {
    pub final_seed: Digest,
    pub valid_commits: usize,
    pub valid_reveals: Vec<String>,
    pub missing_or_invalid_reveals: Vec<String>,
    pub used_fallback: bool,
}

/// Derive the epoch election seed from sealed `SeedCommit`s and `SeedReveal`s.
///
/// Rules (matching `docs/election-seed-protocol.md`):
/// - Requires `>= q = 2f + 1` unique valid commits from `active_committee`.
/// - Invalid reveals (bad sig or commitment mismatch) are discarded and listed as missing.
/// - If `>= f + 1` valid reveals exist, derives `SEED_FINAL`.
/// - Otherwise deterministically falls back to `SEED_FALLBACK` over sealed `commit_root`.
pub fn derive_epoch_seed(
    epoch_id: u64,
    eligible_root: &Digest,
    prev_epoch_seed: &Digest,
    active_committee: &BTreeMap<String, PublicKeyBytes>,
    commits: &[SeedCommit],
    reveals: &[SeedReveal],
) -> Result<SeedOutcome, ElectionError> {
    let n = active_committee.len();
    let q = trusted_quorum(n).map_err(|e| ElectionError::InvalidCommitteeSize(e.to_string()))?;
    let f = (n - 1) / 3;
    let min_reveals = f + 1;

    let mut commit_map: BTreeMap<String, Digest> = BTreeMap::new();
    for c in commits {
        if c.payload.epoch_id != epoch_id {
            return Err(ElectionError::EpochMismatch {
                expected: epoch_id,
                got: c.payload.epoch_id,
            });
        }
        let Some(pk) = active_committee.get(&c.payload.contributor_id) else {
            return Err(ElectionError::UnknownContributor(
                c.payload.contributor_id.clone(),
            ));
        };
        if commit_map.contains_key(&c.payload.contributor_id) {
            return Err(ElectionError::DuplicateCommit(
                c.payload.contributor_id.clone(),
            ));
        }
        let bytes =
            encode_canonical(&c.payload).map_err(|e| ElectionError::Encoding(e.to_string()))?;
        let sig: SignatureBytes = c
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ElectionError::InvalidSignature(c.payload.contributor_id.clone()))?;
        verify_domain(pk, SEED_COMMIT_DOMAIN, &bytes, &sig)
            .map_err(|_| ElectionError::InvalidSignature(c.payload.contributor_id.clone()))?;
        commit_map.insert(c.payload.contributor_id.clone(), c.payload.commitment);
    }

    if commit_map.len() < q {
        return Err(ElectionError::InsufficientCommits {
            got: commit_map.len(),
            needed: q,
        });
    }

    // Validate reveals against sealed commitments; invalid/tampered reveals are excluded deterministically.
    let mut valid_reveal_map: BTreeMap<String, Digest> = BTreeMap::new();
    for r in reveals {
        if r.payload.epoch_id != epoch_id {
            continue;
        }
        let Some(expected_commit) = commit_map.get(&r.payload.contributor_id) else {
            continue;
        };
        if valid_reveal_map.contains_key(&r.payload.contributor_id) {
            continue;
        }
        let Some(pk) = active_committee.get(&r.payload.contributor_id) else {
            continue;
        };
        let Ok(bytes) = encode_canonical(&r.payload) else {
            continue;
        };
        let Ok(sig) = SignatureBytes::try_from(r.signature.as_slice()) else {
            continue;
        };
        if verify_domain(pk, SEED_REVEAL_DOMAIN, &bytes, &sig).is_err() {
            continue;
        }
        let Ok(recomputed) =
            SeedCommit::compute_commitment(epoch_id, &r.payload.contributor_id, &r.payload.entropy)
        else {
            continue;
        };
        if recomputed == *expected_commit {
            valid_reveal_map.insert(r.payload.contributor_id.clone(), r.payload.entropy);
        }
    }

    let valid_reveals: Vec<String> = valid_reveal_map.keys().cloned().collect();
    let missing_or_invalid_reveals: Vec<String> = commit_map
        .keys()
        .filter(|id| !valid_reveal_map.contains_key(*id))
        .cloned()
        .collect();

    if valid_reveal_map.len() >= min_reveals {
        let sorted_reveals: Vec<(&String, &Digest)> = valid_reveal_map.iter().collect();
        let bytes = encode_canonical(&(epoch_id, eligible_root, prev_epoch_seed, sorted_reveals))
            .map_err(|e| ElectionError::Encoding(e.to_string()))?;
        Ok(SeedOutcome {
            final_seed: domain_hash(SEED_FINAL_DOMAIN, &bytes),
            valid_commits: commit_map.len(),
            valid_reveals,
            missing_or_invalid_reveals,
            used_fallback: false,
        })
    } else {
        let sorted_commits: Vec<(&String, &Digest)> = commit_map.iter().collect();
        let bytes = encode_canonical(&(epoch_id, eligible_root, prev_epoch_seed, sorted_commits))
            .map_err(|e| ElectionError::Encoding(e.to_string()))?;
        Ok(SeedOutcome {
            final_seed: domain_hash(SEED_FALLBACK_DOMAIN, &bytes),
            valid_commits: commit_map.len(),
            valid_reveals,
            missing_or_invalid_reveals,
            used_fallback: true,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElectionResult {
    pub target_epoch: u64,
    pub eligible_set_root: Digest,
    pub final_seed: Digest,
    pub elected_committee: CommitteeConfig,
    pub committee_hash: Digest,
    pub replaced_seats: usize,
}

fn score_candidate(seed: &Digest, target_epoch: u64, id: &str, pk: &PublicKeyBytes) -> Digest {
    let bytes = encode_canonical(&(seed, target_epoch, id, pk)).expect("canonical score encode");
    domain_hash(ELECT_SCORE_DOMAIN, &bytes)
}

/// Deterministically elect a committee of size `prev.size()` from `eligible`,
/// strictly excluding `disqualified` IDs and enforcing `prev.max_churn`.
pub fn elect_committee(
    prev: &CommitteeConfig,
    eligible: &BTreeMap<String, PublicKeyBytes>,
    disqualified: &BTreeSet<String>,
    seed: &Digest,
) -> Result<ElectionResult, ElectionError> {
    let target_size = prev.size();
    let min_incumbents = target_size.saturating_sub(prev.max_churn);
    let target_epoch = prev.epoch_id.saturating_add(1);

    let filtered: BTreeMap<String, PublicKeyBytes> = eligible
        .iter()
        .filter(|(id, _)| !disqualified.contains(*id))
        .map(|(id, pk)| (id.clone(), *pk))
        .collect();

    if filtered.len() < target_size {
        return Err(ElectionError::InsufficientEligible {
            got: filtered.len(),
            needed: target_size,
        });
    }

    let mut incumbents: Vec<(Digest, String, PublicKeyBytes)> = Vec::new();
    let mut challengers: Vec<(Digest, String, PublicKeyBytes)> = Vec::new();
    for (id, pk) in &filtered {
        let s = score_candidate(seed, target_epoch, id, pk);
        if prev.members.get(id) == Some(pk) {
            incumbents.push((s, id.clone(), *pk));
        } else {
            challengers.push((s, id.clone(), *pk));
        }
    }
    incumbents.sort();
    challengers.sort();

    if incumbents.len() < min_incumbents {
        return Err(ElectionError::ChurnBoundUnsatisfiable {
            target: target_size,
            min_incumbents,
            max_churn: prev.max_churn,
        });
    }

    // Reserve at least `min_incumbents` highest-scoring incumbents, then fill remaining
    // slots deterministically from the best remaining candidates (incumbents or challengers).
    let mut elected = BTreeMap::new();
    for (_, id, pk) in incumbents.iter().take(min_incumbents) {
        elected.insert(id.clone(), *pk);
    }

    let mut pool: Vec<(Digest, String, PublicKeyBytes)> = incumbents
        .into_iter()
        .skip(min_incumbents)
        .chain(challengers)
        .collect();
    pool.sort();

    for (_, id, pk) in pool {
        if elected.len() == target_size {
            break;
        }
        elected.insert(id, pk);
    }

    let replaced_seats = elected
        .iter()
        .filter(|(id, pk)| prev.members.get(*id) != Some(*pk))
        .count();

    let elected_committee = CommitteeConfig::new(target_epoch, elected, prev.max_churn)
        .map_err(|e| ElectionError::InvalidCommitteeSize(e.to_string()))?;
    let c_hash = elected_committee
        .committee_hash()
        .map_err(|e| ElectionError::InvalidCommitteeSize(e.to_string()))?;
    let e_root = eligible_set_root(prev.epoch_id, &filtered)?;

    Ok(ElectionResult {
        target_epoch,
        eligible_set_root: e_root,
        final_seed: *seed,
        elected_committee,
        committee_hash: c_hash,
        replaced_seats,
    })
}

/// Replaceable, unbiasable external randomness beacon trait (remediates v0.14 F3).
/// Allows plugging a threshold BLS / drand-style VRF beacon in place of commit–reveal
/// to eliminate the measured 1.638x last-revealer withholding bias.
pub trait RandomnessBeacon {
    fn verify_beacon_output(
        &self,
        epoch_id: u64,
        prev_epoch_seed: &Digest,
        output: &Digest,
        proof: &[u8],
    ) -> Result<(), ElectionError>;
}

/// Deterministic, order-independent genesis seed binding committee 0 (remediates v0.14 F1).
pub fn genesis_epoch_seed(genesis_committee_hash: &Digest) -> Digest {
    domain_hash("NEXUS:GENESIS_SEED:v1", genesis_committee_hash)
}
