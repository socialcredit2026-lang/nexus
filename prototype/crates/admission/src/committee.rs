//! Committee membership configuration, trusted quorum derivation, and canonical hashing.

use certificates::{committee_hash, trusted_quorum, CertificateError};
use crypto::{Digest, PublicKeyBytes};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeMember {
    pub validator_id: String,
    pub public_key: PublicKeyBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeConfig {
    pub epoch_id: u64,
    pub members: BTreeMap<String, PublicKeyBytes>,
    pub max_churn: usize,
}

impl CommitteeConfig {
    pub fn new(
        epoch_id: u64,
        members: BTreeMap<String, PublicKeyBytes>,
        max_churn: usize,
    ) -> Result<Self, CertificateError> {
        let _ = trusted_quorum(members.len())?;
        Ok(Self {
            epoch_id,
            members,
            max_churn,
        })
    }

    pub fn size(&self) -> usize {
        self.members.len()
    }

    pub fn quorum_threshold(&self) -> Result<usize, CertificateError> {
        trusted_quorum(self.members.len())
    }

    pub fn fault_bound_f(&self) -> Result<usize, CertificateError> {
        let _ = self.quorum_threshold()?;
        Ok((self.members.len() - 1) / 3)
    }

    pub fn committee_hash(&self) -> Result<Digest, CertificateError> {
        committee_hash(&self.members)
    }
}
