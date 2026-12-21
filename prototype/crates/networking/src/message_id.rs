//! Deterministic gossip `MessageId` derived from authenticated envelope content.

use crate::envelope::SignedEnvelope;
use crate::error::NetworkError;
use canonical_encoding::encode_canonical;
use crypto::{domain_hash, Digest};
use serde::{Deserialize, Serialize};

pub const GOSSIP_MSG_ID_DOMAIN: &str = "NEXUS:GOSSIP_MSG_ID:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MessageId(pub Digest);

impl MessageId {
    pub fn from_envelope(env: &SignedEnvelope) -> Result<Self, NetworkError> {
        let bytes =
            encode_canonical(&env.payload).map_err(|e| NetworkError::Encoding(e.to_string()))?;
        Ok(Self(domain_hash(GOSSIP_MSG_ID_DOMAIN, &bytes)))
    }
}
