//! Deterministic CBOR canonical encoding helpers for NEXUS Core v0.1.
//!
//! All types serialized with [`encode_canonical`] must avoid unordered maps
//! (e.g. `HashMap`) so two independent implementations produce identical bytes.

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EncodingError {
    #[error("canonical CBOR serialization failed: {0}")]
    Serialize(String),
    #[error("canonical CBOR deserialization failed: {0}")]
    Deserialize(String),
    #[error("input bytes are not canonical CBOR")]
    NonCanonical,
}

/// Encode a serializable value to deterministic CBOR bytes.
pub fn encode_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, EncodingError> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf)
        .map_err(|e| EncodingError::Serialize(e.to_string()))?;
    Ok(buf)
}

/// Decode a value and verify that re-encoding yields the exact same bytes.
pub fn decode_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T, EncodingError> {
    let value: T = ciborium::de::from_reader(bytes)
        .map_err(|e| EncodingError::Deserialize(e.to_string()))?;
    let reencoded = encode_canonical(&value)?;
    if reencoded != bytes {
        return Err(EncodingError::NonCanonical);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Sample {
        version: u32,
        label: String,
    }

    #[test]
    fn roundtrip_is_deterministic() {
        let s = Sample {
            version: 1,
            label: "nexus".into(),
        };
        let b1 = encode_canonical(&s).unwrap();
        let b2 = encode_canonical(&s).unwrap();
        assert_eq!(b1, b2);
        let decoded: Sample = decode_canonical(&b1).unwrap();
        assert_eq!(decoded, s);
    }

    #[test]
    fn rfc8949_shortest_integer_and_string_vectors() {
        // RFC 8949 §4.2.1 preferred serialization vectors
        assert_eq!(encode_canonical(&0u64).unwrap(), vec![0x00]);
        assert_eq!(encode_canonical(&23u64).unwrap(), vec![0x17]);
        assert_eq!(encode_canonical(&24u64).unwrap(), vec![0x18, 0x18]);
        assert_eq!(encode_canonical(&1000u64).unwrap(), vec![0x19, 0x03, 0xe8]);
        assert_eq!(encode_canonical(&"").unwrap(), vec![0x60]);
        assert_eq!(encode_canonical(&"a").unwrap(), vec![0x61, 0x61]);

        // Overlong non-canonical integer encoding of 23 (0x18 0x17 instead of 0x17) MUST fail.
        let overlong_23 = vec![0x18, 0x17];
        assert!(matches!(
            decode_canonical::<u64>(&overlong_23),
            Err(EncodingError::NonCanonical)
        ));
    }
}
