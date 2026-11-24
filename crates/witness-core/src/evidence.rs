//! The evidence export package (`docs/architecture/evidence-records.md`).
//!
//! Only a container: every record, receipt, and proof in it must be checked
//! against the recipient's own trust settings.

use serde::{Deserialize, Serialize};

use crate::{KeyHistory, ProofBundle};

/// The only package format this version reads and writes.
pub const EVIDENCE_PACKAGE_FORMAT: &str = "witness-evidence/v1";

/// One document's evidence, as exported by the issuing gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct EvidencePackage {
    /// Always [`EVIDENCE_PACKAGE_FORMAT`].
    pub format: String,
    pub document: DocumentEvidence,
    pub receipt: ReceiptEvidence,
    /// The Witness log proof, when the receipt is logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_bundle: Option<ProofBundle>,
    /// The gateway's key history; authenticate it against your own pin.
    pub key_history: KeyHistory,
}

/// The evidence record for the client's document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct DocumentEvidence {
    /// The SHA-256 hash the client submitted, encoded as lowercase hex.
    #[serde(with = "crate::serde_hex::array32")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub sha256: [u8; 32],
    /// Base64-encoded DER RFC 4998 evidence record.
    #[serde(with = "base64_bytes")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub evidence_record: Vec<u8>,
}

/// The exact signed receipt bytes and their evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ReceiptEvidence {
    /// Base64-encoded exact bytes of the `SignedAttestation` JSON that was timestamped.
    #[serde(with = "base64_bytes")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub content: Vec<u8>,
    /// SHA-256 of the decoded `content` bytes, encoded as lowercase hex.
    #[serde(with = "crate::serde_hex::array32")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub sha256: [u8; 32],
    /// Base64-encoded DER RFC 4998 evidence record.
    #[serde(with = "base64_bytes")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub evidence_record: Vec<u8>,
}

mod base64_bytes {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        STANDARD
            .decode(encoded.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_round_trips_and_rejects_unknown_fields() {
        let config = serde_json::json!({
            "id": "n", "key_epoch": 1,
            "log": {"origin": "example.org/log", "public_key": hex::encode([9; 32])},
            "witnesses": [{"id": "example.org/w1", "pubkey": hex::encode([7; 32])}],
            "threshold": 1, "signature_scheme": "ed25519",
            "time_policy": {"max_skew_secs": 300}
        });
        let package = serde_json::json!({
            "format": EVIDENCE_PACKAGE_FORMAT,
            "document": {"sha256": hex::encode([1; 32]), "evidence_record": "AQI="},
            "receipt": {"content": "e30=", "sha256": hex::encode([2; 32]), "evidence_record": "AwQ="},
            "key_history": {"genesis": config, "transitions": []}
        });
        let parsed: EvidencePackage = serde_json::from_value(package.clone()).unwrap();
        assert_eq!(parsed.document.evidence_record, [1, 2]);
        assert_eq!(parsed.receipt.content, b"{}");
        assert_eq!(serde_json::to_value(&parsed).unwrap(), package);

        let mut extra = package;
        extra["document"]["trust_anchor"] = "x".into();
        assert!(serde_json::from_value::<EvidencePackage>(extra).is_err());
    }
}
