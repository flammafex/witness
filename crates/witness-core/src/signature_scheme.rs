use serde::{Deserialize, Deserializer, Serialize};

/// Signature scheme used by the network.
///
/// The field is retained in network configuration for wire compatibility, but
/// Ed25519 is the only accepted scheme.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default, schemars::JsonSchema,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum SignatureScheme {
    #[default]
    Ed25519,
}

impl std::fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ed25519")
    }
}

/// Ed25519 multi-signatures, one signature per witness.
///
/// This is intentionally a strict multisig-only type. Its serde shape is
/// `{ "signatures": [...] }`, so a `SignedAttestation` retains the existing
/// nested wire shape `{ "signatures": { "signatures": [...] } }`.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AttestationSignatures {
    pub signatures: Vec<crate::WitnessSignature>,
}

/// Reject aggregate-only and mixed legacy payloads rather than silently
/// ignoring their discriminator keys. Unknown non-discriminative keys remain
/// tolerated for forward compatibility.
impl<'de> Deserialize<'de> for AttestationSignatures {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        let object = value.as_object().ok_or_else(|| {
            serde::de::Error::custom("malformed attestation signatures: expected an object")
        })?;

        if object.contains_key("signature") || object.contains_key("signers") {
            return Err(serde::de::Error::custom(
                "malformed attestation signatures: expected multisig `signatures` only",
            ));
        }

        let signatures = object.get("signatures").ok_or_else(|| {
            serde::de::Error::custom(
                "malformed attestation signatures: expected multisig `signatures` only",
            )
        })?;
        let signatures =
            serde_json::from_value(signatures.clone()).map_err(serde::de::Error::custom)?;
        Ok(Self { signatures })
    }
}

impl AttestationSignatures {
    pub fn new_multisig() -> Self {
        Self {
            signatures: Vec::new(),
        }
    }

    pub fn add_signature_multisig(&mut self, witness_id: String, signature: Vec<u8>) {
        self.signatures.push(crate::WitnessSignature {
            witness_id,
            signature,
        });
    }

    pub fn signer_count(&self) -> usize {
        self.signatures.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multisig_json() -> &'static str {
        r#"{"signatures":[{"witness_id":"w1","signature":"0102030405"},{"witness_id":"w2","signature":"aabbcc"}]}"#
    }

    #[test]
    fn accepts_canonical_multisig() {
        let value: AttestationSignatures = serde_json::from_str(multisig_json()).unwrap();
        assert_eq!(value.signatures.len(), 2);
    }

    #[test]
    fn accepts_empty_multisig() {
        let value: AttestationSignatures = serde_json::from_str(r#"{"signatures":[]}"#).unwrap();
        assert!(value.signatures.is_empty());
    }

    #[test]
    fn accepts_multisig_with_unknown_key() {
        let value: AttestationSignatures =
            serde_json::from_str(r#"{"signatures":[],"extra":"ignored"}"#).unwrap();
        assert!(value.signatures.is_empty());
    }

    #[test]
    fn rejects_legacy_aggregate_wire_shapes() {
        let cases = [
            r#"{"signature":"deadbeef","signers":["w1"]}"#,
            r#"{"signatures":[],"signature":"deadbeef","signers":["w1"]}"#,
            r#"{"signatures":[],"signature":"deadbeef"}"#,
            r#"{"signatures":[],"signers":["w1"]}"#,
            r#"{"signature":"deadbeef"}"#,
            r#"{"signers":["w1"]}"#,
            r#"{"signature":null,"signers":["w1"]}"#,
            r#"{"signature":"deadbeef","signers":null}"#,
            r#"{"signature":null,"signers":null}"#,
            r#"{"signatures":[],"signature":null,"signers":null}"#,
        ];

        for json in cases {
            let result = serde_json::from_str::<AttestationSignatures>(json);
            assert!(result.is_err(), "legacy shape should reject: {json}");
        }
    }

    #[test]
    fn rejects_missing_or_null_multisig_field() {
        for json in [
            r#"{}"#,
            r#"{"signatures":null}"#,
            r#"{"signatures":"not-an-array"}"#,
        ] {
            assert!(serde_json::from_str::<AttestationSignatures>(json).is_err());
        }
    }

    #[test]
    fn signature_scheme_is_lowercase_ed25519_only() {
        assert_eq!(
            serde_json::to_string(&SignatureScheme::Ed25519).unwrap(),
            "\"ed25519\""
        );
        assert_eq!(
            serde_json::from_str::<SignatureScheme>("\"ed25519\"").unwrap(),
            SignatureScheme::Ed25519
        );
        assert!(serde_json::from_str::<SignatureScheme>("\"bls\"").is_err());
        assert!(serde_json::from_str::<SignatureScheme>("\"BLS\"").is_err());
    }
}
