use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
#[cfg(feature = "keygen")]
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::{Attestation, NetworkVerificationConfig, Result, SignedAttestation, WitnessError};

/// Generate a new Ed25519 keypair
#[cfg(feature = "keygen")]
pub fn generate_keypair() -> (SigningKey, VerifyingKey) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

/// Sign an attestation
pub fn sign_attestation(attestation: &Attestation, signing_key: &SigningKey) -> Vec<u8> {
    let message = attestation.to_bytes();
    let signature = signing_key.sign(&message);
    signature.to_bytes().to_vec()
}

/// Verify a single signature on an attestation
pub fn verify_signature(
    attestation: &Attestation,
    signature: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<()> {
    let message = attestation.to_bytes();

    let sig = Signature::from_slice(signature).map_err(|_| WitnessError::InvalidSignature)?;

    verifying_key
        .verify_strict(&message, &sig)
        .map_err(|_| WitnessError::InvalidSignature)
}

/// Verify a complete signed attestation against network config
pub fn verify_signed_attestation(
    signed: &SignedAttestation,
    config: &NetworkVerificationConfig,
) -> Result<usize> {
    config.validate()?;
    if signed.attestation.network_id != config.id {
        return Err(WitnessError::NetworkIdMismatch {
            expected: config.id.clone(),
            actual: signed.attestation.network_id.clone(),
        });
    }

    if signed.signatures.signatures.is_empty() {
        return Err(WitnessError::InsufficientSignatures {
            got: 0,
            required: config.threshold,
        });
    }

    let mut unique_signers = HashSet::new();
    let mut verified_count = 0;

    for witness_sig in &signed.signatures.signatures {
        if !unique_signers.insert(witness_sig.witness_id.clone()) {
            return Err(WitnessError::DuplicateSigner(
                witness_sig.witness_id.clone(),
            ));
        }

        let witness_info = config
            .find_witness(&witness_sig.witness_id)
            .ok_or_else(|| WitnessError::WitnessNotFound(witness_sig.witness_id.clone()))?;
        let verifying_key = crate::decode_public_key(&witness_info.pubkey)?;

        if verify_signature(&signed.attestation, &witness_sig.signature, &verifying_key).is_ok() {
            verified_count += 1;
        }
    }

    if verified_count < config.threshold {
        return Err(WitnessError::InsufficientSignatures {
            got: verified_count,
            required: config.threshold,
        });
    }

    Ok(verified_count)
}

/// Constant-time string comparison to prevent timing attacks.
/// Used for auth token and password comparisons.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Hash content using SHA-256
pub fn hash_content(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Encode public key to hex
pub fn encode_public_key(key: &VerifyingKey) -> String {
    hex::encode(key.as_bytes())
}

/// Decode public key from hex
pub fn decode_public_key(hex_str: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(hex_str).map_err(|e| WitnessError::InvalidPublicKey(e.to_string()))?;

    let key_bytes: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| WitnessError::InvalidPublicKey("Invalid key length".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| WitnessError::InvalidPublicKey(e.to_string()))?;

    if verifying_key.is_weak() {
        return Err(WitnessError::InvalidPublicKey(
            "Weak Ed25519 public key".to_string(),
        ));
    }

    Ok(verifying_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttestationSignatures, SignatureScheme, SignedAttestation, WitnessSignature};

    fn test_network_config(pubkey: String) -> NetworkVerificationConfig {
        NetworkVerificationConfig {
            id: "test-net".to_string(),
            witnesses: vec![crate::VerificationWitnessInfo {
                id: "w1".to_string(),
                pubkey,
            }],
            threshold: 1,
            signature_scheme: SignatureScheme::Ed25519,
            federation: Default::default(),
        }
    }

    #[test]
    fn test_sign_and_verify() {
        let (signing_key, verifying_key) = generate_keypair();
        let attestation = Attestation::new([1; 32], "test-net".to_string(), 1);

        let signature = sign_attestation(&attestation, &signing_key);
        assert!(verify_signature(&attestation, &signature, &verifying_key).is_ok());
    }

    #[test]
    fn test_invalid_signature() {
        let (_, verifying_key) = generate_keypair();
        let attestation = Attestation::new([1; 32], "test-net".to_string(), 1);
        let bad_signature = vec![0u8; 64];

        assert!(verify_signature(&attestation, &bad_signature, &verifying_key).is_err());
    }

    #[test]
    fn test_hash_content() {
        let data = b"hello world";
        let hash = hash_content(data);
        assert_eq!(hash.len(), 32);

        // Same content should produce same hash
        let hash2 = hash_content(data);
        assert_eq!(hash, hash2);
    }

    #[test]
    fn test_public_key_encoding() {
        let (_, verifying_key) = generate_keypair();
        let encoded = encode_public_key(&verifying_key);
        let decoded = decode_public_key(&encoded).unwrap();
        assert_eq!(verifying_key, decoded);
    }

    #[test]
    fn test_reject_weak_ed25519_key_and_universal_forgery() {
        // The identity point is a canonical small-order Ed25519 public key.
        let mut identity_bytes = [0u8; 32];
        identity_bytes[0] = 1;
        let identity = VerifyingKey::from_bytes(&identity_bytes).unwrap();
        let attestation = Attestation::new([1; 32], "test-net".to_string(), 1);

        // For the identity key, R = identity and S = 0 is a universal forgery
        // under the non-strict Ed25519 verification equation.
        let mut forged_signature = vec![0u8; 64];
        forged_signature[0] = 1;
        assert!(verify_signature(&attestation, &forged_signature, &identity).is_err());
        assert!(decode_public_key(&hex::encode(identity_bytes)).is_err());

        let config = test_network_config(hex::encode(identity_bytes));
        let signed = SignedAttestation {
            attestation,
            signatures: AttestationSignatures {
                signatures: vec![WitnessSignature {
                    witness_id: "w1".to_string(),
                    signature: forged_signature,
                }],
            },
        };
        assert!(matches!(
            verify_signed_attestation(&signed, &config),
            Err(WitnessError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn test_reject_duplicate_multisig_signers() {
        let (signing_key, verifying_key) = generate_keypair();
        let attestation = Attestation::new([1; 32], "test-net".to_string(), 1);
        let signature = sign_attestation(&attestation, &signing_key);
        let config = test_network_config(encode_public_key(&verifying_key));

        let signed = SignedAttestation {
            attestation,
            signatures: AttestationSignatures {
                signatures: vec![
                    WitnessSignature {
                        witness_id: "w1".to_string(),
                        signature: signature.clone(),
                    },
                    WitnessSignature {
                        witness_id: "w1".to_string(),
                        signature,
                    },
                ],
            },
        };

        assert!(matches!(
            verify_signed_attestation(&signed, &config),
            Err(WitnessError::DuplicateSigner(id)) if id == "w1"
        ));
    }

    #[test]
    fn test_reject_attestation_from_wrong_network() {
        let (signing_key, verifying_key) = generate_keypair();
        let attestation = Attestation::new([1; 32], "other-net".to_string(), 1);
        let signature = sign_attestation(&attestation, &signing_key);
        let config = test_network_config(encode_public_key(&verifying_key));
        let signed = SignedAttestation {
            attestation,
            signatures: AttestationSignatures {
                signatures: vec![WitnessSignature {
                    witness_id: "w1".to_string(),
                    signature,
                }],
            },
        };

        assert!(matches!(
            verify_signed_attestation(&signed, &config),
            Err(WitnessError::NetworkIdMismatch { expected, actual })
                if expected == "test-net" && actual == "other-net"
        ));
    }
}
