use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

use crate::{note::validate_name, Result, SignatureScheme, WitnessError};

/// The canonical receipt record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Attestation {
    /// SHA-256 hash of the content being timestamped.
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub hash: [u8; 32],
    /// Gateway-assigned Unix timestamp in seconds.
    pub timestamp: u64,
    pub network_id: String,
    pub sequence: u64,
    pub key_epoch: u64,
}

impl Attestation {
    /// Encode `hash || timestamp || str(network_id) || sequence || key_epoch`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(60 + self.network_id.len());
        bytes.extend_from_slice(&self.hash);
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        crate::message::write_str(&mut bytes, &self.network_id);
        bytes.extend_from_slice(&self.sequence.to_le_bytes());
        bytes.extend_from_slice(&self.key_epoch.to_le_bytes());
        bytes
    }
}

impl fmt::Display for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Attestation(hash={}, ts={}, net={}, seq={}, epoch={})",
            hex::encode(self.hash),
            self.timestamp,
            self.network_id,
            self.sequence,
            self.key_epoch
        )
    }
}

/// A witness's Ed25519 signature and its signed Unix timestamp in seconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WitnessSignature {
    pub witness_id: String,
    pub signed_at: u64,
    #[serde(with = "crate::serde_hex::vec")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignedAttestation {
    pub attestation: Attestation,
    pub signatures: Vec<WitnessSignature>,
}

impl SignedAttestation {
    pub fn new(attestation: Attestation) -> Self {
        Self {
            attestation,
            signatures: Vec::new(),
        }
    }

    pub fn add_signature(&mut self, witness_id: String, signed_at: u64, signature: Vec<u8>) {
        self.signatures.push(WitnessSignature {
            witness_id,
            signed_at,
            signature,
        });
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WitnessInfo {
    pub id: String,
    /// Ed25519 public key (32 bytes, hex encoded).
    pub pubkey: String,
    pub endpoint: String,
    /// Bearer token for the witness's signing endpoints; never serialized.
    #[serde(default, skip_serializing)]
    #[schemars(skip)]
    pub auth_token: Option<String>,
}

/// Bounds receipt timestamp skew and future checkpoint cosignature timestamps.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(default)]
pub struct TimePolicy {
    pub max_skew_secs: u64,
}

impl Default for TimePolicy {
    fn default() -> Self {
        Self { max_skew_secs: 300 }
    }
}

/// An immutable C2SP log origin and its Ed25519 key for this key epoch.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogInfo {
    pub origin: String,
    /// Ed25519 public key (32 bytes, hex encoded).
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkConfig {
    pub id: String,
    pub key_epoch: u64,
    pub log: LogInfo,
    pub witnesses: Vec<WitnessInfo>,
    pub threshold: usize,
    #[serde(default)]
    pub signature_scheme: SignatureScheme,
    #[serde(default)]
    pub time_policy: TimePolicy,
}

impl NetworkConfig {
    pub fn validate(&self) -> Result<()> {
        self.verification_config().map(|_| ())
    }

    /// Project the operational configuration into a validated, secret-free trust anchor.
    pub fn verification_config(&self) -> Result<NetworkVerificationConfig> {
        let config = NetworkVerificationConfig {
            id: self.id.clone(),
            key_epoch: self.key_epoch,
            log: self.log.clone(),
            witnesses: self
                .witnesses
                .iter()
                .map(|witness| VerificationWitnessInfo {
                    id: witness.id.clone(),
                    pubkey: witness.pubkey.clone(),
                })
                .collect(),
            threshold: self.threshold,
            signature_scheme: self.signature_scheme,
            time_policy: self.time_policy,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn find_witness(&self, id: &str) -> Option<&WitnessInfo> {
        self.witnesses.iter().find(|witness| witness.id == id)
    }
}

/// Public witness identity without an endpoint or authentication token.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VerificationWitnessInfo {
    pub id: String,
    /// Ed25519 public key (32 bytes, hex encoded).
    pub pubkey: String,
}

/// Secret-free trust anchor for verifying protocol objects. Operator files can
/// also be read into this type: serde ignores their operational fields.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkVerificationConfig {
    pub id: String,
    pub key_epoch: u64,
    pub log: LogInfo,
    pub witnesses: Vec<VerificationWitnessInfo>,
    pub threshold: usize,
    #[serde(default)]
    pub signature_scheme: SignatureScheme,
    #[serde(default)]
    pub time_policy: TimePolicy,
}

impl NetworkVerificationConfig {
    pub fn validate(&self) -> Result<()> {
        let invalid = WitnessError::InvalidVerificationConfig;
        if self.id.trim().is_empty() {
            return Err(invalid("network id must be nonempty".into()));
        }
        let witness_count = self.witnesses.len();
        if witness_count == 0 {
            return Err(invalid("at least one witness is required".into()));
        }
        if witness_count >= crate::note::MAX_SIGNATURES {
            return Err(invalid("too many signers for a checkpoint note".into()));
        }
        // Equivalent to threshold * 2 > witness_count, without overflow.
        if self.threshold <= witness_count / 2 || self.threshold > witness_count {
            return Err(invalid(format!(
                "threshold {} must be a majority of {witness_count} witnesses",
                self.threshold
            )));
        }
        if !(1..=3600).contains(&self.time_policy.max_skew_secs) {
            return Err(invalid("max_skew_secs must be between 1 and 3600".into()));
        }

        validate_name(&self.log.origin).map_err(|err| invalid(format!("log origin: {err}")))?;
        let log_key = crate::decode_public_key(&self.log.public_key)?.to_bytes();
        let mut witness_ids = HashSet::new();
        let mut decoded_keys = HashSet::new();
        for witness in &self.witnesses {
            validate_name(&witness.id).map_err(|err| invalid(format!("witness id: {err}")))?;
            if !witness_ids.insert(witness.id.as_str()) {
                return Err(invalid(format!("duplicate witness id '{}'", witness.id)));
            }
            let decoded = crate::decode_public_key(&witness.pubkey)?.to_bytes();
            if decoded == log_key {
                return Err(invalid(format!(
                    "log key must differ from the key for witness '{}'",
                    witness.id
                )));
            }
            if !decoded_keys.insert(decoded) {
                return Err(invalid(format!(
                    "duplicate decoded public key for witness '{}'",
                    witness.id
                )));
            }
        }
        Ok(())
    }

    pub fn find_witness(&self, id: &str) -> Option<&VerificationWitnessInfo> {
        self.witnesses.iter().find(|witness| witness.id == id)
    }
}

/// Request to create or retrieve the canonical attestation job for a hash.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateAttestationRequest {
    /// SHA-256 hash to attest (hex encoded).
    pub hash: String,
}

/// Durable lifecycle state of an attestation job.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AttestationJobStatus {
    Pending,
    Retryable,
    Confirmed,
    Failed,
}

/// Stable job snapshot. A signed attestation is only present once confirmed.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AttestationJobResponse {
    pub attestation: Attestation,
    pub status: AttestationJobStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_attestation: Option<SignedAttestation>,
    /// Number of leases issued for this job.
    pub attempts: u32,
    /// Unix timestamp at which a pending/retryable job is next eligible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VerifyRequest {
    pub attestation: SignedAttestation,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VerifyResponse {
    pub valid: bool,
    pub verified_signatures: usize,
    pub required_signatures: usize,
    pub signed_at_latest: Option<u64>,
    pub message: String,
}

/// Gateway request to a witness for a receipt signature.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignRequest {
    pub attestation: Attestation,
}

/// Witness response to a receipt signing request.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SignResponse {
    pub witness_id: String,
    pub signed_at: u64,
    #[serde(with = "crate::serde_hex::vec")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub signature: Vec<u8>,
}

/// A C2SP checkpoint note, returned by `GET /v1/log/checkpoint[/{size}]`.
/// Verify it with `verify_checkpoint` before trusting any of its contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CheckpointResponse {
    pub checkpoint: String,
}

/// Public-facing summary of the network, returned by `GET /v1/config`.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NetworkConfigPublic {
    pub id: String,
    pub key_epoch: u64,
    pub threshold: usize,
    pub signature_scheme: SignatureScheme,
    pub witness_count: usize,
}

/// Event broadcast to WebSocket clients when an attestation is created.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AttestationEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub hash: String,
    pub timestamp: u64,
}

/// A batch of receipt leaves committed by a Merkle root.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AttestationBatch {
    pub id: u64,
    pub network_id: String,
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub merkle_root: [u8; 32],
    pub period_start: u64,
    pub period_end: u64,
    pub attestation_count: u64,
}
