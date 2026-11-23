//! Verification of co-signed key transitions and receipt key retirement.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::crypto::{verify_message, verify_quorum};
use crate::message::{signed_message, write_str, KEY_SET_DOMAIN, KEY_TRANSITION_DOMAIN};
use crate::{
    decode_public_key, hash_content, verify_signed_attestation, LogInfo, NetworkVerificationConfig,
    ReceiptVerification, Result, SignatureScheme, SignedAttestation, VerificationWitnessInfo,
    WitnessError, WitnessSignature,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeySet {
    pub key_epoch: u64,
    pub witnesses: Vec<VerificationWitnessInfo>,
    pub threshold: usize,
    pub log_public_key: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogCheckpointRef {
    pub tree_size: u64,
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub root_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum TransitionReason {
    Routine,
    Compromise,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyTransitionBody {
    pub network_id: String,
    pub from_epoch: u64,
    /// Digest of the departing epoch's complete verification configuration.
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub from_key_set_digest: [u8; 32],
    pub to: KeySet,
    pub effective_at: u64,
    pub reason: TransitionReason,
    pub final_checkpoint: Option<LogCheckpointRef>,
}

impl KeyTransitionBody {
    /// Encode the transition body canonically, preserving witness order and
    /// using the decoded 32-byte Ed25519 keys, not their hex representations.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        write_str(&mut bytes, &self.network_id);
        bytes.extend_from_slice(&self.from_epoch.to_le_bytes());
        bytes.extend_from_slice(&self.from_key_set_digest);
        bytes.extend_from_slice(&self.to.key_epoch.to_le_bytes());
        write_witnesses(&mut bytes, &self.to.witnesses, self.to.threshold)?;
        bytes.extend_from_slice(decode_public_key(&self.to.log_public_key)?.as_bytes());
        bytes.extend_from_slice(&self.effective_at.to_le_bytes());
        bytes.push(match self.reason {
            TransitionReason::Routine => 0,
            TransitionReason::Compromise => 1,
        });
        if let Some(checkpoint) = &self.final_checkpoint {
            bytes.push(1);
            bytes.extend_from_slice(&checkpoint.tree_size.to_le_bytes());
            bytes.extend_from_slice(&checkpoint.root_hash);
        } else {
            bytes.push(0);
        }
        Ok(bytes)
    }
}

/// Canonical digest committing to the verification config of a departing key set.
pub fn key_set_digest(config: &NetworkVerificationConfig) -> Result<[u8; 32]> {
    let mut bytes = KEY_SET_DOMAIN.to_vec();
    write_str(&mut bytes, &config.id);
    bytes.extend_from_slice(&config.key_epoch.to_le_bytes());
    write_witnesses(&mut bytes, &config.witnesses, config.threshold)?;
    write_str(&mut bytes, &config.log.origin);
    bytes.extend_from_slice(decode_public_key(&config.log.public_key)?.as_bytes());
    bytes.extend_from_slice(&config.time_policy.max_skew_secs.to_le_bytes());
    bytes.push(match config.signature_scheme {
        SignatureScheme::Ed25519 => 0,
    });
    Ok(hash_content(&bytes))
}

fn write_witnesses(
    bytes: &mut Vec<u8>,
    witnesses: &[VerificationWitnessInfo],
    threshold: usize,
) -> Result<()> {
    let count = u32::try_from(witnesses.len())
        .map_err(|_| WitnessError::SerializationError("too many witnesses".into()))?;
    bytes.extend_from_slice(&count.to_le_bytes());
    for witness in witnesses {
        write_str(bytes, &witness.id);
        bytes.extend_from_slice(decode_public_key(&witness.pubkey)?.as_bytes());
    }
    bytes.extend_from_slice(&(threshold as u64).to_le_bytes());
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyTransition {
    pub body: KeyTransitionBody,
    pub old_signatures: Vec<WitnessSignature>,
    pub new_signatures: Vec<WitnessSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct KeyHistory {
    pub genesis: NetworkVerificationConfig,
    pub transitions: Vec<KeyTransition>,
}

impl KeyHistory {
    pub fn single(config: NetworkVerificationConfig) -> Self {
        Self {
            genesis: config,
            transitions: Vec::new(),
        }
    }

    /// Verify all transitions and require that the derived config at the
    /// pinned epoch exactly matches the independently trusted pin.
    pub fn verify(&self, pinned: &NetworkVerificationConfig) -> Result<VerifiedKeyHistory> {
        let invalid = WitnessError::InvalidKeyHistory;
        self.genesis
            .validate()
            .map_err(|err| invalid(format!("invalid genesis: {err}")))?;

        let mut configs = BTreeMap::from([(self.genesis.key_epoch, self.genesis.clone())]);
        let mut retirements = BTreeMap::new();
        let mut current = &self.genesis;
        let mut last_effective_at = 0;
        for transition in &self.transitions {
            let body = &transition.body;
            if body.network_id != self.genesis.id {
                return Err(invalid("transition network does not match genesis".into()));
            }
            if body.from_epoch != current.key_epoch
                || body.from_epoch.checked_add(1) != Some(body.to.key_epoch)
            {
                return Err(invalid("transition epochs must advance by one".into()));
            }
            if body.from_key_set_digest != key_set_digest(current)? {
                return Err(invalid(
                    "departing key set digest does not match history".into(),
                ));
            }
            if body.effective_at < last_effective_at {
                return Err(invalid("transition effective_at moved backwards".into()));
            }
            if body.reason == TransitionReason::Compromise && body.final_checkpoint.is_none() {
                return Err(invalid("compromise requires a final checkpoint".into()));
            }

            let next = NetworkVerificationConfig {
                id: self.genesis.id.clone(),
                key_epoch: body.to.key_epoch,
                log: LogInfo {
                    origin: self.genesis.log.origin.clone(),
                    public_key: body.to.log_public_key.clone(),
                },
                witnesses: body.to.witnesses.clone(),
                threshold: body.to.threshold,
                signature_scheme: self.genesis.signature_scheme,
                time_policy: self.genesis.time_policy,
            };
            next.validate().map_err(|err| {
                invalid(format!(
                    "invalid config for epoch {}: {err}",
                    next.key_epoch
                ))
            })?;
            let bytes = body.to_bytes()?;
            let verify = |sig: &WitnessSignature, key: &ed25519_dalek::VerifyingKey| {
                let message = signed_message(KEY_TRANSITION_DOMAIN, sig.signed_at, &bytes);
                verify_message(&message, sig, key)
            };
            // Transition signatures also bind signed_at, but are not subject to skew checks.
            verify_quorum(&transition.old_signatures, current, None, verify)?;
            verify_quorum(&transition.new_signatures, &next, None, verify)?;

            retirements.insert(
                current.key_epoch,
                Retirement {
                    reason: body.reason,
                    effective_at: body.effective_at,
                    final_checkpoint: body.final_checkpoint,
                },
            );
            last_effective_at = body.effective_at;
            current = configs.entry(next.key_epoch).or_insert(next);
        }
        if configs.get(&pinned.key_epoch) != Some(pinned) {
            return Err(invalid("pinned config does not match key history".into()));
        }
        Ok(VerifiedKeyHistory {
            configs,
            retirements,
        })
    }
}

/// A key history checked against a pin. Only [`KeyHistory::verify`] constructs it.
#[derive(Debug, Clone)]
pub struct VerifiedKeyHistory {
    configs: BTreeMap<u64, NetworkVerificationConfig>,
    retirements: BTreeMap<u64, Retirement>,
}

impl VerifiedKeyHistory {
    pub fn config_for_epoch(&self, epoch: u64) -> Option<&NetworkVerificationConfig> {
        self.configs.get(&epoch)
    }

    pub fn current(&self) -> &NetworkVerificationConfig {
        // The genesis config is always present; each transition increases the epoch.
        self.configs.last_key_value().unwrap().1
    }

    /// Iterate over the authenticated key sets, including retired sets.
    pub fn configs_newest_first(&self) -> impl Iterator<Item = &NetworkVerificationConfig> {
        self.configs.values().rev()
    }

    pub fn retirement(&self, epoch: u64) -> Option<&Retirement> {
        self.retirements.get(&epoch)
    }

    /// Whether the authenticated history marks this key set as compromised.
    pub fn is_compromised(&self, epoch: u64) -> bool {
        self.retirement(epoch)
            .is_some_and(|retirement| retirement.reason == TransitionReason::Compromise)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Retirement {
    pub reason: TransitionReason,
    pub effective_at: u64,
    pub final_checkpoint: Option<LogCheckpointRef>,
}

/// Verify a receipt from any non-compromised epoch in the history.
pub fn verify_receipt_with_history(
    signed: &SignedAttestation,
    history: &VerifiedKeyHistory,
) -> Result<ReceiptVerification> {
    let epoch = signed.attestation.key_epoch;
    if history.is_compromised(epoch) {
        return Err(WitnessError::EpochCompromised { epoch });
    }
    let config = history
        .config_for_epoch(epoch)
        .ok_or(WitnessError::UnknownKeyEpoch(epoch))?;
    verify_signed_attestation(signed, config)
}
