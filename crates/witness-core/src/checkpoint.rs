//! C2SP log checkpoints, Ed25519 cosignatures, and quorum verification.

use std::collections::{HashMap, HashSet};

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::verify_ed25519;
use crate::merkle::verify_consistency;
use crate::note::{
    decode_base64, key_id, validate_name, Note, NoteSignature, Vkey, SIG_TYPE_COSIGNATURE_V1,
    SIG_TYPE_ED25519,
};
use crate::{
    decode_public_key, NetworkVerificationConfig, Result, VerifiedKeyHistory, WitnessError,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    #[serde(with = "crate::serde_hex::array32")]
    #[schemars(with = "String")]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub root_hash: [u8; 32],
}

impl Checkpoint {
    pub fn to_note_text(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.tree_size,
            STANDARD.encode(self.root_hash)
        )
    }

    pub fn from_note_text(text: &str) -> Result<Self> {
        let invalid = WitnessError::InvalidCheckpoint;
        let mut lines = text
            .strip_suffix('\n')
            .ok_or_else(|| invalid("checkpoint text must end with LF".into()))?
            .split('\n');
        let origin = lines.next().expect("split always yields a first line");
        let (Some(size), Some(root), None) = (lines.next(), lines.next(), lines.next()) else {
            return Err(invalid("expected exactly three checkpoint lines".into()));
        };
        validate_name(origin).map_err(|_| invalid("invalid origin".into()))?;
        if size.is_empty()
            || !size.bytes().all(|b| b.is_ascii_digit())
            || (size.starts_with('0') && size.len() != 1)
        {
            return Err(invalid("tree size is not canonical ASCII decimal".into()));
        }
        let tree_size = size
            .parse()
            .map_err(|_| invalid("tree size exceeds u64".into()))?;
        let root_hash = decode_base64(root)
            .map_err(|_| invalid("root hash is not canonical base64".into()))?
            .try_into()
            .map_err(|_| invalid("expected a 32-byte root hash".into()))?;
        Ok(Self {
            origin: origin.to_owned(),
            tree_size,
            root_hash,
        })
    }
}

pub fn log_signature(checkpoint: &Checkpoint, origin_key: &SigningKey) -> NoteSignature {
    NoteSignature {
        name: checkpoint.origin.clone(),
        key_id: key_id(
            &checkpoint.origin,
            SIG_TYPE_ED25519,
            origin_key.verifying_key().as_bytes(),
        ),
        signature: origin_key
            .sign(checkpoint.to_note_text().as_bytes())
            .to_bytes()
            .to_vec(),
    }
}

pub fn cosignature_message(checkpoint: &Checkpoint, timestamp: u64) -> Vec<u8> {
    format!(
        "cosignature/v1\ntime {timestamp}\n{}",
        checkpoint.to_note_text()
    )
    .into_bytes()
}

pub fn cosign(
    checkpoint: &Checkpoint,
    cosigner_name: &str,
    timestamp: u64,
    key: &SigningKey,
) -> NoteSignature {
    let mut signature = timestamp.to_be_bytes().to_vec();
    signature.extend_from_slice(
        &key.sign(&cosignature_message(checkpoint, timestamp))
            .to_bytes(),
    );
    NoteSignature {
        name: cosigner_name.to_owned(),
        key_id: key_id(
            cosigner_name,
            SIG_TYPE_COSIGNATURE_V1,
            key.verifying_key().as_bytes(),
        ),
        signature,
    }
}

pub fn verify_log_signature(
    checkpoint: &Checkpoint,
    signature: &NoteSignature,
    key: &VerifyingKey,
) -> Result<()> {
    if signature.name != checkpoint.origin
        || signature.key_id != key_id(&signature.name, SIG_TYPE_ED25519, key.as_bytes())
    {
        return Err(WitnessError::InvalidSignature);
    }
    verify_ed25519(
        checkpoint.to_note_text().as_bytes(),
        &signature.signature,
        key,
    )
}

/// Verify a cosignature and return its signed time. The caller supplies the
/// trusted key for the signature's name and applies any time policy.
pub fn verify_cosignature(
    checkpoint: &Checkpoint,
    signature: &NoteSignature,
    key: &VerifyingKey,
) -> Result<u64> {
    validate_name(&signature.name)?;
    if signature.key_id != key_id(&signature.name, SIG_TYPE_COSIGNATURE_V1, key.as_bytes())
        || signature.signature.len() != 8 + 64
    {
        return Err(WitnessError::InvalidSignature);
    }
    let (time, ed25519_sig) = signature.signature.split_at(8);
    let timestamp = u64::from_be_bytes(time.try_into().expect("eight timestamp bytes"));
    verify_ed25519(
        &cosignature_message(checkpoint, timestamp),
        ed25519_sig,
        key,
    )?;
    Ok(timestamp)
}

fn vkey(name: &str, sig_type: u8, key: &VerifyingKey) -> Vkey {
    Vkey {
        name: name.to_owned(),
        key_id: key_id(name, sig_type, key.as_bytes()),
        sig_type,
        public_key: key.as_bytes().to_vec(),
    }
}

pub fn log_vkey(origin: &str, key: &VerifyingKey) -> Vkey {
    vkey(origin, SIG_TYPE_ED25519, key)
}

pub fn cosigner_vkey(name: &str, key: &VerifyingKey) -> Vkey {
    vkey(name, SIG_TYPE_COSIGNATURE_V1, key)
}

pub fn signed_checkpoint_note(
    checkpoint: &Checkpoint,
    log_sig: NoteSignature,
    mut cosigs: Vec<NoteSignature>,
) -> String {
    cosigs.sort_by(|a, b| a.name.cmp(&b.name).then(a.key_id.cmp(&b.key_id)));
    Note {
        text: checkpoint.to_note_text(),
        signatures: std::iter::once(log_sig).chain(cosigs).collect(),
    }
    .format()
}

/// True when the checkpoints claim different roots at the same origin and
/// size. At different sizes, compare them using a consistency proof instead.
pub fn checkpoints_conflict(a: &Checkpoint, b: &Checkpoint) -> bool {
    a.origin == b.origin && a.tree_size == b.tree_size && a.root_hash != b.root_hash
}

pub fn checkpoint_extends(older: &Checkpoint, newer: &Checkpoint, proof: &[[u8; 32]]) -> bool {
    older.origin == newer.origin
        && verify_consistency(
            older.tree_size,
            newer.tree_size,
            &older.root_hash,
            &newer.root_hash,
            proof,
        )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WitnessPolicy {
    /// C2SP verifier keys for timestamped Ed25519 cosignatures.
    pub witnesses: Vec<String>,
    pub threshold: usize,
}

impl WitnessPolicy {
    pub fn validate(&self) -> Result<()> {
        self.verifiers().map(|_| ())
    }

    fn verifiers(&self) -> Result<Vec<(Vkey, VerifyingKey)>> {
        let invalid = WitnessError::InvalidWitnessPolicy;
        if self.threshold == 0 || self.threshold > self.witnesses.len() {
            return Err(invalid(
                "threshold must be between 1 and the witness count".into(),
            ));
        }
        let mut keys = HashSet::new();
        self.witnesses
            .iter()
            .map(|encoded| {
                let vkey = Vkey::parse(encoded).map_err(|err| invalid(err.to_string()))?;
                let key = witness_key(&vkey).map_err(|err| invalid(err.to_string()))?;
                // Ed25519 cosignatures don't commit to a name, so aliases of
                // the same public key cannot count as independent witnesses.
                if !keys.insert(key.to_bytes()) {
                    return Err(invalid("duplicate witness public key".into()));
                }
                Ok((vkey, key))
            })
            .collect()
    }
}

fn witness_key(vkey: &Vkey) -> Result<VerifyingKey> {
    if vkey.sig_type != SIG_TYPE_COSIGNATURE_V1 {
        return Err(WitnessError::InvalidPublicKey(
            "expected a cosignature/v1 vkey".into(),
        ));
    }
    vkey.verifying_key()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VerifiedCosignature {
    pub name: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VerifiedCheckpoint {
    pub checkpoint: Checkpoint,
    pub key_epoch: u64,
    pub cosignatures: Vec<VerifiedCosignature>,
    /// The threshold-th newest cosignature timestamp from the selected epoch.
    pub fresh_as_of: u64,
}

type KeyIdentity<'a> = (&'a str, u32);

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoteKey {
    Log(VerifyingKey),
    Witness(VerifyingKey),
}

impl NoteKey {
    fn register<'a>(
        self,
        name: &'a str,
        trusted: &mut HashMap<KeyIdentity<'a>, Self>,
    ) -> Result<KeyIdentity<'a>> {
        let (sig_type, key) = match &self {
            Self::Log(key) => (SIG_TYPE_ED25519, key),
            Self::Witness(key) => (SIG_TYPE_COSIGNATURE_V1, key),
        };
        let identity = (name, key_id(name, sig_type, key.as_bytes()));
        if trusted
            .insert(identity, self)
            .is_some_and(|previous| previous != self)
        {
            return Err(WitnessError::InvalidCheckpoint(format!(
                "ambiguous trusted key ID for '{name}'"
            )));
        }
        Ok(identity)
    }
}

#[derive(Debug, Clone, Copy)]
enum ValidSignature {
    Log,
    Cosignature(u64),
}

fn verified_signatures<'a>(
    checkpoint: &Checkpoint,
    note: &'a Note,
    trusted: &HashMap<KeyIdentity<'_>, NoteKey>,
    latest_time: u64,
) -> Result<HashMap<KeyIdentity<'a>, ValidSignature>> {
    let mut verified = HashMap::new();
    for line in &note.signatures {
        let identity = (line.name.as_str(), line.key_id);
        let valid = match trusted.get(&identity) {
            None => continue,
            Some(NoteKey::Log(key)) => {
                verify_log_signature(checkpoint, line, key)?;
                ValidSignature::Log
            }
            Some(NoteKey::Witness(key)) => {
                let timestamp = verify_cosignature(checkpoint, line, key)?;
                if timestamp > latest_time {
                    return Err(WitnessError::InvalidTimestamp);
                }
                ValidSignature::Cosignature(timestamp)
            }
        };
        verified.insert(identity, valid);
    }
    Ok(verified)
}

fn parse_checkpoint(note: &str, origin: &str) -> Result<(Note, Checkpoint)> {
    let note = Note::parse(note)?;
    let checkpoint = Checkpoint::from_note_text(&note.text)?;
    if checkpoint.origin != origin {
        return Err(WitnessError::InvalidCheckpoint(
            "log origin mismatch".into(),
        ));
    }
    Ok((note, checkpoint))
}

pub fn verify_checkpoint(
    note: &str,
    history: &VerifiedKeyHistory,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    let current = history.current();
    let (note, checkpoint) = parse_checkpoint(note, &current.log.origin)?;
    verify_checkpoint_quorum(
        &note,
        checkpoint,
        history
            .configs_newest_first()
            .map(|config| (config, history.is_compromised(config.key_epoch))),
        now.saturating_add(current.time_policy.max_skew_secs),
        policy,
    )
}

pub fn verify_checkpoint_with_config(
    note: &str,
    config: &NetworkVerificationConfig,
    now: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    let (note, checkpoint) = parse_checkpoint(note, &config.log.origin)?;
    config.validate()?;
    verify_checkpoint_quorum(
        &note,
        checkpoint,
        std::iter::once((config, false)),
        now.saturating_add(config.time_policy.max_skew_secs),
        policy,
    )
}

fn verify_checkpoint_quorum<'a>(
    note: &Note,
    checkpoint: Checkpoint,
    configs: impl Iterator<Item = (&'a NetworkVerificationConfig, bool)>,
    latest_time: u64,
    policy: Option<&WitnessPolicy>,
) -> Result<VerifiedCheckpoint> {
    let policy_keys = policy
        .map(WitnessPolicy::verifiers)
        .transpose()?
        .unwrap_or_default();
    let mut trusted = HashMap::new();
    let policy_identities: HashSet<_> = policy_keys
        .iter()
        .map(|(vkey, key)| NoteKey::Witness(*key).register(&vkey.name, &mut trusted))
        .collect::<Result<_>>()?;

    let mut epochs = Vec::new();
    for (config, compromised) in configs {
        let log_key = NoteKey::Log(decode_public_key(&config.log.public_key)?)
            .register(&config.log.origin, &mut trusted)?;
        let signers: HashSet<_> = config
            .witnesses
            .iter()
            .map(|witness| {
                NoteKey::Witness(decode_public_key(&witness.pubkey)?)
                    .register(&witness.id, &mut trusted)
            })
            .collect::<Result<_>>()?;
        epochs.push((config, compromised, log_key, signers));
    }

    // Check all recognized lines before selecting an epoch: a bad signature
    // cannot be hidden by appending a valid quorum from a different epoch.
    let verified = verified_signatures(&checkpoint, note, &trusted, latest_time)?;
    let mut retired = None;
    let mut shortfall = None;
    for (config, compromised, log_key, signers) in epochs {
        if !matches!(verified.get(&log_key), Some(ValidSignature::Log)) {
            continue;
        }
        let mut signer_times: Vec<_> = verified
            .iter()
            .filter_map(|(identity, valid)| match valid {
                ValidSignature::Cosignature(time) if signers.contains(identity) => Some(*time),
                _ => None,
            })
            .collect();
        if signer_times.len() < config.threshold {
            if !compromised && shortfall.is_none() {
                shortfall = Some(WitnessError::InsufficientSignatures {
                    got: signer_times.len(),
                    required: config.threshold,
                });
            }
            continue;
        }
        if compromised {
            retired.get_or_insert(config.key_epoch);
            continue;
        }
        if let Some(policy) = policy {
            let got = policy_identities
                .iter()
                .filter(|identity| {
                    matches!(
                        verified.get(*identity),
                        Some(ValidSignature::Cosignature(_))
                    )
                })
                .count();
            if got < policy.threshold {
                return Err(WitnessError::InsufficientSignatures {
                    got,
                    required: policy.threshold,
                });
            }
        }
        // Preserve note order, and include a signer also pinned by the policy
        // only once. Do not report cosignatures from other key epochs.
        let cosignatures = note
            .signatures
            .iter()
            .filter_map(|line| {
                let identity = (line.name.as_str(), line.key_id);
                if let Some(ValidSignature::Cosignature(timestamp)) = verified.get(&identity) {
                    if signers.contains(&identity) || policy_identities.contains(&identity) {
                        return Some(VerifiedCosignature {
                            name: line.name.clone(),
                            timestamp: *timestamp,
                        });
                    }
                }
                None
            })
            .collect();
        signer_times.sort_unstable_by(|a, b| b.cmp(a));
        return Ok(VerifiedCheckpoint {
            checkpoint,
            key_epoch: config.key_epoch,
            cosignatures,
            fresh_as_of: signer_times[config.threshold - 1],
        });
    }
    if let Some(epoch) = retired {
        return Err(WitnessError::EpochCompromised { epoch });
    }
    Err(shortfall
        .unwrap_or_else(|| WitnessError::InvalidCheckpoint("missing trusted log signature".into())))
}

/// Verify one monitor endpoint's log signature and witness cosignature. This
/// authenticates that witness's view, not a signer quorum or a freshness bound.
pub fn verify_witness_checkpoint(
    note: &str,
    config: &NetworkVerificationConfig,
    witness: &Vkey,
) -> Result<(Checkpoint, u64)> {
    let (note, checkpoint) = parse_checkpoint(note, &config.log.origin)?;
    config.validate()?;
    let mut trusted = HashMap::new();
    let log_key = NoteKey::Log(decode_public_key(&config.log.public_key)?)
        .register(&config.log.origin, &mut trusted)?;
    let witness_key =
        NoteKey::Witness(witness_key(witness)?).register(&witness.name, &mut trusted)?;
    let verified = verified_signatures(&checkpoint, &note, &trusted, u64::MAX)?;
    if !matches!(verified.get(&log_key), Some(ValidSignature::Log)) {
        return Err(WitnessError::InvalidCheckpoint(
            "missing trusted log signature".into(),
        ));
    }
    match verified.get(&witness_key) {
        Some(ValidSignature::Cosignature(timestamp)) => Ok((checkpoint, *timestamp)),
        _ => Err(WitnessError::InvalidCheckpoint(
            "missing trusted witness cosignature".into(),
        )),
    }
}
