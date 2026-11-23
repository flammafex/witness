use anyhow::Context;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::time;
use witness_core::{
    log_signature, merkle::merkle_tree_hash, receipt_leaf, tlog_witness::AddCheckpointRequest,
    AttestationBatch, Checkpoint, NetworkConfig, NoteSignature, VerifiedKeyHistory, Vkey,
    SIG_TYPE_COSIGNATURE_V1,
};

use crate::epoch::epoch_secs;
use crate::log_proofs;
use crate::metrics;
use crate::storage::{Storage, StoredCheckpoint};
use crate::traits::{CheckpointError, WitnessClientTrait};

pub const DEFAULT_CHECKPOINT_REFRESH_SECS: u64 = 600;

/// An external C2SP witness the gateway submits checkpoints to. Its
/// cosignatures are attached when valid but never required by the gateway.
#[derive(Debug, Clone)]
pub struct ExternalWitness {
    pub vkey: Vkey,
    pub key: VerifyingKey,
    /// Submission prefix; the gateway POSTs to `<url>/add-checkpoint`.
    pub url: String,
}

/// A witness the gateway asks to cosign: one of its own signers or an
/// external witness.
struct Cosigner<'a> {
    name: &'a str,
    key: VerifyingKey,
    url: &'a str,
    signer: bool,
}

/// Manages periodic batch closure and log checkpointing.
pub struct BatchManager {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    witness_client: Arc<dyn WitnessClientTrait>,
    log_key: SigningKey,
    batch_period: Duration,
    checkpoint_refresh: Duration,
    last_batch_close_time: tokio::sync::Mutex<u64>,
    key_history: Option<Arc<VerifiedKeyHistory>>,
    external_witnesses: Vec<ExternalWitness>,
}

impl BatchManager {
    pub fn new(
        config: Arc<NetworkConfig>,
        storage: Arc<Storage>,
        witness_client: Arc<dyn WitnessClientTrait>,
        log_key: SigningKey,
        batch_period: Duration,
    ) -> Self {
        Self {
            config,
            storage,
            witness_client,
            log_key,
            batch_period,
            checkpoint_refresh: Duration::from_secs(DEFAULT_CHECKPOINT_REFRESH_SECS),
            last_batch_close_time: tokio::sync::Mutex::new(epoch_secs()),
            key_history: None,
            external_witnesses: Vec::new(),
        }
    }

    pub fn with_checkpoint_refresh(mut self, interval: Duration) -> Self {
        self.checkpoint_refresh = interval;
        self
    }

    pub fn with_key_history(mut self, history: Arc<VerifiedKeyHistory>) -> Self {
        self.key_history = Some(history);
        self
    }

    pub fn with_external_witnesses(mut self, witnesses: Vec<ExternalWitness>) -> Self {
        self.external_witnesses = witnesses;
        self
    }

    /// Start the batch manager background task with an immediate first tick.
    pub fn start(self: Arc<Self>) {
        if self.batch_period.is_zero() {
            tracing::warn!("Batch closure and log checkpointing disabled (batch period is zero)");
            return;
        }

        tracing::info!(
            period_secs = self.batch_period.as_secs(),
            "Starting batch manager"
        );

        tokio::spawn(async move {
            let mut interval = time::interval(self.batch_period);
            interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

            loop {
                interval.tick().await;

                if let Err(error) = self.run_once().await {
                    tracing::error!("Batch manager tick failed: {error:#}");
                }
            }
        });
    }

    /// Close any pending batch, then checkpoint uncovered leaves or refresh a
    /// stale checkpoint over the same tree.
    /// A failed checkpoint does not roll back the batch; even an idle tick
    /// will retry it. Does nothing if the batch period is zero.
    pub async fn run_once(&self) -> anyhow::Result<()> {
        if self.batch_period.is_zero() {
            return Ok(());
        }

        // Keep both steps serialized so concurrent ticks cannot race to sign
        // the same tree or interleave appends with checkpointing.
        let mut last_batch_close_time = self.last_batch_close_time.lock().await;
        let close_result = self.close_batch(&mut last_batch_close_time).await;
        let checkpoint_result = self.ensure_checkpoint().await;
        if let Err(error) = close_result {
            if let Err(checkpoint_error) = checkpoint_result {
                tracing::error!("Failed to checkpoint the log: {checkpoint_error:#}");
            }
            return Err(error.context("Failed to close batch"));
        }
        checkpoint_result.context("Failed to checkpoint the log")
    }

    async fn close_batch(&self, last_batch_close_time: &mut u64) -> anyhow::Result<()> {
        let now = epoch_secs();

        // No timestamp watermark is used: jobs that confirm after a long retry
        // remain eligible even when their persisted timestamp predates prior
        // batches. Storage returns deterministic `(sequence, hash)` order.
        let candidates = self
            .storage
            .get_unbatched_attestations(&self.config.id)
            .await?;
        let verification_config = self.config.verification_config()?;
        let attestations: Vec<_> = candidates
            .into_iter()
            .filter(|attestation| {
                let verification = match &self.key_history {
                    Some(history) => {
                        witness_core::verify_receipt_with_history(attestation, history)
                    }
                    None => {
                        witness_core::verify_signed_attestation(attestation, &verification_config)
                    }
                };
                match verification {
                    Ok(_) => true,
                    Err(error) => {
                        tracing::error!(
                            hash = %hex::encode(attestation.attestation.hash),
                            "Skipping invalid confirmed batch candidate: {error}"
                        );
                        false
                    }
                }
            })
            .collect();

        if attestations.is_empty() {
            tracing::debug!("No attestations to batch");
            return Ok(());
        }

        tracing::info!(
            "Closing batch with {} attestations (period: {} - {})",
            attestations.len(),
            *last_batch_close_time,
            now
        );

        let hashes: Vec<_> = attestations.iter().map(|a| a.attestation.hash).collect();
        let leaves: Vec<_> = attestations
            .iter()
            .map(|a| receipt_leaf(&a.attestation))
            .collect();
        let merkle_root = merkle_tree_hash(&leaves);

        let batch = AttestationBatch {
            id: 0, // Will be set by database
            network_id: self.config.id.clone(),
            merkle_root,
            period_start: *last_batch_close_time,
            period_end: now,
            attestation_count: attestations.len() as u64,
        };

        let batch_id = self.storage.store_batch(&batch, &hashes).await?;
        metrics::record_batch();

        tracing::info!(
            "Batch {} created: {} attestations, root: {}",
            batch_id,
            attestations.len(),
            hex::encode(merkle_root)
        );

        // Update period metadata; candidate eligibility is independent of it.
        *last_batch_close_time = now;

        Ok(())
    }

    async fn ensure_checkpoint(&self) -> anyhow::Result<()> {
        let Some((tree_size, batch_id)) = self.storage.log_tip(&self.config.id).await? else {
            return Ok(());
        };
        if tree_size == 0 {
            return Ok(());
        }
        let latest = self.storage.get_latest_checkpoint(&self.config.id).await?;
        let refreshing = latest.as_ref().is_some_and(|c| c.tree_size == tree_size);
        if let Some(previous) = &latest {
            let age = Duration::from_secs(epoch_secs().saturating_sub(previous.fresh_as_of));
            if previous.tree_size > tree_size
                || (refreshing
                    && (self.checkpoint_refresh.is_zero() || age <= self.checkpoint_refresh))
            {
                return Ok(());
            }
        }
        if refreshing && self.storage.log_tip(&self.config.id).await? != Some((tree_size, batch_id))
        {
            // Prefer checkpointing the larger tree on the next tick to
            // refreshing a snapshot that another manager has already extended.
            return Ok(());
        }
        self.publish_checkpoint(tree_size, batch_id, latest.as_ref(), epoch_secs())
            .await
    }

    /// Log-sign a checkpoint over the indexed prefix, collect cosignatures from the
    /// signers (threshold required) and external witnesses (best effort),
    /// verify the result as a client would, and store it.
    async fn publish_checkpoint(
        &self,
        tree_size: u64,
        batch_id: i64,
        previous: Option<&StoredCheckpoint>,
        now: u64,
    ) -> anyhow::Result<()> {
        let checkpoint = Checkpoint {
            origin: self.config.log.origin.clone(),
            tree_size,
            root_hash: log_proofs::root(&self.storage, &self.config.id, tree_size).await?,
        };
        if let Some(previous) = previous {
            // Never log-sign a tree that does not extend what was published.
            anyhow::ensure!(
                previous.tree_size <= tree_size
                    && log_proofs::root(&self.storage, &self.config.id, previous.tree_size).await?
                        == previous.root_hash,
                "Refusing to checkpoint size {}: the log does not extend the published checkpoint at size {}",
                checkpoint.tree_size,
                previous.tree_size
            );
        }
        let old_size = previous.map_or(0, |c| c.tree_size);
        let log_sig = log_signature(&checkpoint, &self.log_key);
        let unsigned_note =
            witness_core::signed_checkpoint_note(&checkpoint, log_sig.clone(), vec![]);

        let cosigners = self.cosigners()?;
        let mut requests: FuturesUnordered<_> = cosigners
            .iter()
            .map(|cosigner| {
                let unsigned_note = &unsigned_note;
                let checkpoint = &checkpoint;
                async move {
                    let result = self
                        .request_cosignature(cosigner, checkpoint, unsigned_note, old_size, now)
                        .await;
                    (cosigner, result)
                }
            })
            .collect();

        let mut signer_cosigs = Vec::new();
        let mut external_cosigs = Vec::new();
        while let Some((cosigner, result)) = requests.next().await {
            match result {
                Ok(signature) if cosigner.signer => {
                    metrics::record_signatures(cosigner.name);
                    signer_cosigs.push(signature);
                }
                Ok(signature) => external_cosigs.push(signature),
                Err(CheckpointError::Refused(status)) => tracing::error!(
                    witness = cosigner.name,
                    status,
                    tree_size = checkpoint.tree_size,
                    "Witness refused checkpoint: possible fork, rollback, or inconsistent log"
                ),
                Err(error) => tracing::warn!(
                    witness = cosigner.name,
                    "Checkpoint cosignature request failed: {error:#}"
                ),
            }
        }
        drop(requests);
        anyhow::ensure!(
            signer_cosigs.len() >= self.config.threshold,
            "Checkpoint at size {} got {} of {} required signer cosignatures",
            checkpoint.tree_size,
            signer_cosigs.len(),
            self.config.threshold
        );

        let note = witness_core::signed_checkpoint_note(
            &checkpoint,
            log_sig,
            signer_cosigs.into_iter().chain(external_cosigs).collect(),
        );
        // Defence in depth: verify the note exactly as a client would.
        let verified = match &self.key_history {
            Some(history) => witness_core::verify_checkpoint(&note, history, now, None)?,
            None => witness_core::verify_checkpoint_with_config(
                &note,
                &self.config.verification_config()?,
                now,
                None,
            )?,
        };
        let stored = StoredCheckpoint {
            tree_size: checkpoint.tree_size,
            root_hash: checkpoint.root_hash,
            key_epoch: verified.key_epoch,
            fresh_as_of: verified.fresh_as_of,
            note,
        };
        if self
            .storage
            .store_checkpoint(&self.config.id, &stored, batch_id)
            .await?
        {
            tracing::info!(
                batch_id,
                tree_size = stored.tree_size,
                root = %hex::encode(stored.root_hash),
                cosignatures = verified.cosignatures.len(),
                "Checkpoint published"
            );
        }
        Ok(())
    }

    fn cosigners(&self) -> anyhow::Result<Vec<Cosigner<'_>>> {
        let mut cosigners = Vec::new();
        for witness in &self.config.witnesses {
            cosigners.push(Cosigner {
                name: &witness.id,
                key: witness_core::decode_public_key(&witness.pubkey)?,
                url: &witness.endpoint,
                signer: true,
            });
        }
        for witness in &self.external_witnesses {
            cosigners.push(Cosigner {
                name: &witness.vkey.name,
                key: witness.key,
                url: &witness.url,
                signer: false,
            });
        }
        Ok(cosigners)
    }

    /// Submit to one witness, retrying once from its reported size on a 409,
    /// and return its verified, timely cosignature.
    async fn request_cosignature(
        &self,
        cosigner: &Cosigner<'_>,
        checkpoint: &Checkpoint,
        unsigned_note: &str,
        old_size: u64,
        now: u64,
    ) -> Result<NoteSignature, CheckpointError> {
        let body = add_checkpoint_body(
            &self.storage,
            &self.config.id,
            unsigned_note,
            checkpoint.tree_size,
            old_size,
        )
        .await?;
        let response = match self
            .witness_client
            .add_checkpoint(cosigner.url, &body)
            .await
        {
            Err(CheckpointError::Conflict(size))
                if size != old_size && size <= checkpoint.tree_size =>
            {
                let retry = add_checkpoint_body(
                    &self.storage,
                    &self.config.id,
                    unsigned_note,
                    checkpoint.tree_size,
                    size,
                )
                .await?;
                self.witness_client
                    .add_checkpoint(cosigner.url, &retry)
                    .await?
            }
            response => response?,
        };
        self.verified_cosignature(cosigner, checkpoint, &response, now)
            .map_err(CheckpointError::Other)
    }

    /// Find this cosigner's line in an `add-checkpoint` response, verify it,
    /// and require its timestamp to be within the allowed skew of `now`.
    fn verified_cosignature(
        &self,
        cosigner: &Cosigner<'_>,
        checkpoint: &Checkpoint,
        response: &str,
        now: u64,
    ) -> anyhow::Result<NoteSignature> {
        let key_id = witness_core::key_id(
            cosigner.name,
            SIG_TYPE_COSIGNATURE_V1,
            cosigner.key.as_bytes(),
        );
        let mut found = None;
        for line in response.split_inclusive('\n') {
            let signature = NoteSignature::parse_line(line)?;
            if signature.name == cosigner.name && signature.key_id == key_id {
                found = Some(signature);
            }
        }
        let signature = found.with_context(|| {
            format!(
                "Response from {} has no cosignature from its key",
                cosigner.name
            )
        })?;
        let timestamp = witness_core::verify_cosignature(checkpoint, &signature, &cosigner.key)
            .with_context(|| format!("Invalid cosignature from {}", cosigner.name))?;
        anyhow::ensure!(
            timestamp.abs_diff(now) <= self.config.time_policy.max_skew_secs,
            "Cosignature from {} has an untimely timestamp {timestamp}",
            cosigner.name
        );
        Ok(signature)
    }
}

async fn add_checkpoint_body(
    storage: &Storage,
    network_id: &str,
    unsigned_note: &str,
    tree_size: u64,
    old_size: u64,
) -> anyhow::Result<String> {
    let consistency_proof = if old_size == 0 {
        Vec::new()
    } else {
        log_proofs::consistency(storage, network_id, old_size, tree_size).await?
    };
    Ok(AddCheckpointRequest {
        old_size,
        consistency_proof,
        checkpoint: unsigned_note.to_owned(),
    }
    .format())
}

/// Parse and validate the external witness list (`--external-witnesses`).
/// External witnesses must not reuse a signer's or the log's name or key.
pub fn load_external_witnesses(
    json: &str,
    config: &NetworkConfig,
) -> anyhow::Result<Vec<ExternalWitness>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        name: String,
        vkey: String,
        url: String,
    }
    let entries: Vec<Entry> =
        serde_json::from_str(json).context("Invalid external witness list JSON")?;
    // Reserve the log signature and room for every configured signer.
    anyhow::ensure!(
        config.witnesses.len().saturating_add(entries.len()) < witness_core::note::MAX_SIGNATURES,
        "Too many signers and external witnesses for a checkpoint note"
    );
    let log_key = witness_core::decode_public_key(&config.log.public_key)?;
    let mut names: HashSet<String> = config.witnesses.iter().map(|w| w.id.clone()).collect();
    names.insert(config.log.origin.clone());
    let mut keys = HashSet::from([log_key.to_bytes()]);
    for witness in &config.witnesses {
        keys.insert(witness_core::decode_public_key(&witness.pubkey)?.to_bytes());
    }
    let mut witnesses = Vec::new();
    for entry in entries {
        let vkey = Vkey::parse(&entry.vkey)
            .with_context(|| format!("Invalid vkey for external witness {}", entry.name))?;
        anyhow::ensure!(
            vkey.name == entry.name,
            "External witness {} has a vkey for {}",
            entry.name,
            vkey.name
        );
        anyhow::ensure!(
            vkey.sig_type == SIG_TYPE_COSIGNATURE_V1,
            "External witness {} must use a timestamped Ed25519 cosignature (type 0x04) vkey",
            entry.name
        );
        let key = vkey.verifying_key()?;
        anyhow::ensure!(
            names.insert(entry.name.clone()),
            "External witness name {} duplicates a signer, the log, or another witness",
            entry.name
        );
        anyhow::ensure!(
            keys.insert(key.to_bytes()),
            "External witness {} reuses a signer, log, or other witness key",
            entry.name
        );
        let url = reqwest::Url::parse(&entry.url)
            .with_context(|| format!("Invalid URL for external witness {}", entry.name))?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "External witness {} needs an HTTP(S) base URL without credentials, query or fragment",
            entry.name
        );
        witnesses.push(ExternalWitness {
            vkey,
            key,
            url: url.to_string(),
        });
    }
    Ok(witnesses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checkpoint_body_empty_prefix_needs_no_index() {
        let storage = Storage::new("sqlite::memory:").await.unwrap();
        let note = "example/log\n1\nroot\n\n";
        let body = add_checkpoint_body(&storage, "missing", note, 1, 0)
            .await
            .unwrap();
        assert_eq!(
            body,
            AddCheckpointRequest {
                old_size: 0,
                consistency_proof: Vec::new(),
                checkpoint: note.to_owned(),
            }
            .format()
        );
        assert!(add_checkpoint_body(&storage, "missing", note, 1, 1)
            .await
            .is_err());
        assert!(add_checkpoint_body(&storage, "missing", note, 1, 2)
            .await
            .is_err());
    }
}
