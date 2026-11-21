use anyhow::Context;
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::time;
use witness_core::{
    checkpoints_conflict,
    merkle::{consistency_path, merkle_tree_hash},
    receipt_leaf, AttestationBatch, CheckpointSignRequest, NetworkConfig, SignResponse,
    SignedTreeHead, TreeHead, VerifiedKeyHistory, WitnessSignature,
};

use crate::epoch::epoch_secs;
use crate::metrics;
use crate::storage::Storage;
use crate::traits::{CheckpointError, WitnessClientTrait};

pub const DEFAULT_CHECKPOINT_REFRESH_SECS: u64 = 600;

/// Manages periodic batch closure and log checkpointing.
pub struct BatchManager {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    witness_client: Arc<dyn WitnessClientTrait>,
    batch_period: Duration,
    checkpoint_refresh: Duration,
    last_batch_close_time: tokio::sync::Mutex<u64>,
    key_history: Option<Arc<VerifiedKeyHistory>>,
}

impl BatchManager {
    pub fn new(
        config: Arc<NetworkConfig>,
        storage: Arc<Storage>,
        witness_client: Arc<dyn WitnessClientTrait>,
        batch_period: Duration,
    ) -> Self {
        Self {
            config,
            storage,
            witness_client,
            batch_period,
            checkpoint_refresh: Duration::from_secs(DEFAULT_CHECKPOINT_REFRESH_SECS),
            last_batch_close_time: tokio::sync::Mutex::new(epoch_secs()),
            key_history: None,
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

        // Create batch
        let batch = AttestationBatch {
            id: 0, // Will be set by database
            network_id: self.config.id.clone(),
            merkle_root,
            period_start: *last_batch_close_time,
            period_end: now,
            attestation_count: attestations.len() as u64,
        };

        // Store batch
        let batch_id = self.storage.store_batch(&batch, &hashes).await?;

        // Record metrics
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
        // Avoid materializing the entire log if it already has a fresh checkpoint.
        let tree_size = self.storage.get_closed_log_size(&self.config.id).await?;
        if tree_size == 0 {
            return Ok(());
        }
        let latest_sth = self.storage.get_latest_sth(&self.config.id).await?;
        let previous = latest_sth.as_ref().map(|sth| &sth.tree_head);
        let refreshing = previous.is_some_and(|head| head.tree_size == tree_size);
        if let Some(head) = previous {
            let age = Duration::from_secs(epoch_secs().saturating_sub(head.timestamp));
            if head.tree_size > tree_size
                || (refreshing
                    && (self.checkpoint_refresh.is_zero() || age <= self.checkpoint_refresh))
            {
                return Ok(());
            }
        }
        let (leaves, batch_id) = self
            .storage
            .get_log_leaves_with_batch_id(&self.config.id)
            .await?;
        let snapshot_size = leaves.len() as u64;
        anyhow::ensure!(
            snapshot_size >= tree_size,
            "Closed log size exceeds the number of available leaves"
        );
        if refreshing && snapshot_size != tree_size {
            // Another manager appended after the size check. Let the next
            // tick checkpoint the larger tree instead of refreshing it here.
            return Ok(());
        }
        let batch_id = batch_id.context("Nonempty closed log has no leaves")?;
        self.sign_and_store_sth(&leaves, batch_id, previous, epoch_secs())
            .await
    }

    /// Create a threshold-signed RFC 9162 checkpoint over the supplied log snapshot.
    async fn sign_and_store_sth(
        &self,
        leaves: &[[u8; 32]],
        batch_id: i64,
        previous: Option<&TreeHead>,
        timestamp: u64,
    ) -> anyhow::Result<()> {
        let tree_head = TreeHead {
            network_id: self.config.id.clone(),
            key_epoch: self.config.key_epoch,
            tree_size: leaves.len() as u64,
            timestamp,
            root_hash: merkle_tree_hash(leaves),
        };
        if previous.is_some_and(|head| checkpoints_conflict(head, &tree_head)) {
            anyhow::bail!(
                "Refusing to refresh checkpoint at size {}: reconstructed root differs from the published root",
                tree_head.tree_size
            );
        }
        let from_tree_size = previous.map_or(0, |head| head.tree_size);
        let verification_config = self.config.verification_config()?;
        let signatures = self
            .collect_checkpoint_signatures(&tree_head, from_tree_size, leaves)
            .await?;

        let sth = SignedTreeHead {
            tree_head,
            signatures,
        };

        // Defence in depth: verify the full STH as a client would before storing it.
        witness_core::verify_signed_tree_head(&sth, &verification_config)?;
        if self.storage.store_sth(&sth, batch_id).await? {
            tracing::info!(
                batch_id,
                tree_size = sth.tree_head.tree_size,
                root = %hex::encode(sth.tree_head.root_hash),
                "STH issued"
            );
        }

        Ok(())
    }

    async fn collect_checkpoint_signatures(
        &self,
        tree_head: &TreeHead,
        from_tree_size: u64,
        leaves: &[[u8; 32]],
    ) -> anyhow::Result<Vec<WitnessSignature>> {
        let initial_request = checkpoint_request(tree_head, from_tree_size, leaves)?;
        let mut requests: FuturesUnordered<_> = self
            .config
            .witnesses
            .iter()
            .map(|witness| {
                let initial_request = &initial_request;
                async move {
                    let response = self
                        .witness_client
                        .request_checkpoint_signature(witness, initial_request)
                        .await;
                    let response = match response {
                        Err(CheckpointError::StateMismatch(state))
                            if state.network_id == tree_head.network_id
                                && state.tree_size <= tree_head.tree_size =>
                        {
                            match checkpoint_request(tree_head, state.tree_size, leaves) {
                                Ok(retry) => {
                                    self.witness_client
                                        .request_checkpoint_signature(witness, &retry)
                                        .await
                                }
                                Err(error) => Err(error.into()),
                            }
                        }
                        response => response,
                    };
                    (witness, response)
                }
            })
            .collect();

        let mut signatures = Vec::with_capacity(self.config.threshold);
        let mut accepted_ids = HashSet::new();
        while let Some((witness, response)) = requests.next().await {
            let SignResponse {
                witness_id,
                signed_at,
                signature,
            } = match response {
                Ok(response) => response,
                Err(CheckpointError::Refused) => {
                    tracing::error!(witness = %witness.id, tree_size = tree_head.tree_size,
                        "Witness refused checkpoint (HTTP 422): possible fork, rollback, or inconsistent log");
                    continue;
                }
                Err(error) => {
                    tracing::warn!(witness = %witness.id, "Checkpoint signature request failed: {error}");
                    continue;
                }
            };
            if witness_id != witness.id || accepted_ids.contains(&witness_id) {
                tracing::warn!(witness = %witness.id, "Rejected mismatched or duplicate checkpoint signature");
                continue;
            }
            if signed_at.abs_diff(tree_head.timestamp) > self.config.time_policy.max_skew_secs {
                tracing::warn!(witness = %witness.id, "Rejected checkpoint signature outside allowed time skew");
                continue;
            }

            let signature = WitnessSignature {
                witness_id,
                signed_at,
                signature,
            };
            let verified = witness_core::decode_public_key(&witness.pubkey).and_then(|key| {
                witness_core::verify_checkpoint_signature(tree_head, &signature, &key)
            });
            if let Err(error) = verified {
                tracing::warn!(witness = %witness.id, "Rejected invalid checkpoint signature: {error}");
                continue;
            }
            accepted_ids.insert(signature.witness_id.clone());
            metrics::record_signatures(&signature.witness_id);
            signatures.push(signature);
            if signatures.len() == self.config.threshold {
                break;
            }
        }

        signatures.sort_by(|a, b| a.witness_id.cmp(&b.witness_id));
        Ok(signatures)
    }
}

fn checkpoint_request(
    tree_head: &TreeHead,
    from_tree_size: u64,
    leaves: &[[u8; 32]],
) -> anyhow::Result<CheckpointSignRequest> {
    let consistency_proof = if from_tree_size == 0 {
        Vec::new()
    } else {
        consistency_path(usize::try_from(from_tree_size)?, leaves)
            .context("checkpoint consistency proof bounds")?
    };
    Ok(CheckpointSignRequest {
        tree_head: tree_head.clone(),
        from_tree_size,
        consistency_proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ed25519_dalek::SigningKey;
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Mutex;
    use witness_core::{
        encode_public_key, generate_keypair, sign_checkpoint, Attestation, SignatureScheme,
        SignedAttestation, WitnessInfo,
    };

    /// Per-witness response script for the [`MockWitnessClient`]. Real
    /// signatures, garbage bytes, or a hard error.
    #[derive(Clone)]
    enum Action {
        Valid(Arc<SigningKey>),
        Invalid,
        Error,
    }

    /// Deterministic [`WitnessClientTrait`] fake. A witness with no queued
    /// action (or an exhausted queue) fails the request, matching the
    /// fail-closed behavior of the real client. `calls` counts every
    /// `request_checkpoint_signature` invocation regardless of outcome.
    struct MockWitnessClient {
        actions: Mutex<HashMap<String, VecDeque<Action>>>,
        calls: AtomicUsize,
    }

    impl MockWitnessClient {
        fn new(actions: HashMap<String, VecDeque<Action>>) -> Self {
            Self {
                actions: Mutex::new(actions),
                calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl WitnessClientTrait for MockWitnessClient {
        async fn request_signature(
            &self,
            _witness: &WitnessInfo,
            _attestation: &Attestation,
        ) -> anyhow::Result<SignResponse> {
            anyhow::bail!("unexpected receipt signing request")
        }

        async fn request_checkpoint_signature(
            &self,
            witness: &WitnessInfo,
            request: &CheckpointSignRequest,
        ) -> Result<SignResponse, CheckpointError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let action = self
                .actions
                .lock()
                .await
                .get_mut(&witness.id)
                .and_then(VecDeque::pop_front)
                .unwrap_or(Action::Error);
            let signed_at = request.tree_head.timestamp;
            match action {
                Action::Valid(key) => Ok(SignResponse {
                    witness_id: witness.id.clone(),
                    signed_at,
                    signature: sign_checkpoint(&request.tree_head, signed_at, &key),
                }),
                Action::Invalid => Ok(SignResponse {
                    witness_id: witness.id.clone(),
                    signed_at,
                    signature: vec![0; 64],
                }),
                Action::Error => Err(anyhow::anyhow!("mock witness unavailable").into()),
            }
        }
    }

    fn ed25519_config(keys: &[SigningKey], threshold: usize) -> Arc<NetworkConfig> {
        let witnesses = keys
            .iter()
            .enumerate()
            .map(|(index, key)| WitnessInfo {
                id: format!("w{}", index + 1),
                pubkey: encode_public_key(&key.verifying_key()),
                endpoint: format!("http://w{}.local", index + 1),
                auth_token: Some("token".to_string()),
            })
            .collect();
        Arc::new(NetworkConfig {
            id: "network".to_string(),
            key_epoch: 7,
            witnesses,
            threshold,
            signature_scheme: SignatureScheme::Ed25519,
            time_policy: Default::default(),
        })
    }

    /// Create a fresh in-memory storage, seed `leaves` as confirmed,
    /// unbatched attestations, close them into one batch, and return the
    /// storage plus the batch id. Uses the same fixture writer as the
    /// storage unit tests (`store_attestation` is test-only).
    async fn storage_with_log(
        config: &NetworkConfig,
        hashes: &[[u8; 32]],
    ) -> (Arc<Storage>, i64, Vec<[u8; 32]>) {
        let storage = Arc::new(Storage::new("sqlite::memory:").await.unwrap());
        storage.migrate().await.unwrap();

        let mut leaves = Vec::new();
        for (index, hash) in hashes.iter().enumerate() {
            let attestation = Attestation {
                hash: *hash,
                timestamp: 1,
                network_id: config.id.clone(),
                sequence: index as u64 + 1,
                key_epoch: config.key_epoch,
            };
            leaves.push(receipt_leaf(&attestation));
            let signed = SignedAttestation {
                attestation,
                signatures: vec![WitnessSignature {
                    witness_id: "w1".to_string(),
                    signed_at: 123,
                    signature: vec![0u8; 64],
                }],
            };
            storage
                .store_attestation(&signed, Some("confirmed"))
                .await
                .unwrap();
        }

        let batch = AttestationBatch {
            id: 0,
            network_id: config.id.clone(),
            merkle_root: merkle_tree_hash(&leaves),
            period_start: 1,
            period_end: 2,
            attestation_count: leaves.len() as u64,
        };
        let batch_id = storage.store_batch(&batch, hashes).await.unwrap();
        (storage, batch_id, leaves)
    }

    #[tokio::test]
    async fn ed25519_sth_is_signed_and_persisted_when_threshold_met() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let (key3, _) = generate_keypair();
        let config = ed25519_config(&[key1.clone(), key2.clone(), key3.clone()], 3);
        let leaves = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (storage, batch_id, leaves) = storage_with_log(&config, &leaves).await;

        let client = Arc::new(MockWitnessClient::new(HashMap::from([
            (
                "w1".to_string(),
                VecDeque::from([Action::Valid(Arc::new(key1))]),
            ),
            (
                "w2".to_string(),
                VecDeque::from([Action::Valid(Arc::new(key2))]),
            ),
            (
                "w3".to_string(),
                VecDeque::from([Action::Valid(Arc::new(key3))]),
            ),
        ])));
        let bm = BatchManager::new(
            config.clone(),
            storage.clone(),
            client,
            Duration::from_secs(60),
        );

        bm.sign_and_store_sth(&leaves, batch_id, None, 12345)
            .await
            .unwrap();

        let sth = storage
            .get_latest_sth(&config.id)
            .await
            .unwrap()
            .expect("STH should be persisted");
        assert_eq!(sth.tree_head.tree_size, leaves.len() as u64);
        assert_eq!(sth.tree_head.root_hash, merkle_tree_hash(&leaves));
        assert_eq!(sth.tree_head.timestamp, 12345);
        assert_eq!(sth.tree_head.key_epoch, config.key_epoch);
        assert!(
            witness_core::verify_signed_tree_head(&sth, &config.verification_config().unwrap(),)
                .is_ok(),
            "persisted Ed25519 STH must pass the client-facing verifier"
        );
    }

    #[tokio::test]
    async fn sth_signing_fails_and_persists_nothing_when_threshold_not_met() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let (key3, _) = generate_keypair();
        let config = ed25519_config(&[key1.clone(), key2.clone(), key3.clone()], 3);
        let leaves = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (storage, batch_id, leaves) = storage_with_log(&config, &leaves).await;

        // Only one of three witnesses returns a valid signature.
        let client = Arc::new(MockWitnessClient::new(HashMap::from([
            (
                "w1".to_string(),
                VecDeque::from([Action::Valid(Arc::new(key1))]),
            ),
            ("w2".to_string(), VecDeque::from([Action::Error])),
            ("w3".to_string(), VecDeque::from([Action::Error])),
        ])));
        let bm = BatchManager::new(
            config.clone(),
            storage.clone(),
            client,
            Duration::from_secs(60),
        );

        assert!(bm
            .sign_and_store_sth(&leaves, batch_id, None, 12345)
            .await
            .is_err());
        assert!(
            storage.get_latest_sth(&config.id).await.unwrap().is_none(),
            "no STH may be persisted below threshold"
        );
    }

    #[tokio::test]
    async fn sth_signing_rejects_garbage_signatures_and_persists_nothing() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let (key3, _) = generate_keypair();
        let config = ed25519_config(&[key1.clone(), key2.clone(), key3.clone()], 3);
        let leaves = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (storage, batch_id, leaves) = storage_with_log(&config, &leaves).await;

        // All witnesses "succeed" but return non-signature garbage, which
        // cannot satisfy the threshold.
        let client = Arc::new(MockWitnessClient::new(HashMap::from([
            ("w1".to_string(), VecDeque::from([Action::Invalid])),
            ("w2".to_string(), VecDeque::from([Action::Invalid])),
            ("w3".to_string(), VecDeque::from([Action::Invalid])),
        ])));
        let bm = BatchManager::new(
            config.clone(),
            storage.clone(),
            client,
            Duration::from_secs(60),
        );

        assert!(bm
            .sign_and_store_sth(&leaves, batch_id, None, 12345)
            .await
            .is_err());
        assert!(
            storage.get_latest_sth(&config.id).await.unwrap().is_none(),
            "no STH may be persisted with unverifiable signatures"
        );
    }

    #[tokio::test]
    async fn empty_log_short_circuits_without_calling_witnesses() {
        let (key1, _) = generate_keypair();
        let config = ed25519_config(&[key1], 1);
        let storage = Arc::new(Storage::new("sqlite::memory:").await.unwrap());
        storage.migrate().await.unwrap();

        let client = Arc::new(MockWitnessClient::new(HashMap::new()));
        let bm = BatchManager::new(
            config.clone(),
            storage.clone(),
            client.clone(),
            Duration::from_secs(60),
        );

        // No batch/leaves exist; the empty-log shortcut must return Ok without
        // ever reaching a witness.
        bm.run_once().await.unwrap();
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);
        assert!(storage.get_latest_sth(&config.id).await.unwrap().is_none());
    }
}
