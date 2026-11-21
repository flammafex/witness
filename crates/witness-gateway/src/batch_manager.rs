use anyhow::Context;
use std::sync::Arc;
use std::time::Duration;
use tokio::time;
use witness_core::{
    log::TreeHead, merkle::merkle_tree_hash, signature_scheme::AttestationSignatures,
    AttestationBatch, MerkleTree, NetworkConfig, SignedAttestation, SignedTreeHead,
};

use crate::epoch::epoch_secs;
use crate::metrics;
use crate::server::collect_signatures_until_threshold;
use crate::storage::Storage;
use crate::traits::WitnessClientTrait;

/// Manages periodic batch closure and log checkpointing.
pub struct BatchManager {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    witness_client: Arc<dyn WitnessClientTrait>,
    batch_period: Duration,
    last_batch_close_time: tokio::sync::Mutex<u64>,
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
            last_batch_close_time: tokio::sync::Mutex::new(epoch_secs()),
        }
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

    /// Close any pending batch, then checkpoint any uncovered log leaves.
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
                match witness_core::verify_signed_attestation(attestation, &verification_config) {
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

        // Build merkle tree from attestation hashes
        let leaves: Vec<[u8; 32]> = attestations.iter().map(|a| a.attestation.hash).collect();

        let merkle_tree = MerkleTree::new(leaves.clone());
        let merkle_root = merkle_tree.root();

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
        let batch_id = self.storage.store_batch(&batch, &leaves).await?;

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
        // Avoid materializing the entire log on ticks that are already covered.
        let tree_size = self.storage.get_closed_log_size(&self.config.id).await?;
        if tree_size == 0 {
            return Ok(());
        }
        let latest = self.storage.get_latest_sth(&self.config.id).await?;
        if latest.is_some_and(|sth| sth.tree_head.tree_size >= tree_size) {
            return Ok(());
        }
        let (leaves, batch_id) = self
            .storage
            .get_log_leaves_with_batch_id(&self.config.id)
            .await?;
        let batch_id = batch_id.context("Nonempty closed log has no leaves")?;
        self.sign_and_store_sth(&leaves, batch_id, epoch_secs())
            .await
    }

    /// Create a threshold-signed RFC 9162 checkpoint over the supplied log snapshot.
    async fn sign_and_store_sth(
        &self,
        leaves: &[[u8; 32]],
        batch_id: i64,
        timestamp: u64,
    ) -> anyhow::Result<()> {
        let tree_head = TreeHead {
            network_id: self.config.id.clone(),
            tree_size: leaves.len() as u64,
            timestamp,
            root_hash: merkle_tree_hash(leaves),
        };
        let attestation = tree_head.to_attestation();

        let responses = collect_signatures_until_threshold(
            &self.config.witnesses,
            &attestation,
            &self.witness_client,
            self.config.threshold,
        )
        .await;

        if responses.len() < self.config.threshold {
            anyhow::bail!(
                "STH signing got {} of {} required signatures",
                responses.len(),
                self.config.threshold
            );
        }

        let signed_attestation = SignedAttestation {
            attestation,
            signatures: AttestationSignatures {
                signatures: responses
                    .into_iter()
                    .map(|response| witness_core::WitnessSignature {
                        witness_id: response.witness_id,
                        signature: response.signature,
                    })
                    .collect(),
            },
        };

        let sth = SignedTreeHead {
            tree_head,
            signed_attestation,
        };

        // Defence in depth: verify the full STH as a client would before storing it.
        witness_core::verify_signed_tree_head(&sth, &self.config.verification_config()?)?;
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
        encode_public_key, generate_keypair, sign_attestation, Attestation, SignResponse,
        SignatureScheme, WitnessInfo, WitnessSignature,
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
    /// `request_signature` invocation regardless of outcome.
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
            witness: &WitnessInfo,
            attestation: &Attestation,
        ) -> anyhow::Result<SignResponse> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let action = self
                .actions
                .lock()
                .await
                .get_mut(&witness.id)
                .and_then(VecDeque::pop_front)
                .unwrap_or(Action::Error);
            match action {
                Action::Valid(key) => Ok(SignResponse {
                    witness_id: witness.id.clone(),
                    signature: sign_attestation(attestation, &key),
                }),
                Action::Invalid => Ok(SignResponse {
                    witness_id: witness.id.clone(),
                    signature: vec![0; 64],
                }),
                Action::Error => anyhow::bail!("mock witness unavailable"),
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
            witnesses,
            threshold,
            signature_scheme: SignatureScheme::Ed25519,
            federation: Default::default(),
            external_anchors: Default::default(),
            federation_peers: vec![],
        })
    }

    /// Create a fresh in-memory storage, seed `leaves` as confirmed,
    /// unbatched attestations, close them into one batch, and return the
    /// storage plus the batch id. Uses the same fixture writer as the
    /// storage unit tests (`store_attestation` is test-only).
    async fn storage_with_log(config: &NetworkConfig, leaves: &[[u8; 32]]) -> (Arc<Storage>, i64) {
        let storage = Arc::new(Storage::new("sqlite::memory:").await.unwrap());
        storage.migrate().await.unwrap();

        for (index, leaf) in leaves.iter().enumerate() {
            let attestation = Attestation {
                hash: *leaf,
                timestamp: 1,
                network_id: config.id.clone(),
                sequence: index as u64 + 1,
            };
            let signed = SignedAttestation {
                attestation,
                signatures: AttestationSignatures {
                    signatures: vec![WitnessSignature {
                        witness_id: "w1".to_string(),
                        signature: vec![0u8; 64],
                    }],
                },
            };
            storage
                .store_attestation(&signed, Some("confirmed"))
                .await
                .unwrap();
        }

        let batch = AttestationBatch {
            id: 0,
            network_id: config.id.clone(),
            merkle_root: MerkleTree::new(leaves.to_vec()).root(),
            period_start: 1,
            period_end: 2,
            attestation_count: leaves.len() as u64,
        };
        let batch_id = storage.store_batch(&batch, leaves).await.unwrap();
        (storage, batch_id)
    }

    #[tokio::test]
    async fn ed25519_sth_is_signed_and_persisted_when_threshold_met() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let (key3, _) = generate_keypair();
        let config = ed25519_config(&[key1.clone(), key2.clone(), key3.clone()], 3);
        let leaves = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (storage, batch_id) = storage_with_log(&config, &leaves).await;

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

        bm.sign_and_store_sth(&leaves, batch_id, 12345)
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
        assert!(
            witness_core::verify_signed_attestation(
                &sth.signed_attestation,
                &config.verification_config().unwrap(),
            )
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
        let (storage, batch_id) = storage_with_log(&config, &leaves).await;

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
            .sign_and_store_sth(&leaves, batch_id, 12345)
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
        let (storage, batch_id) = storage_with_log(&config, &leaves).await;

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
            .sign_and_store_sth(&leaves, batch_id, 12345)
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
