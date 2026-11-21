use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use witness_core::{
    encode_public_key, generate_keypair, merkle::merkle_tree_hash, receipt_leaf, sign_checkpoint,
    sign_receipt, verify_signed_tree_head, Attestation, CheckpointSignRequest, NetworkConfig,
    SignResponse, SignedTreeHead, WitnessInfo,
};
use witness_gateway::{
    batch_manager::BatchManager,
    epoch::epoch_secs,
    reconciler::{AttestationWorker, RunOutcome},
    storage::Storage,
    traits::{CheckpointError, WitnessClientTrait},
};

const NETWORK: &str = "test-network";
const PERIOD: Duration = Duration::from_secs(60);
const LEAF: [u8; 32] = [1; 32];

#[derive(Clone, Copy)]
enum Reply {
    Valid,
    Invalid,
    WrongId(&'static str),
    Unavailable,
}

struct MockWitnessClient {
    keys: HashMap<String, SigningKey>,
    replies: Mutex<HashMap<&'static str, Reply>>,
    down: AtomicBool,
    calls: AtomicUsize,
}

#[async_trait]
impl WitnessClientTrait for MockWitnessClient {
    async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> anyhow::Result<SignResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            anyhow::bail!("mock witness unavailable");
        }

        Ok(SignResponse {
            witness_id: witness.id.clone(),
            signed_at: attestation.timestamp,
            signature: sign_receipt(attestation, attestation.timestamp, &self.keys[&witness.id]),
        })
    }

    async fn request_checkpoint_signature(
        &self,
        witness: &WitnessInfo,
        request: &CheckpointSignRequest,
    ) -> Result<SignResponse, CheckpointError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("mock witness unavailable").into());
        }
        let key = &self.keys[&witness.id];
        let signed_at = request.tree_head.timestamp;
        let reply = self
            .replies
            .lock()
            .unwrap()
            .get(witness.id.as_str())
            .copied()
            .unwrap_or(Reply::Valid);
        let (id, signature) = match reply {
            Reply::Valid => {
                // Let an immediate invalid response arrive first without timers.
                tokio::task::yield_now().await;
                (
                    witness.id.as_str(),
                    sign_checkpoint(&request.tree_head, signed_at, key),
                )
            }
            Reply::Invalid => (witness.id.as_str(), vec![0; 64]),
            Reply::WrongId(id) => (
                id,
                sign_checkpoint(
                    &request.tree_head,
                    signed_at,
                    self.keys.get(id).unwrap_or(key),
                ),
            ),
            Reply::Unavailable => return Err(anyhow::anyhow!("mock witness unavailable").into()),
        };
        Ok(SignResponse {
            witness_id: id.to_string(),
            signed_at,
            signature,
        })
    }
}

struct TestLog {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    client: Arc<MockWitnessClient>,
}

impl TestLog {
    async fn new(witness_count: usize, threshold: usize) -> Self {
        let mut keys = HashMap::new();
        let mut witnesses = Vec::new();
        for number in 1..=witness_count {
            let id = format!("w{number}");
            let (signing_key, verifying_key) = generate_keypair();
            witnesses.push(serde_json::json!({
                "id": id,
                "pubkey": encode_public_key(&verifying_key),
                "endpoint": format!("http://{id}.local"),
                "auth_token": "test-token"
            }));
            keys.insert(id, signing_key);
        }
        let config = serde_json::from_value(serde_json::json!({
            "id": NETWORK,
            "key_epoch": 1,
            "witnesses": witnesses,
            "threshold": threshold
        }))
        .unwrap();
        let storage = Storage::new("sqlite::memory:").await.unwrap();
        storage.migrate().await.unwrap();
        Self {
            config: Arc::new(config),
            storage: Arc::new(storage),
            client: Arc::new(MockWitnessClient {
                keys,
                replies: Mutex::new(HashMap::new()),
                down: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
            }),
        }
    }

    async fn confirm_leaf(&self) {
        self.storage
            .reserve_job(&LEAF, NETWORK, 1, epoch_secs())
            .await
            .unwrap();
        let worker = AttestationWorker::new(
            self.config.clone(),
            self.storage.clone(),
            self.client.clone(),
        );
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
    }

    fn manager(&self, period: Duration) -> BatchManager {
        BatchManager::new(
            self.config.clone(),
            self.storage.clone(),
            self.client.clone(),
            period,
        )
    }

    async fn latest_sth(&self) -> Option<SignedTreeHead> {
        self.storage.get_latest_sth(NETWORK).await.unwrap()
    }

    async fn logged_leaf(&self) -> [u8; 32] {
        receipt_leaf(
            &self
                .storage
                .get_attestation(&LEAF)
                .await
                .unwrap()
                .unwrap()
                .attestation,
        )
    }

    async fn assert_checkpoint(&self) -> SignedTreeHead {
        let leaf = self.logged_leaf().await;
        assert_eq!(self.storage.get_log_leaves(NETWORK).await.unwrap(), [leaf]);
        let sth = self.latest_sth().await.expect("STH should be persisted");
        assert_eq!(sth.tree_head.tree_size, 1);
        assert_eq!(sth.tree_head.root_hash, merkle_tree_hash(&[leaf]));
        assert_eq!(
            verify_signed_tree_head(&sth, &self.config.verification_config().unwrap()).unwrap(),
            self.config.threshold
        );
        sth
    }
}

#[tokio::test]
async fn tick_closes_batch_and_checkpoints() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf().await;
    assert!(log
        .storage
        .get_log_leaves(NETWORK)
        .await
        .unwrap()
        .is_empty());

    log.manager(PERIOD).run_once().await.unwrap();

    log.assert_checkpoint().await;
}

#[tokio::test]
async fn zero_period_disables_batch_closure_and_checkpointing() {
    let log = TestLog::new(1, 1).await;
    log.confirm_leaf().await;
    let calls = log.client.calls.load(Ordering::SeqCst);

    log.manager(Duration::ZERO).run_once().await.unwrap();

    assert_eq!(log.client.calls.load(Ordering::SeqCst), calls);
    assert!(log
        .storage
        .get_log_leaves(NETWORK)
        .await
        .unwrap()
        .is_empty());
    assert!(log.latest_sth().await.is_none());
}

#[tokio::test]
async fn invalid_signature_does_not_prevent_a_later_quorum() {
    let log = TestLog::new(3, 2).await;
    log.confirm_leaf().await;
    log.client
        .replies
        .lock()
        .unwrap()
        .insert("w1", Reply::Invalid);

    log.manager(PERIOD).run_once().await.unwrap();

    let sth = log.assert_checkpoint().await;
    assert!(sth
        .signatures
        .iter()
        .all(|signature| signature.witness_id != "w1"));
}

#[tokio::test]
async fn checkpoint_rejects_unknown_ids_and_real_signatures_from_the_wrong_witness() {
    let log = TestLog::new(4, 3).await;
    log.confirm_leaf().await;
    log.client.replies.lock().unwrap().extend([
        ("w1", Reply::WrongId("w2")),
        ("w2", Reply::Unavailable),
        ("w3", Reply::WrongId("unknown-witness")),
    ]);

    assert!(log.manager(PERIOD).run_once().await.is_err());
    assert_eq!(
        log.storage.get_log_leaves(NETWORK).await.unwrap(),
        [log.logged_leaf().await]
    );
    assert!(log.latest_sth().await.is_none());
}

#[tokio::test]
async fn idle_tick_retries_failed_checkpoint_once_for_the_existing_tree() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf().await;
    let manager = log.manager(PERIOD);
    log.client.down.store(true, Ordering::SeqCst);

    assert!(manager.run_once().await.is_err());
    assert_eq!(
        log.storage.get_log_leaves(NETWORK).await.unwrap(),
        [log.logged_leaf().await]
    );
    assert!(log.latest_sth().await.is_none());

    log.client.down.store(false, Ordering::SeqCst);
    manager.run_once().await.unwrap();
    let issued = log.assert_checkpoint().await;
    let calls = log.client.calls.load(Ordering::SeqCst);

    manager.run_once().await.unwrap();
    assert_eq!(log.client.calls.load(Ordering::SeqCst), calls);
    assert_eq!(
        serde_json::to_value(log.assert_checkpoint().await).unwrap(),
        serde_json::to_value(&issued).unwrap(),
    );

    // The database guard also handles a concurrent issuer trying to persist
    // the same log size after this manager has already done so.
    let batch_id = log
        .storage
        .get_batch_id_for_attestation(&LEAF)
        .await
        .unwrap()
        .unwrap();
    assert!(!log.storage.store_sth(&issued, batch_id).await.unwrap());
}

#[tokio::test]
async fn first_tick_after_startup_repairs_a_log_missing_its_checkpoint() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf().await;
    log.client.down.store(true, Ordering::SeqCst);

    {
        let original = log.manager(PERIOD);
        assert!(original.run_once().await.is_err());
    }
    assert_eq!(
        log.storage.get_log_leaves(NETWORK).await.unwrap(),
        [log.logged_leaf().await]
    );
    assert!(log.latest_sth().await.is_none());

    // A new manager has no in-memory record of closing the batch. Its first
    // tick after startup must repair the existing SQLite log anyway.
    log.client.down.store(false, Ordering::SeqCst);
    log.manager(PERIOD).run_once().await.unwrap();
    log.assert_checkpoint().await;
}
