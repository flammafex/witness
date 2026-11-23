use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use witness_core::{
    cosign, cosigner_vkey, encode_public_key, generate_keypair,
    merkle::{empty_root, merkle_tree_hash, verify_consistency},
    receipt_leaf, sign_receipt,
    tlog_witness::AddCheckpointRequest,
    verify_checkpoint_with_config, Attestation, Checkpoint, NetworkConfig, Note, SignResponse,
    VerifiedCheckpoint, WitnessInfo, WitnessPolicy,
};
use witness_gateway::{
    batch_manager::{load_external_witnesses, BatchManager, ExternalWitness},
    epoch::epoch_secs,
    reconciler::{AttestationWorker, RunOutcome},
    storage::{Storage, StoredCheckpoint},
    traits::{CheckpointError, WitnessClientTrait},
};

const NETWORK: &str = "test-network";
const ORIGIN: &str = "test.example/log";
const EXTERNAL_URL: &str = "http://external.local/witness";
const PERIOD: Duration = Duration::from_secs(60);

#[tokio::test]
async fn external_witness_config_reserves_signature_space_for_log_and_signers() {
    let log = TestLog::new(2, 2).await;
    let external_count = witness_core::note::MAX_SIGNATURES - 1 - log.config.witnesses.len();
    let mut entries = Vec::new();
    for i in 0..=external_count {
        let name = format!("external.example/w{i}");
        let (_, key) = generate_keypair();
        entries.push(serde_json::json!({
            "name": name,
            "vkey": cosigner_vkey(&name, &key).to_string(),
            "url": EXTERNAL_URL,
        }));
    }
    let oversized = serde_json::to_string(&entries).unwrap();
    let error = load_external_witnesses(&oversized, &log.config).unwrap_err();
    assert!(error.to_string().contains("Too many signers"));
    let fits = serde_json::to_string(&entries[..external_count]).unwrap();
    assert_eq!(
        load_external_witnesses(&fits, &log.config).unwrap().len(),
        external_count
    );
}

#[tokio::test]
async fn external_witness_config_requires_a_submission_base_url() {
    let log = TestLog::new(2, 2).await;
    for url in [
        EXTERNAL_URL,
        "http://user:pass@external.local/witness",
        "http://external.local/witness?query",
        "http://external.local/witness#fragment",
        "ftp://external.local/witness",
    ] {
        let config = serde_json::json!([{
            "name": log.external.vkey.name,
            "vkey": log.external.vkey.to_string(),
            "url": url
        }]);
        assert_eq!(
            load_external_witnesses(&config.to_string(), &log.config).is_ok(),
            url == EXTERNAL_URL,
            "{url}"
        );
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Valid,
    /// Valid framing, corrupted signature bytes.
    Invalid,
    /// A real cosignature, but from another witness's name and key.
    WrongWitness(&'static str),
    /// 422: the witness refuses the checkpoint.
    Refuse,
    Unavailable,
}

/// One C2SP witness, keyed by its submission prefix.
struct MockWitness {
    name: String,
    key: SigningKey,
    state: (u64, [u8; 32]),
}

/// Stateful `tlog-witness` fakes for every signer and external witness.
struct MockWitnessNetwork {
    witnesses: Mutex<HashMap<String, MockWitness>>,
    replies: Mutex<HashMap<String, Reply>>,
    receipt_keys: HashMap<String, SigningKey>,
    down: AtomicBool,
    /// Seconds added to cosignature timestamps.
    time_offset: AtomicI64,
    calls: AtomicUsize,
}

impl MockWitnessNetwork {
    fn reply(&self, prefix: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(prefix.into(), reply);
    }
}

#[async_trait]
impl WitnessClientTrait for MockWitnessNetwork {
    async fn request_signature(
        &self,
        witness: &WitnessInfo,
        attestation: &Attestation,
    ) -> anyhow::Result<SignResponse> {
        Ok(SignResponse {
            witness_id: witness.id.clone(),
            signed_at: attestation.timestamp,
            signature: sign_receipt(
                attestation,
                attestation.timestamp,
                &self.receipt_keys[&witness.id],
            ),
        })
    }

    async fn add_checkpoint(
        &self,
        submission_prefix: &str,
        body: &str,
    ) -> Result<String, CheckpointError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(anyhow::anyhow!("mock witness unavailable").into());
        }
        let reply = self
            .replies
            .lock()
            .unwrap()
            .get(submission_prefix)
            .copied()
            .unwrap_or(Reply::Valid);
        let request = AddCheckpointRequest::parse(body).map_err(anyhow::Error::from)?;
        let note = Note::parse(&request.checkpoint).map_err(anyhow::Error::from)?;
        let checkpoint = Checkpoint::from_note_text(&note.text).map_err(anyhow::Error::from)?;

        let mut witnesses = self.witnesses.lock().unwrap();
        let witness = witnesses
            .get_mut(submission_prefix)
            .ok_or_else(|| anyhow::anyhow!("unknown witness {submission_prefix}"))?;
        let (size, root) = witness.state;
        if request.old_size != size {
            return Err(CheckpointError::Conflict(size));
        }
        let consistent = if request.old_size == 0 {
            request.consistency_proof.is_empty()
        } else {
            verify_consistency(
                size,
                checkpoint.tree_size,
                &root,
                &checkpoint.root_hash,
                &request.consistency_proof,
            )
        };
        if !consistent || matches!(reply, Reply::Refuse) {
            return Err(CheckpointError::Refused(422));
        }
        witness.state = (checkpoint.tree_size, checkpoint.root_hash);
        let timestamp = (epoch_secs() as i64 + self.time_offset.load(Ordering::SeqCst)) as u64;
        let line = match reply {
            Reply::Valid => cosign(&checkpoint, &witness.name, timestamp, &witness.key),
            Reply::Invalid => {
                let mut line = cosign(&checkpoint, &witness.name, timestamp, &witness.key);
                *line.signature.last_mut().unwrap() ^= 1;
                line
            }
            Reply::WrongWitness(other) => {
                let other = &witnesses[other];
                cosign(&checkpoint, &other.name, timestamp, &other.key)
            }
            Reply::Unavailable => return Err(anyhow::anyhow!("mock witness unavailable").into()),
            Reply::Refuse => unreachable!(),
        };
        Ok(line.to_line())
    }
}

struct TestLog {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    client: Arc<MockWitnessNetwork>,
    log_key: SigningKey,
    external: ExternalWitness,
}

impl TestLog {
    async fn new(witness_count: usize, threshold: usize) -> Self {
        Self::with_database(witness_count, threshold, "sqlite::memory:").await
    }

    async fn with_database(witness_count: usize, threshold: usize, url: &str) -> Self {
        let mut receipt_keys = HashMap::new();
        let mut mock_witnesses = HashMap::new();
        let mut witnesses = Vec::new();
        for number in 1..=witness_count {
            let id = format!("w{number}");
            let endpoint = format!("http://{id}.local");
            let (signing_key, verifying_key) = generate_keypair();
            witnesses.push(serde_json::json!({
                "id": id,
                "pubkey": encode_public_key(&verifying_key),
                "endpoint": endpoint,
                "auth_token": "test-token"
            }));
            receipt_keys.insert(id.clone(), signing_key.clone());
            mock_witnesses.insert(
                endpoint,
                MockWitness {
                    name: id,
                    key: signing_key,
                    state: (0, empty_root()),
                },
            );
        }
        let (external_key, external_public) = generate_keypair();
        let external_vkey = cosigner_vkey("external.example/w1", &external_public);
        mock_witnesses.insert(
            EXTERNAL_URL.into(),
            MockWitness {
                name: external_vkey.name.clone(),
                key: external_key,
                state: (0, empty_root()),
            },
        );
        let (log_key, log_public) = generate_keypair();
        let config = serde_json::from_value(serde_json::json!({
            "id": NETWORK,
            "key_epoch": 1,
            "log": {"origin": ORIGIN, "public_key": encode_public_key(&log_public)},
            "witnesses": witnesses,
            "threshold": threshold
        }))
        .unwrap();
        let storage = Storage::new(url).await.unwrap();
        storage.migrate().await.unwrap();
        Self {
            config: Arc::new(config),
            storage: Arc::new(storage),
            client: Arc::new(MockWitnessNetwork {
                witnesses: Mutex::new(mock_witnesses),
                replies: Mutex::new(HashMap::new()),
                receipt_keys,
                down: AtomicBool::new(false),
                time_offset: AtomicI64::new(0),
                calls: AtomicUsize::new(0),
            }),
            log_key,
            external: ExternalWitness {
                key: external_public,
                vkey: external_vkey,
                url: EXTERNAL_URL.into(),
            },
        }
    }

    async fn confirm_leaf(&self, hash: [u8; 32]) {
        self.storage
            .reserve_job(&hash, NETWORK, 1, epoch_secs())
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
            self.log_key.clone(),
            period,
        )
    }

    async fn latest(&self) -> Option<StoredCheckpoint> {
        self.storage.get_latest_checkpoint(NETWORK).await.unwrap()
    }

    async fn leaf(&self, hash: [u8; 32]) -> [u8; 32] {
        receipt_leaf(
            &self
                .storage
                .get_attestation(&hash)
                .await
                .unwrap()
                .unwrap()
                .attestation,
        )
    }

    fn verify(&self, note: &str, policy: Option<&WitnessPolicy>) -> VerifiedCheckpoint {
        verify_checkpoint_with_config(
            note,
            &self.config.verification_config().unwrap(),
            epoch_secs(),
            policy,
        )
        .unwrap()
    }

    /// Check the stored checkpoint covers exactly `hashes` and verifies.
    async fn assert_checkpoint(&self, hashes: &[[u8; 32]]) -> StoredCheckpoint {
        let mut leaves = Vec::new();
        for hash in hashes {
            leaves.push(self.leaf(*hash).await);
        }
        assert_eq!(self.storage.get_log_leaves(NETWORK).await.unwrap(), leaves);
        let stored = self.latest().await.expect("checkpoint should be stored");
        assert_eq!(stored.tree_size, leaves.len() as u64);
        assert_eq!(stored.root_hash, merkle_tree_hash(&leaves));
        let verified = self.verify(&stored.note, None);
        assert_eq!(verified.checkpoint.tree_size, stored.tree_size);
        assert_eq!(verified.checkpoint.root_hash, stored.root_hash);
        assert_eq!(verified.fresh_as_of, stored.fresh_as_of);
        assert_eq!(verified.key_epoch, 1);
        stored
    }
}

fn cosigner_names(note: &str) -> Vec<String> {
    Note::parse(note)
        .unwrap()
        .signatures
        .into_iter()
        .skip(1) // the log signature comes first
        .map(|line| line.name)
        .collect()
}

#[tokio::test]
async fn tick_closes_batch_and_publishes_a_c2sp_checkpoint() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    assert!(log
        .storage
        .get_log_leaves(NETWORK)
        .await
        .unwrap()
        .is_empty());

    log.manager(PERIOD).run_once().await.unwrap();

    let stored = log.assert_checkpoint(&[[1; 32]]).await;
    let note = Note::parse(&stored.note).unwrap();
    assert_eq!(note.signatures[0].name, ORIGIN, "log signature first");
    assert_eq!(cosigner_names(&stored.note), ["w1", "w2"]);
}

#[tokio::test]
async fn zero_period_disables_batch_closure_and_checkpointing() {
    let log = TestLog::new(1, 1).await;
    log.confirm_leaf([1; 32]).await;

    log.manager(Duration::ZERO).run_once().await.unwrap();

    assert_eq!(log.client.calls.load(Ordering::SeqCst), 0);
    assert!(log
        .storage
        .get_log_leaves(NETWORK)
        .await
        .unwrap()
        .is_empty());
    assert!(log.latest().await.is_none());
}

#[tokio::test]
async fn invalid_cosignature_does_not_prevent_a_quorum_and_is_not_published() {
    let log = TestLog::new(3, 2).await;
    log.confirm_leaf([1; 32]).await;
    log.client.reply("http://w1.local", Reply::Invalid);

    log.manager(PERIOD).run_once().await.unwrap();

    let stored = log.assert_checkpoint(&[[1; 32]]).await;
    assert_eq!(cosigner_names(&stored.note), ["w2", "w3"]);
}

#[tokio::test]
async fn wrong_witness_refusal_and_outage_cannot_make_a_quorum() {
    let log = TestLog::new(4, 3).await;
    log.confirm_leaf([1; 32]).await;
    log.client
        .reply("http://w1.local", Reply::WrongWitness("http://w2.local"));
    log.client.reply("http://w2.local", Reply::Unavailable);
    log.client.reply("http://w3.local", Reply::Refuse);

    assert!(log.manager(PERIOD).run_once().await.is_err());
    assert!(log.latest().await.is_none());
}

#[tokio::test]
async fn untimely_cosignatures_are_rejected() {
    let log = TestLog::new(1, 1).await;
    log.confirm_leaf([1; 32]).await;
    let skew = log.config.time_policy.max_skew_secs as i64;
    for offset in [-(skew + 5), skew + 5] {
        log.client.time_offset.store(offset, Ordering::SeqCst);
        assert!(log.manager(PERIOD).run_once().await.is_err());
        assert!(log.latest().await.is_none());
    }
}

#[tokio::test]
async fn idle_tick_retries_a_failed_checkpoint_once_for_the_existing_tree() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    let manager = log.manager(PERIOD);
    log.client.down.store(true, Ordering::SeqCst);

    assert!(manager.run_once().await.is_err());
    assert!(log.latest().await.is_none());

    log.client.down.store(false, Ordering::SeqCst);
    manager.run_once().await.unwrap();
    let issued = log.assert_checkpoint(&[[1; 32]]).await;
    let calls = log.client.calls.load(Ordering::SeqCst);

    // A fresh checkpoint is not re-requested.
    manager.run_once().await.unwrap();
    assert_eq!(log.client.calls.load(Ordering::SeqCst), calls);
    assert_eq!(log.latest().await.unwrap(), issued);

    // The database guard also handles a concurrent issuer storing the same size.
    let batch_id = log
        .storage
        .get_batch_id_for_attestation(&[1; 32])
        .await
        .unwrap()
        .unwrap();
    assert!(!log
        .storage
        .store_checkpoint(NETWORK, &issued, batch_id)
        .await
        .unwrap());
}

#[tokio::test]
async fn first_tick_after_startup_repairs_a_log_missing_its_checkpoint() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    log.client.down.store(true, Ordering::SeqCst);
    assert!(log.manager(PERIOD).run_once().await.is_err());
    assert!(log.latest().await.is_none());

    // A new manager has no in-memory record of closing the batch. Its first
    // tick must checkpoint the existing SQLite log anyway.
    log.client.down.store(false, Ordering::SeqCst);
    log.manager(PERIOD).run_once().await.unwrap();
    log.assert_checkpoint(&[[1; 32]]).await;
}

#[tokio::test]
async fn witness_behind_the_gateway_gets_a_409_retry_with_a_proof_from_its_size() {
    let log = TestLog::new(3, 2).await;
    log.confirm_leaf([1; 32]).await;
    // w1 misses the first checkpoint, so it stays at size 0.
    log.client.reply("http://w1.local", Reply::Unavailable);
    log.manager(PERIOD).run_once().await.unwrap();
    let first = log.assert_checkpoint(&[[1; 32]]).await;
    assert_eq!(cosigner_names(&first.note), ["w2", "w3"]);

    log.client.reply("http://w1.local", Reply::Valid);
    log.confirm_leaf([2; 32]).await;
    log.manager(PERIOD).run_once().await.unwrap();
    // w1 answered `old 1` with 409 (size 0) and cosigned the retry from 0.
    let second = log.assert_checkpoint(&[[1; 32], [2; 32]]).await;
    assert_eq!(cosigner_names(&second.note), ["w1", "w2", "w3"]);
}

#[tokio::test]
async fn stale_checkpoint_is_refreshed_over_the_same_tree() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    // Cosign 200 s in the past (within the 300 s skew).
    log.client.time_offset.store(-200, Ordering::SeqCst);
    let manager = log
        .manager(PERIOD)
        .with_checkpoint_refresh(Duration::from_secs(100));
    manager.run_once().await.unwrap();
    let stale = log.assert_checkpoint(&[[1; 32]]).await;

    log.client.time_offset.store(0, Ordering::SeqCst);
    manager.run_once().await.unwrap();
    let refreshed = log.assert_checkpoint(&[[1; 32]]).await;
    assert!(refreshed.fresh_as_of > stale.fresh_as_of);
    assert_eq!(refreshed.root_hash, stale.root_hash);
    assert_ne!(refreshed.note, stale.note);

    // With refresh disabled nothing is re-requested.
    let calls = log.client.calls.load(Ordering::SeqCst);
    log.manager(PERIOD)
        .with_checkpoint_refresh(Duration::ZERO)
        .run_once()
        .await
        .unwrap();
    assert_eq!(log.client.calls.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn external_witness_cosignatures_are_attached_and_satisfy_a_client_policy() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    let manager = log
        .manager(PERIOD)
        .with_external_witnesses(vec![log.external.clone()]);
    manager.run_once().await.unwrap();

    let stored = log.assert_checkpoint(&[[1; 32]]).await;
    assert!(cosigner_names(&stored.note).contains(&log.external.vkey.name));
    let policy = WitnessPolicy {
        witnesses: vec![log.external.vkey.to_string()],
        threshold: 1,
    };
    let verified = log.verify(&stored.note, Some(&policy));
    assert!(verified
        .cosignatures
        .iter()
        .any(|c| c.name == log.external.vkey.name));
}

#[tokio::test]
async fn external_witness_failure_does_not_block_publication() {
    let log = TestLog::new(2, 2).await;
    log.confirm_leaf([1; 32]).await;
    log.client.reply(EXTERNAL_URL, Reply::Invalid);
    log.manager(PERIOD)
        .with_external_witnesses(vec![log.external.clone()])
        .run_once()
        .await
        .unwrap();

    let stored = log.assert_checkpoint(&[[1; 32]]).await;
    assert_eq!(cosigner_names(&stored.note), ["w1", "w2"]);
    let policy = WitnessPolicy {
        witnesses: vec![log.external.vkey.to_string()],
        threshold: 1,
    };
    assert!(verify_checkpoint_with_config(
        &stored.note,
        &log.config.verification_config().unwrap(),
        epoch_secs(),
        Some(&policy),
    )
    .is_err());
}

#[tokio::test]
async fn gateway_refuses_to_checkpoint_a_log_that_does_not_extend_its_published_checkpoint() {
    let path = std::env::temp_dir().join(format!(
        "witness-batch-fork-{}-{}.sqlite",
        std::process::id(),
        epoch_secs()
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let log = TestLog::with_database(1, 1, &url).await;
    log.confirm_leaf([1; 32]).await;
    log.manager(PERIOD).run_once().await.unwrap();
    log.assert_checkpoint(&[[1; 32]]).await;

    // Corrupt the published record behind the gateway's back: claim a
    // different root at size 1.
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE checkpoints SET root_hash = ?1 WHERE tree_size = 1")
        .bind(&[0xee_u8; 32][..])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    log.confirm_leaf([2; 32]).await;
    let calls = log.client.calls.load(Ordering::SeqCst);
    let error = log.manager(PERIOD).run_once().await.unwrap_err();
    assert!(
        format!("{error:#}").contains("does not extend"),
        "{error:#}"
    );
    assert_eq!(
        log.client.calls.load(Ordering::SeqCst),
        calls,
        "no witness is asked to cosign"
    );
    for suffix in ["", "-shm", "-wal"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
