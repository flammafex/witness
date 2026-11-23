use anyhow::{Context, Result};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use witness_core::{
    Attestation, AttestationEvent, NetworkConfig, SignedAttestation, WitnessSignature,
};

use crate::epoch::epoch_secs;
pub use crate::job_policy::AttestationJobPolicy;
use crate::storage::{JobClaim, Storage};
use crate::traits::WitnessClientTrait;

const DEFAULT_LEASE_SECS: u64 = 30;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IDLE_INTERVAL: Duration = Duration::from_secs(1);

pub trait JobClock: Send + Sync {
    fn now(&self) -> u64;
}

#[derive(Default)]
pub struct SystemJobClock;

impl JobClock for SystemJobClock {
    fn now(&self) -> u64 {
        epoch_secs()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Idle,
    Confirmed,
    RetryScheduled,
    Failed,
    LeaseLost,
}

/// Leased attestation worker. Witness networking is performed only after
/// `claim_job` has committed, and finalization uses a fresh clock reading.
pub struct AttestationWorker {
    config: Arc<NetworkConfig>,
    storage: Arc<Storage>,
    witness_client: Arc<dyn WitnessClientTrait>,
    clock: Arc<dyn JobClock>,
    lease_secs: u64,
    request_timeout: Duration,
    event_tx: Option<broadcast::Sender<AttestationEvent>>,
}

impl AttestationWorker {
    pub fn new(
        config: Arc<NetworkConfig>,
        storage: Arc<Storage>,
        witness_client: Arc<dyn WitnessClientTrait>,
    ) -> Self {
        Self {
            config,
            storage,
            witness_client,
            clock: Arc::new(SystemJobClock),
            lease_secs: DEFAULT_LEASE_SECS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            event_tx: None,
        }
    }

    /// Emit a broadcast event once a job is actually confirmed (signed and
    /// servable via `GET /v1/attestations/{hash}`). Without a sender the
    /// worker behaves exactly as before.
    pub fn with_event_tx(mut self, event_tx: broadcast::Sender<AttestationEvent>) -> Self {
        self.event_tx = Some(event_tx);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn JobClock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_lease_secs(mut self, lease_secs: u64) -> Self {
        self.lease_secs = lease_secs;
        self
    }

    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    pub async fn run_once(&self) -> Result<RunOutcome> {
        let now = self.clock.now();
        let Some(claim) = self
            .storage
            .claim_job(&self.config.id, now, self.lease_secs)
            .await?
        else {
            return Ok(RunOutcome::Idle);
        };

        if let Err(error) = self.validate_claim(&claim) {
            let failed = self
                .storage
                .fail_job(
                    &claim.attestation.hash,
                    &claim.lease_token,
                    self.clock.now(),
                    &format!("configuration invariant: {error}"),
                )
                .await?;
            return Ok(if failed {
                RunOutcome::Failed
            } else {
                RunOutcome::LeaseLost
            });
        }

        match self.collect_verified_result(&claim.attestation).await {
            Ok(signed) => {
                let verification_config = self
                    .config
                    .verification_config()
                    .context("invalid verification configuration")?;
                let verification =
                    witness_core::verify_signed_attestation(&signed, &verification_config)
                        .context("final threshold verification failed");
                if let Err(error) = verification {
                    return self.reschedule_claim(&claim, &error.to_string()).await;
                }

                let completed = self
                    .storage
                    .complete_verified_job(&signed, &claim.lease_token, self.clock.now())
                    .await?;
                if completed {
                    crate::metrics::record_attestation();
                    // Confirmation is the only broadcast point: the job is now
                    // signed, persisted, and servable via GET.
                    if let Some(event_tx) = &self.event_tx {
                        let _ = event_tx.send(crate::server::confirmed_event(
                            signed.attestation.hash,
                            signed.attestation.timestamp,
                        ));
                    }
                    Ok(RunOutcome::Confirmed)
                } else {
                    Ok(RunOutcome::LeaseLost)
                }
            }
            Err(error) => self.reschedule_claim(&claim, &error.to_string()).await,
        }
    }

    async fn reschedule_claim(&self, claim: &JobClaim, error: &str) -> Result<RunOutcome> {
        let rescheduled = self
            .storage
            .reschedule_job(
                &claim.attestation.hash,
                &claim.lease_token,
                self.clock.now(),
                &format!("transient quorum failure: {error}"),
            )
            .await?;
        Ok(if rescheduled {
            RunOutcome::RetryScheduled
        } else {
            RunOutcome::LeaseLost
        })
    }

    fn validate_claim(&self, claim: &JobClaim) -> Result<()> {
        self.config
            .validate()
            .context("invalid network configuration")?;
        if claim.attestation.network_id != self.config.id {
            anyhow::bail!("persisted tuple belongs to a different network");
        }
        if claim.attestation.key_epoch != self.config.key_epoch {
            anyhow::bail!("persisted tuple belongs to a different key epoch");
        }
        self.attempt_deadline()?;

        let mut witness_ids = HashSet::new();
        let mut witness_keys: HashSet<Vec<u8>> = HashSet::new();
        for witness in &self.config.witnesses {
            if !witness_ids.insert(&witness.id) {
                anyhow::bail!("duplicate witness identifier");
            }
            if witness.auth_token.as_deref().unwrap_or_default().is_empty() {
                anyhow::bail!("missing witness authentication token");
            }
            let canonical_key = witness_core::decode_public_key(&witness.pubkey)
                .context("invalid Ed25519 witness public key")?
                .to_bytes()
                .to_vec();
            if !witness_keys.insert(canonical_key) {
                anyhow::bail!("duplicate canonical witness public key");
            }
        }
        Ok(())
    }

    fn attempt_deadline(&self) -> Result<Duration> {
        let lease = Duration::from_secs(self.lease_secs);
        let below_lease = lease
            .checked_sub(Duration::from_millis(1))
            .filter(|deadline| !deadline.is_zero())
            .ok_or_else(|| anyhow::anyhow!("lease must exceed one millisecond"))?;
        if self.request_timeout.is_zero() {
            anyhow::bail!("attempt deadline must be nonzero");
        }
        Ok(self.request_timeout.min(below_lease))
    }

    async fn collect_verified_result(
        &self,
        attestation: &Attestation,
    ) -> Result<SignedAttestation> {
        let mut witnesses = self.config.witnesses.clone();
        witnesses.sort_by(|left, right| left.id.cmp(&right.id));
        let mut responses = Vec::with_capacity(self.config.threshold);
        let mut accepted_ids = HashSet::new();
        let mut requests = tokio::task::JoinSet::new();

        for witness in witnesses {
            let client = self.witness_client.clone();
            let request_attestation = attestation.clone();
            requests.spawn(async move {
                let response = client
                    .request_signature(&witness, &request_attestation)
                    .await;
                (witness, response)
            });
        }

        let collection = tokio::time::timeout(self.attempt_deadline()?, async {
            while let Some(result) = requests.join_next().await {
                let Ok((witness, response)) = result else {
                    continue;
                };
                let response = match response {
                    Ok(response) => response,
                    Err(error) => {
                        tracing::warn!(witness = %witness.id, "Witness request failed: {error}");
                        continue;
                    }
                };

                if response.witness_id != witness.id || accepted_ids.contains(&response.witness_id) {
                    tracing::warn!(witness = %witness.id, "Rejected mismatched or duplicate witness response");
                    continue;
                }
                if response.signed_at.abs_diff(attestation.timestamp) > self.config.time_policy.max_skew_secs {
                    tracing::warn!(witness = %witness.id, "Rejected receipt signature outside allowed time skew");
                    continue;
                }

                let signature = WitnessSignature {
                    witness_id: response.witness_id,
                    signed_at: response.signed_at,
                    signature: response.signature,
                };
                let verified = witness_core::decode_public_key(&witness.pubkey).and_then(|key| {
                    witness_core::verify_receipt_signature(attestation, &signature, &key)
                });
                if let Err(error) = verified {
                    tracing::warn!(witness = %witness.id, "Rejected invalid receipt signature: {error}");
                    continue;
                }

                accepted_ids.insert(signature.witness_id.clone());
                crate::metrics::record_signatures(&signature.witness_id);
                responses.push(signature);
                if responses.len() == self.config.threshold {
                    break;
                }
            }
        })
        .await;
        requests.abort_all();
        if collection.is_err() {
            tracing::warn!("Witness collection reached its total attempt deadline");
        }

        if responses.len() < self.config.threshold {
            anyhow::bail!(
                "only {} valid unique signatures; {} required",
                responses.len(),
                self.config.threshold
            );
        }

        responses.sort_by(|left, right| left.witness_id.cmp(&right.witness_id));
        Ok(SignedAttestation {
            attestation: attestation.clone(),
            signatures: responses,
        })
    }
}

pub struct Reconciler {
    worker: AttestationWorker,
    cancel: CancellationToken,
    idle_interval: Duration,
}

impl Reconciler {
    pub fn new(worker: AttestationWorker, cancel: CancellationToken) -> Self {
        Self {
            worker,
            cancel,
            idle_interval: DEFAULT_IDLE_INTERVAL,
        }
    }

    #[cfg(test)]
    fn with_interval(mut self, idle_interval: Duration) -> Self {
        self.idle_interval = idle_interval;
        self
    }

    pub async fn run(self) {
        loop {
            let outcome = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => break,
                outcome = self.worker.run_once() => outcome,
            };

            match outcome {
                Ok(RunOutcome::Idle) => {
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => break,
                        _ = tokio::time::sleep(self.idle_interval) => {}
                    }
                }
                Ok(outcome) => tracing::debug!(?outcome, "Attestation worker pass completed"),
                Err(error) => {
                    tracing::warn!("Attestation worker pass failed: {error}");
                    tokio::select! {
                        biased;
                        _ = self.cancel.cancelled() => break,
                        _ = tokio::time::sleep(self.idle_interval) => {}
                    }
                }
            }
        }
        tracing::info!("Attestation worker shutting down gracefully");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::CheckpointError;
    use async_trait::async_trait;
    use ed25519_dalek::SigningKey;
    use std::collections::{HashMap, VecDeque};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use tokio::sync::Mutex;
    use witness_core::{
        encode_public_key, generate_keypair, sign_receipt, LogInfo, SignResponse, SignatureScheme,
        WitnessInfo,
    };

    struct ManualClock(AtomicU64);

    impl ManualClock {
        fn new(now: u64) -> Self {
            Self(AtomicU64::new(now))
        }

        fn set(&self, now: u64) {
            self.0.store(now, Ordering::SeqCst);
        }
    }

    impl JobClock for ManualClock {
        fn now(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn file_test_db(label: &str) -> (String, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "witness-worker-{label}-{}-{}.sqlite",
            std::process::id(),
            rand::random::<u64>()
        ));
        (format!("sqlite://{}", path.display()), path)
    }

    fn remove_test_db(path: &PathBuf) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    }

    #[derive(Clone)]
    enum Action {
        Valid(Arc<SigningKey>),
        OutsideSkew(Arc<SigningKey>),
        Invalid,
        Mismatched(Arc<SigningKey>),
        Error,
        Hang,
    }

    struct MockWitnessClient {
        actions: Mutex<HashMap<String, VecDeque<Action>>>,
        signing_bytes: Mutex<Vec<Vec<u8>>>,
        cancelled_requests: Arc<AtomicUsize>,
    }

    struct CancellationGuard(Arc<AtomicUsize>);

    impl Drop for CancellationGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl WitnessClientTrait for MockWitnessClient {
        async fn request_signature(
            &self,
            witness: &WitnessInfo,
            attestation: &Attestation,
        ) -> Result<SignResponse> {
            self.signing_bytes.lock().await.push(attestation.to_bytes());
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
                    signed_at: attestation.timestamp,
                    signature: sign_receipt(attestation, attestation.timestamp, &key),
                }),
                Action::OutsideSkew(key) => {
                    let signed_at = attestation.timestamp
                        + witness_core::TimePolicy::default().max_skew_secs
                        + 1;
                    Ok(SignResponse {
                        witness_id: witness.id.clone(),
                        signed_at,
                        signature: sign_receipt(attestation, signed_at, &key),
                    })
                }
                Action::Invalid => Ok(SignResponse {
                    witness_id: witness.id.clone(),
                    signed_at: attestation.timestamp,
                    signature: vec![0; 64],
                }),
                Action::Mismatched(key) => Ok(SignResponse {
                    witness_id: format!("{}-other", witness.id),
                    signed_at: attestation.timestamp,
                    signature: sign_receipt(attestation, attestation.timestamp, &key),
                }),
                Action::Error => anyhow::bail!("mock witness unavailable"),
                Action::Hang => {
                    let _guard = CancellationGuard(self.cancelled_requests.clone());
                    std::future::pending::<Result<SignResponse>>().await
                }
            }
        }

        async fn add_checkpoint(
            &self,
            _submission_prefix: &str,
            _body: &str,
        ) -> Result<String, CheckpointError> {
            Err(anyhow::anyhow!("unexpected checkpoint request").into())
        }
    }

    async fn setup_worker(
        action_sets: Vec<Vec<Action>>,
        threshold: usize,
    ) -> (
        Arc<Storage>,
        Arc<ManualClock>,
        Arc<MockWitnessClient>,
        Arc<NetworkConfig>,
    ) {
        let storage = Arc::new(Storage::new("sqlite::memory:").await.unwrap());
        storage.migrate().await.unwrap();
        let mut witnesses = Vec::new();
        let mut actions = HashMap::new();
        for (index, witness_actions) in action_sets.into_iter().enumerate() {
            let id = format!("w{}", index + 1);
            let public_key = witness_actions
                .iter()
                .find_map(|action| match action {
                    Action::Valid(key) | Action::Mismatched(key) | Action::OutsideSkew(key) => {
                        Some(key.verifying_key())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| generate_keypair().1);
            witnesses.push(WitnessInfo {
                id: id.clone(),
                pubkey: encode_public_key(&public_key),
                endpoint: format!("http://{id}"),
                auth_token: Some("token".to_string()),
            });
            actions.insert(id, witness_actions.into());
        }
        let config = Arc::new(NetworkConfig {
            id: "network".to_string(),
            key_epoch: 1,
            log: LogInfo {
                origin: "example.org/log".into(),
                public_key: encode_public_key(&generate_keypair().1),
            },
            witnesses,
            threshold,
            signature_scheme: SignatureScheme::Ed25519,
            time_policy: Default::default(),
        });
        let clock = Arc::new(ManualClock::new(100));
        let client = Arc::new(MockWitnessClient {
            actions: Mutex::new(actions),
            signing_bytes: Mutex::new(Vec::new()),
            cancelled_requests: Arc::new(AtomicUsize::new(0)),
        });
        (storage, clock, client, config)
    }

    #[tokio::test]
    async fn invalid_responses_retry_then_valid_quorum_confirms_same_tuple() {
        let (key2, _) = generate_keypair();
        let (key3, _) = generate_keypair();
        let (storage, clock, client, config) = setup_worker(
            vec![
                vec![Action::Invalid, Action::Invalid],
                vec![
                    Action::Valid(Arc::new(key2.clone())),
                    Action::Valid(Arc::new(key2)),
                ],
                vec![Action::Error, Action::Valid(Arc::new(key3))],
            ],
            2,
        )
        .await;
        let hash = [1u8; 32];
        let reserved = storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let worker = AttestationWorker::new(config, storage.clone(), client.clone())
            .with_clock(clock.clone())
            .with_lease_secs(30)
            .with_request_timeout(Duration::from_millis(50));

        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::RetryScheduled);
        assert!(storage
            .get_job(&hash)
            .await
            .unwrap()
            .unwrap()
            .signed_attestation
            .is_none());
        clock.set(102);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
        let confirmed = storage.get_job(&hash).await.unwrap().unwrap();
        let signed = confirmed.signed_attestation.unwrap();
        let signatures = signed.signatures;
        assert_eq!(
            signatures
                .iter()
                .map(|signature| signature.witness_id.as_str())
                .collect::<Vec<_>>(),
            vec!["w2", "w3"]
        );
        assert_eq!(confirmed.attestation, reserved.job.attestation);

        let bytes = client.signing_bytes.lock().await;
        let canonical_bytes = bytes.first().unwrap();
        assert!(bytes.iter().all(|bytes| bytes == canonical_bytes));
    }

    #[tokio::test]
    async fn authentic_signature_outside_skew_does_not_count_toward_receipt_quorum() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let key2 = Arc::new(key2);
        let (storage, clock, client, config) = setup_worker(
            vec![
                vec![
                    Action::Valid(Arc::new(key1.clone())),
                    Action::Valid(Arc::new(key1)),
                ],
                vec![Action::OutsideSkew(key2.clone()), Action::Valid(key2)],
            ],
            2,
        )
        .await;
        let hash = [11; 32];
        storage
            .reserve_job(&hash, &config.id, config.key_epoch, clock.now())
            .await
            .unwrap();
        let worker =
            AttestationWorker::new(config, storage.clone(), client).with_clock(clock.clone());

        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::RetryScheduled);
        assert!(storage.get_attestation(&hash).await.unwrap().is_none());
        clock.set(102);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
        let receipt = storage.get_attestation(&hash).await.unwrap().unwrap();
        assert!(receipt.signatures.iter().all(|sig| sig.signed_at == 100));
    }

    #[tokio::test]
    async fn pending_job_is_recovered_by_a_new_worker_instance() {
        let (key, _) = generate_keypair();
        let key = Arc::new(key);
        let (storage, clock, first_client, config) =
            setup_worker(vec![vec![Action::Error]], 1).await;
        let mut config = config;
        Arc::make_mut(&mut config).witnesses[0].pubkey = encode_public_key(&key.verifying_key());
        let hash = [2u8; 32];
        storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let first = AttestationWorker::new(config.clone(), storage.clone(), first_client)
            .with_clock(clock.clone());
        assert_eq!(first.run_once().await.unwrap(), RunOutcome::RetryScheduled);
        drop(first);

        clock.set(102);
        let second_client = Arc::new(MockWitnessClient {
            actions: Mutex::new(HashMap::from([(
                "w1".to_string(),
                VecDeque::from([Action::Valid(key)]),
            )])),
            signing_bytes: Mutex::new(Vec::new()),
            cancelled_requests: Arc::new(AtomicUsize::new(0)),
        });
        let second =
            AttestationWorker::new(config, storage.clone(), second_client).with_clock(clock);
        assert_eq!(second.run_once().await.unwrap(), RunOutcome::Confirmed);
        assert!(storage
            .get_job(&hash)
            .await
            .unwrap()
            .unwrap()
            .signed_attestation
            .is_some());
    }

    #[tokio::test]
    async fn file_database_recovers_after_close_and_reopen() {
        let (url, path) = file_test_db("reopen");
        let (key, _) = generate_keypair();
        let key = Arc::new(key);
        let (_, clock, first_client, mut config) = setup_worker(vec![vec![Action::Error]], 1).await;
        Arc::make_mut(&mut config).witnesses[0].pubkey = encode_public_key(&key.verifying_key());
        let hash = [9u8; 32];

        {
            let storage = Arc::new(Storage::new(&url).await.unwrap());
            storage.migrate().await.unwrap();
            storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
            let worker = AttestationWorker::new(config.clone(), storage, first_client)
                .with_clock(clock.clone());
            assert_eq!(worker.run_once().await.unwrap(), RunOutcome::RetryScheduled);
        }

        clock.set(102);
        let storage = Arc::new(Storage::new(&url).await.unwrap());
        storage.migrate().await.unwrap();
        let second_client = Arc::new(MockWitnessClient {
            actions: Mutex::new(HashMap::from([(
                "w1".to_string(),
                VecDeque::from([Action::Valid(key)]),
            )])),
            signing_bytes: Mutex::new(Vec::new()),
            cancelled_requests: Arc::new(AtomicUsize::new(0)),
        });
        let worker =
            AttestationWorker::new(config, storage.clone(), second_client).with_clock(clock);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
        assert!(storage
            .get_job(&hash)
            .await
            .unwrap()
            .unwrap()
            .signed_attestation
            .is_some());
        drop(worker);
        drop(storage);
        remove_test_db(&path);
    }

    #[tokio::test]
    async fn cancelling_hanging_attempt_allows_expiry_reclaim_of_same_tuple() {
        let (key, _) = generate_keypair();
        let key = Arc::new(key);
        let (storage, clock, hanging_client, mut config) =
            setup_worker(vec![vec![Action::Hang]], 1).await;
        Arc::make_mut(&mut config).witnesses[0].pubkey = encode_public_key(&key.verifying_key());
        let hash = [10u8; 32];
        let reserved = storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let worker =
            AttestationWorker::new(config.clone(), storage.clone(), hanging_client.clone())
                .with_clock(clock.clone())
                .with_lease_secs(2)
                .with_request_timeout(Duration::from_millis(1_500));
        let handle = tokio::spawn(async move { worker.run_once().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        handle.abort();
        assert!(handle.await.unwrap_err().is_cancelled());
        tokio::task::yield_now().await;
        assert!(hanging_client.cancelled_requests.load(Ordering::SeqCst) > 0);

        clock.set(102);
        let valid_client = Arc::new(MockWitnessClient {
            actions: Mutex::new(HashMap::from([(
                "w1".to_string(),
                VecDeque::from([Action::Valid(key)]),
            )])),
            signing_bytes: Mutex::new(Vec::new()),
            cancelled_requests: Arc::new(AtomicUsize::new(0)),
        });
        let worker = AttestationWorker::new(config, storage.clone(), valid_client)
            .with_clock(clock)
            .with_lease_secs(2);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
        let confirmed = storage.get_job(&hash).await.unwrap().unwrap();
        assert_eq!(confirmed.attestation, reserved.job.attestation);
    }

    #[tokio::test]
    async fn configuration_invariant_is_terminal() {
        let (storage, clock, client, mut config) = setup_worker(vec![vec![Action::Error]], 1).await;
        Arc::make_mut(&mut config).witnesses[0].pubkey = "not-a-public-key".to_string();
        let hash = [3u8; 32];
        storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let worker = AttestationWorker::new(config, storage.clone(), client).with_clock(clock);

        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Failed);
        let job = storage.get_job(&hash).await.unwrap().unwrap();
        assert_eq!(
            job.status,
            witness_core::types::AttestationJobStatus::Failed
        );
        assert!(job.signed_attestation.is_none());
    }

    #[tokio::test]
    async fn many_hanging_witnesses_are_cancelled_after_valid_threshold() {
        let (key1, _) = generate_keypair();
        let (key2, _) = generate_keypair();
        let mut actions = vec![
            vec![Action::Valid(Arc::new(key1))],
            vec![Action::Valid(Arc::new(key2))],
        ];
        actions.push(vec![Action::Hang]);
        let (storage, clock, client, config) = setup_worker(actions, 2).await;
        storage
            .reserve_job(&[4u8; 32], "network", 1, 100)
            .await
            .unwrap();
        let worker = AttestationWorker::new(config, storage, client.clone())
            .with_clock(clock)
            .with_lease_secs(2)
            .with_request_timeout(Duration::from_millis(500));

        let started = tokio::time::Instant::now();
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);
        assert!(started.elapsed() < Duration::from_millis(400));
        tokio::task::yield_now().await;
        assert!(client.cancelled_requests.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test]
    async fn canonical_key_dedup_accepts_uppercase_but_rejects_same_key_twice() {
        let (key, public_key) = generate_keypair();
        let (storage, clock, client, mut config) =
            setup_worker(vec![vec![Action::Valid(Arc::new(key.clone()))]], 1).await;
        Arc::make_mut(&mut config).witnesses[0].pubkey =
            encode_public_key(&public_key).to_ascii_uppercase();
        storage
            .reserve_job(&[5u8; 32], "network", 1, 100)
            .await
            .unwrap();
        let worker = AttestationWorker::new(config, storage, client).with_clock(clock);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Confirmed);

        let (storage, clock, client, mut config) = setup_worker(
            vec![
                vec![Action::Valid(Arc::new(key.clone()))],
                vec![Action::Valid(Arc::new(key))],
            ],
            2,
        )
        .await;
        Arc::make_mut(&mut config).witnesses[0].pubkey = encode_public_key(&public_key);
        Arc::make_mut(&mut config).witnesses[1].pubkey =
            encode_public_key(&public_key).to_ascii_uppercase();
        let hash = [6u8; 32];
        storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let worker = AttestationWorker::new(config, storage.clone(), client).with_clock(clock);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::Failed);
        assert_eq!(
            storage.get_job(&hash).await.unwrap().unwrap().status,
            witness_core::types::AttestationJobStatus::Failed
        );
    }

    #[tokio::test]
    async fn mismatched_returned_witness_id_is_rejected() {
        let (key, _) = generate_keypair();
        let (storage, clock, client, config) =
            setup_worker(vec![vec![Action::Mismatched(Arc::new(key))]], 1).await;
        let hash = [7u8; 32];
        storage.reserve_job(&hash, "network", 1, 100).await.unwrap();
        let worker = AttestationWorker::new(config, storage.clone(), client).with_clock(clock);
        assert_eq!(worker.run_once().await.unwrap(), RunOutcome::RetryScheduled);
        assert!(storage
            .get_job(&hash)
            .await
            .unwrap()
            .unwrap()
            .signed_attestation
            .is_none());
    }

    #[tokio::test]
    async fn reconciler_stops_during_worker_wait() {
        let (key, _) = generate_keypair();
        let (storage, clock, client, mut config) =
            setup_worker(vec![vec![Action::Valid(Arc::new(key.clone()))]], 1).await;
        Arc::make_mut(&mut config).witnesses[0].pubkey = encode_public_key(&key.verifying_key());
        let worker = AttestationWorker::new(config, storage, client).with_clock(clock);
        let cancel = CancellationToken::new();
        let handle = tokio::spawn(
            Reconciler::new(worker, cancel.clone())
                .with_interval(Duration::from_secs(60))
                .run(),
        );
        tokio::task::yield_now().await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .unwrap()
            .unwrap();
    }
}
