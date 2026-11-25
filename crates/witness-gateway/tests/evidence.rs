use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    http::{header::CONTENT_TYPE, HeaderMap, StatusCode},
    routing::{get, post},
    Router,
};
use futures_util::StreamExt;
use sqlx::SqlitePool;
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use witness_core::{
    cosign, encode_public_key, generate_keypair, log_signature, receipt_leaf, sign_receipt,
    signed_checkpoint_note, AttestationBatch, Checkpoint, EvidencePackage, LogInfo, NetworkConfig,
    SignedAttestation, WitnessInfo, WitnessSignature, EVIDENCE_PACKAGE_FORMAT,
};
use witness_evidence::{
    record, sha256,
    testing::{TestPki, TestPkiOptions},
    EvidenceSources, Fetch, TrustPolicy,
};
use witness_gateway::{
    epoch::epoch_secs,
    evidence::{EvidenceBatcher, HttpFetch},
    server::GatewayServer,
    storage::{Storage, StoredCheckpoint},
};

const WITNESS: &str = "witness.example";
const HASH_1: [u8; 32] = [0xa1; 32];
const HASH_2: [u8; 32] = [0xb2; 32];

struct TestDb {
    directory: PathBuf,
    url: String,
    db: SqlitePool,
}

impl TestDb {
    async fn new() -> Self {
        let directory =
            std::env::temp_dir().join(format!("witness-evidence-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let url = format!("sqlite://{}?mode=rwc", directory.join("test.db").display());
        let storage = Storage::new(&url).await.unwrap();
        storage.migrate().await.unwrap();
        let db = SqlitePool::connect(&url).await.unwrap();
        Self { directory, url, db }
    }

    async fn storage(&self) -> Arc<Storage> {
        Arc::new(Storage::new(&self.url).await.unwrap())
    }

    async fn batch_state(&self, expected: &str, objects: i64) -> Option<String> {
        let states: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT state, last_error FROM evidence_batches")
                .fetch_all(&self.db)
                .await
                .unwrap();
        assert_eq!(states.len(), 1);
        assert_eq!(states[0].0, expected);
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM evidence_objects")
            .fetch_one(&self.db)
            .await
            .unwrap();
        assert_eq!(count, objects);
        states.into_iter().next().unwrap().1
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

struct Network {
    config: Arc<NetworkConfig>,
    witness_key: ed25519_dalek::SigningKey,
    log_key: ed25519_dalek::SigningKey,
}

impl Network {
    fn new() -> Self {
        let (witness_key, witness_public) = generate_keypair();
        let (log_key, log_public) = generate_keypair();
        let config = Arc::new(NetworkConfig {
            id: "evidence-network".into(),
            key_epoch: 1,
            log: LogInfo {
                origin: "gateway.example/log".into(),
                public_key: encode_public_key(&log_public),
            },
            witnesses: vec![WitnessInfo {
                id: WITNESS.into(),
                pubkey: encode_public_key(&witness_public),
                endpoint: "http://witness.example".into(),
                auth_token: None,
            }],
            threshold: 1,
            signature_scheme: Default::default(),
            time_policy: Default::default(),
        });
        Self {
            config,
            witness_key,
            log_key,
        }
    }

    async fn confirm(&self, storage: &Storage, hash: [u8; 32]) -> SignedAttestation {
        let now = epoch_secs();
        storage
            .reserve_job(&hash, &self.config.id, self.config.key_epoch, now)
            .await
            .unwrap();
        let claim = storage
            .claim_job(&self.config.id, now, 5)
            .await
            .unwrap()
            .unwrap();
        let signature = sign_receipt(&claim.attestation, now, &self.witness_key);
        let signed = SignedAttestation {
            attestation: claim.attestation,
            signatures: vec![WitnessSignature {
                witness_id: WITNESS.into(),
                signed_at: now,
                signature,
            }],
        };
        assert!(storage
            .complete_verified_job(&signed, &claim.lease_token, now)
            .await
            .unwrap());
        signed
    }

    async fn log(&self, storage: &Storage, receipt: &SignedAttestation) {
        let now = epoch_secs();
        let root_hash =
            witness_core::merkle::merkle_tree_hash(&[receipt_leaf(&receipt.attestation)]);
        let batch_id = storage
            .store_batch(
                &AttestationBatch {
                    id: 0,
                    network_id: self.config.id.clone(),
                    merkle_root: root_hash,
                    period_start: now - 1,
                    period_end: now,
                    attestation_count: 1,
                },
                &[receipt.attestation.hash],
            )
            .await
            .unwrap();
        let checkpoint = Checkpoint {
            origin: self.config.log.origin.clone(),
            tree_size: 1,
            root_hash,
        };
        let note = signed_checkpoint_note(
            &checkpoint,
            log_signature(&checkpoint, &self.log_key),
            vec![cosign(&checkpoint, WITNESS, now, &self.witness_key)],
        );
        assert!(storage
            .store_checkpoint(
                &self.config.id,
                &StoredCheckpoint {
                    tree_size: 1,
                    root_hash,
                    key_epoch: 1,
                    fresh_as_of: now,
                    note
                },
                batch_id,
            )
            .await
            .unwrap());
    }
}

struct TestGateway {
    address: String,
    client: reqwest::Client,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

impl TestGateway {
    async fn start(network: &Network, storage: Arc<Storage>, evidence: Option<bool>) -> Self {
        static METRICS: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let handle = METRICS.get_or_init(|| {
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .install_recorder()
                .unwrap()
        });
        let mut server = GatewayServer::new(
            network.config.clone(),
            storage,
            handle.clone(),
            None,
            None,
            vec![],
        );
        if let Some(enabled) = evidence {
            server = server.with_evidence(enabled);
        }
        let cancel = CancellationToken::new();
        let shutdown = cancel.clone();
        let handle = tokio::spawn(async move {
            server
                .run("127.0.0.1", port, None, None, shutdown)
                .await
                .unwrap();
        });
        let address = format!("http://127.0.0.1:{port}");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if client.get(format!("{address}/health")).send().await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        Self {
            address,
            client,
            cancel,
            handle,
        }
    }

    async fn get(&self, hash: [u8; 32]) -> reqwest::Response {
        self.client
            .get(format!(
                "{}/v1/evidence/{}",
                self.address,
                hex::encode(hash)
            ))
            .send()
            .await
            .unwrap()
    }

    async fn assert_incomplete(&self) {
        let response = self.get(HASH_1).await;
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"], "No evidence yet for this hash");
    }
}

impl Drop for TestGateway {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.handle.abort();
    }
}

struct TsaState {
    pki: TestPki,
    gen_time: u64,
    this_update: AtomicU64,
    unavailable: AtomicBool,
    requests: Mutex<Vec<Vec<u8>>>,
}

struct TestTsa {
    url: String,
    state: Arc<TsaState>,
    handle: JoinHandle<()>,
}

impl TestTsa {
    async fn new(gen_time: u64, omit_intermediate: bool) -> Self {
        let state = Arc::new(TsaState {
            pki: TestPki::new(TestPkiOptions {
                not_before: gen_time - 3600,
                intermediate: omit_intermediate,
                omit_intermediate,
                ..Default::default()
            })
            .unwrap(),
            gen_time,
            this_update: AtomicU64::new(gen_time),
            unavailable: AtomicBool::new(false),
            requests: Mutex::new(Vec::new()),
        });
        let app = Router::new()
            .route("/tsa", post(|State(state): State<Arc<TsaState>>, headers: HeaderMap, body: Bytes| async move {
                assert_eq!(headers[CONTENT_TYPE], "application/timestamp-query");
                state.requests.lock().unwrap().push(body.to_vec());
                if state.unavailable.load(Ordering::Relaxed) {
                    return (StatusCode::SERVICE_UNAVAILABLE, Vec::new());
                }
                (StatusCode::OK, state.pki.issue(&body, state.gen_time).unwrap())
            }))
            .route("/crl", get(|State(state): State<Arc<TsaState>>| async move {
                state.pki.crl(state.this_update.load(Ordering::Relaxed), epoch_secs() + 3600, &[]).unwrap()
            }))
            .route("/root-crl", get(|State(state): State<Arc<TsaState>>| async move {
                state.pki.root_crl(state.this_update.load(Ordering::Relaxed), epoch_secs() + 3600, &[]).unwrap()
            }))
            .with_state(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, state, handle }
    }

    fn policy(&self) -> TrustPolicy {
        TrustPolicy::from_pem_or_der(&[self.state.pki.root_der().to_vec()]).unwrap()
    }

    fn batcher(&self, storage: Arc<Storage>) -> EvidenceBatcher {
        let tsa_url = format!("{}/tsa", self.url);
        let sources = EvidenceSources {
            intermediates: self
                .state
                .pki
                .intermediate_der()
                .map(<[u8]>::to_vec)
                .into_iter()
                .collect(),
            crl_urls: vec![
                format!("{}/crl", self.url),
                format!("{}/root-crl", self.url),
            ],
        };
        let policy = self
            .policy()
            .with_intermediates(sources.intermediates.clone());
        let fetch = Arc::new(HttpFetch::new(&tsa_url, &sources.crl_urls).unwrap());
        EvidenceBatcher::new(storage, tsa_url, policy, sources, fetch, 5000).unwrap()
    }
}

impl Drop for TestTsa {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[tokio::test]
async fn one_batch_issues_two_verifiable_records_per_receipt_and_only_published_proofs() {
    let db = TestDb::new().await;
    let storage = db.storage().await;
    let network = Network::new();
    let logged = network.confirm(&storage, HASH_1).await;
    let unlogged = network.confirm(&storage, HASH_2).await;
    network.log(&storage, &logged).await;
    let gateway = TestGateway::start(&network, storage.clone(), Some(true)).await;
    gateway.assert_incomplete().await;
    // The configured intermediate is needed for issuance; only the root
    // should be needed to verify the exported record offline.
    let tsa = TestTsa::new(epoch_secs(), true).await;
    tsa.batcher(storage).tick().await.unwrap();
    assert_eq!(db.batch_state("complete", 4).await, None);
    assert_eq!(tsa.state.requests.lock().unwrap().len(), 1);
    let now = epoch_secs();
    for (receipt, has_proof) in [(logged, true), (unlogged, false)] {
        let hash = receipt.attestation.hash;
        let package: EvidencePackage = gateway
            .get(hash)
            .await
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let content = serde_json::to_vec(&receipt).unwrap();
        assert_eq!(package.format, EVIDENCE_PACKAGE_FORMAT);
        assert_eq!(package.document.sha256, hash);
        assert_eq!(package.receipt.content, content);
        assert_eq!(package.receipt.sha256, sha256(&content));
        assert_eq!(
            package.key_history.genesis,
            network.config.verification_config().unwrap()
        );
        for (der, digest) in [
            (&package.document.evidence_record, hash),
            (&package.receipt.evidence_record, sha256(&content)),
        ] {
            let verified = record::verify(der, &digest, &tsa.policy(), now).unwrap();
            assert_eq!(verified.timestamps[0].token.gen_time, tsa.state.gen_time);
            assert!(record::verify(der, &[42; 32], &tsa.policy(), now).is_err());
        }
        assert_eq!(package.proof_bundle.is_some(), has_proof);
        if let Some(bundle) = package.proof_bundle {
            assert_eq!(
                serde_json::to_vec(&bundle.signed_attestation).unwrap(),
                content
            );
            assert_eq!(bundle.log_inclusion.unwrap().leaf_index, 0);
        }
    }
}

#[tokio::test]
async fn restart_reuses_reserved_request_and_waits_for_revocation_without_retimestamping() {
    let db = TestDb::new().await;
    let network = Network::new();
    let tsa = TestTsa::new(epoch_secs(), false).await;
    tsa.state.unavailable.store(true, Ordering::Relaxed);
    tsa.state
        .this_update
        .store(tsa.state.gen_time - 1, Ordering::Relaxed);
    let storage = db.storage().await;
    network.confirm(&storage, HASH_1).await;
    tsa.batcher(storage).tick().await.unwrap();
    assert!(db.batch_state("reserved", 2).await.unwrap().contains("503"));
    let request: Vec<u8> = sqlx::query_scalar("SELECT request_der FROM evidence_batches")
        .fetch_one(&db.db)
        .await
        .unwrap();

    tsa.state.unavailable.store(false, Ordering::Relaxed);
    tsa.batcher(db.storage().await).tick().await.unwrap();
    assert!(db
        .batch_state("timestamped", 2)
        .await
        .unwrap()
        .contains("not complete yet"));
    assert_eq!(
        *tsa.state.requests.lock().unwrap(),
        [request.clone(), request]
    );
    let gateway = TestGateway::start(&network, db.storage().await, Some(true)).await;
    gateway.assert_incomplete().await;

    tsa.state
        .this_update
        .store(tsa.state.gen_time, Ordering::Relaxed);
    tsa.batcher(db.storage().await).tick().await.unwrap();
    assert_eq!(db.batch_state("complete", 2).await, None);
    assert_eq!(tsa.state.requests.lock().unwrap().len(), 2);
    assert_eq!(gateway.get(HASH_1).await.status(), reqwest::StatusCode::OK);
    // `attempts` counts failures in the current state; it starts over when
    // the batch advances.
    let attempts: i64 = sqlx::query_scalar("SELECT attempts FROM evidence_batches")
        .fetch_one(&db.db)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
}

async fn batch_rows(db: &TestDb) -> Vec<(String, i64, String)> {
    sqlx::query_as(
        "SELECT b.state, COUNT(o.attestation_hash), b.tsa_url
         FROM evidence_batches b JOIN evidence_objects o ON o.batch_id = b.id
         GROUP BY b.id ORDER BY b.id",
    )
    .fetch_all(&db.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn reserved_batch_moves_to_a_newly_configured_authority() {
    let db = TestDb::new().await;
    let network = Network::new();
    let old = TestTsa::new(epoch_secs(), false).await;
    old.state.unavailable.store(true, Ordering::Relaxed);
    let storage = db.storage().await;
    network.confirm(&storage, HASH_1).await;
    old.batcher(storage.clone()).tick().await.unwrap();
    let request: Vec<u8> = sqlx::query_scalar("SELECT request_der FROM evidence_batches")
        .fetch_one(&db.db)
        .await
        .unwrap();

    // The operator switches to another authority; the reserved batch is
    // timestamped there with the same request, not stranded.
    let new = TestTsa::new(epoch_secs(), false).await;
    new.batcher(storage).tick().await.unwrap();
    assert_eq!(*new.state.requests.lock().unwrap(), [request]);
    assert_eq!(
        batch_rows(&db).await,
        [("complete".into(), 2, format!("{}/tsa", new.url))]
    );
}

#[tokio::test]
async fn outage_backs_off_and_does_not_multiply_batches() {
    let db = TestDb::new().await;
    let network = Network::new();
    let tsa = TestTsa::new(epoch_secs(), false).await;
    tsa.state.unavailable.store(true, Ordering::Relaxed);
    let storage = db.storage().await;
    let batcher = tsa
        .batcher(storage.clone())
        .with_retry_base(std::time::Duration::from_secs(600));
    let requests = || tsa.state.requests.lock().unwrap().len();

    network.confirm(&storage, HASH_1).await;
    batcher.tick().await.unwrap();
    assert_eq!(requests(), 1);
    // A receipt confirmed during the outage waits; no second batch, and no
    // new request before the first retry is due.
    network.confirm(&storage, HASH_2).await;
    let start = epoch_secs();
    batcher.tick_at(start + 10).await.unwrap();
    assert_eq!(requests(), 1);
    assert_eq!(batch_rows(&db).await.len(), 1);
    batcher.tick_at(start + 601).await.unwrap();
    assert_eq!(requests(), 2);
    // The second failure doubles the wait.
    let failed_at = epoch_secs();
    batcher.tick_at(failed_at + 700).await.unwrap();
    assert_eq!(requests(), 2);

    tsa.state.unavailable.store(false, Ordering::Relaxed);
    batcher.tick_at(failed_at + 1_201).await.unwrap();
    // The first batch completes, and the waiting receipt joins one new batch.
    assert_eq!(requests(), 4);
    let rows = batch_rows(&db).await;
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .all(|(state, objects, _)| state == "complete" && *objects == 2));
    let stats = storage.evidence_stats().await.unwrap();
    assert_eq!(
        (
            stats.reserved,
            stats.timestamped,
            stats.complete,
            stats.receipts_waiting
        ),
        (0, 0, 2, 0)
    );
    assert!(stats.oldest_unfinished_created_at.is_none());
    assert!(stats.last_complete_at.is_some());
}

#[tokio::test]
async fn evidence_stats_count_unfinished_batches_and_waiting_receipts() {
    let db = TestDb::new().await;
    let network = Network::new();
    let tsa = TestTsa::new(epoch_secs(), false).await;
    tsa.state.unavailable.store(true, Ordering::Relaxed);
    let storage = db.storage().await;
    assert_eq!(storage.evidence_stats().await.unwrap(), Default::default());
    network.confirm(&storage, HASH_1).await;
    network.confirm(&storage, HASH_2).await;
    tsa.batcher(storage.clone()).tick().await.unwrap();
    let stats = storage.evidence_stats().await.unwrap();
    assert_eq!(
        (
            stats.reserved,
            stats.timestamped,
            stats.complete,
            stats.receipts_waiting
        ),
        (1, 0, 0, 2)
    );
    assert!(stats.oldest_unfinished_created_at.is_some());
    assert!(stats.last_complete_at.is_none());
}

#[tokio::test]
async fn token_outside_clock_window_is_not_accepted() {
    let db = TestDb::new().await;
    let storage = db.storage().await;
    let network = Network::new();
    network.confirm(&storage, HASH_1).await;
    let tsa = TestTsa::new(epoch_secs() - 600, false).await;
    tsa.batcher(storage.clone()).tick().await.unwrap();
    assert!(db
        .batch_state("reserved", 2)
        .await
        .unwrap()
        .contains("genTime differs"));
    let gateway = TestGateway::start(&network, storage, Some(true)).await;
    gateway.assert_incomplete().await;
}

#[tokio::test]
async fn disabled_gateway_does_not_read_evidence_tables() {
    let db = TestDb::new().await;
    let storage = db.storage().await;
    let network = Network::new();
    network.confirm(&storage, HASH_1).await;
    // The default (no TSA) endpoint should succeed at returning a 404 even
    // without the evidence table that an enabled request would need.
    sqlx::query("DROP TABLE evidence_objects")
        .execute(&db.db)
        .await
        .unwrap();
    let gateway = TestGateway::start(&network, storage, None).await;
    gateway.assert_incomplete().await;
}

#[tokio::test]
async fn fetch_rejects_redirects_unconfigured_urls_and_oversized_replies() {
    let app = Router::new()
        .route(
            "/tsa",
            post(|| async {
                // No content length: enforce the cap while reading, too.
                let stream = futures_util::stream::repeat_with(|| {
                    Ok::<_, std::io::Error>(Bytes::from(vec![0; 512 * 1024]))
                })
                .take(3);
                axum::body::Body::from_stream(stream)
            }),
        )
        .route(
            "/crl",
            get(|| async { axum::response::Redirect::temporary("/never") }),
        )
        .route(
            "/too-big-crl",
            get(|| async { vec![0; 10 * 1024 * 1024 + 1] }),
        )
        .route("/never", get(|| async { StatusCode::IM_A_TEAPOT }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let tsa_url = format!("{url}/tsa");
    let crl = format!("{url}/crl");
    let too_big_crl = format!("{url}/too-big-crl");
    let fetch = HttpFetch::new(&tsa_url, &[crl.clone(), too_big_crl.clone()]).unwrap();
    assert!(fetch
        .get(&crl)
        .await
        .unwrap_err()
        .to_string()
        .contains("307"));
    assert!(fetch
        .get(&too_big_crl)
        .await
        .unwrap_err()
        .to_string()
        .contains("response exceeds"));
    assert!(fetch
        .post_timestamp_query(&tsa_url, b"")
        .await
        .unwrap_err()
        .to_string()
        .contains("response exceeds"));
    assert!(fetch
        .get(&format!("{url}/never"))
        .await
        .unwrap_err()
        .to_string()
        .contains("not configured"));
    handle.abort();
}
