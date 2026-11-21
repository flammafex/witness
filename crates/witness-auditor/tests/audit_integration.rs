use axum::{extract::State, routing::get, Json, Router};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::sync::Arc;
use tokio::sync::Mutex;

use witness_core::log::LogConsistencyProof;
use witness_core::{
    key_set_digest,
    merkle::{consistency_path, merkle_tree_hash},
    sign_checkpoint, sign_key_transition, KeyHistory, KeySet, KeyTransition, KeyTransitionBody,
    NetworkConfig, NetworkVerificationConfig, SignatureScheme, SignedTreeHead, TransitionReason,
    TreeHead, WitnessInfo, WitnessSignature,
};

use witness_auditor::audit::{Auditor, TickResult};
use witness_auditor::storage::Storage;

fn test_network() -> (NetworkConfig, SigningKey) {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pubkey = hex::encode(signing_key.verifying_key().as_bytes());
    let cfg = NetworkConfig {
        id: "test-net".to_string(),
        key_epoch: 1,
        witnesses: vec![WitnessInfo {
            id: "w1".to_string(),
            pubkey,
            endpoint: "http://localhost:3001".to_string(),
            auth_token: None,
        }],
        threshold: 1,
        signature_scheme: SignatureScheme::Ed25519,
        time_policy: Default::default(),
    };
    (cfg, signing_key)
}

fn pinned_config(network: &NetworkConfig) -> NetworkVerificationConfig {
    network.verification_config().unwrap()
}

fn make_head(network: &NetworkConfig, leaves: &[[u8; 32]], timestamp: u64) -> TreeHead {
    TreeHead {
        network_id: network.id.clone(),
        key_epoch: network.key_epoch,
        tree_size: leaves.len() as u64,
        timestamp,
        root_hash: merkle_tree_hash(leaves),
    }
}

fn sign_sth(network: &NetworkConfig, key: &SigningKey, head: TreeHead) -> SignedTreeHead {
    SignedTreeHead {
        signatures: vec![WitnessSignature {
            witness_id: network.witnesses[0].id.clone(),
            signed_at: head.timestamp,
            signature: sign_checkpoint(&head, head.timestamp, key),
        }],
        tree_head: head,
    }
}

#[derive(Clone)]
struct ServerState {
    network: NetworkConfig,
    latest_sth: Arc<Mutex<SignedTreeHead>>,
    consistency_proof: Arc<Mutex<Option<LogConsistencyProof>>>,
}

async fn start_server(state: ServerState) -> String {
    let history = KeyHistory::single(pinned_config(&state.network));
    start_server_with_history(state, history).await
}

async fn start_server_with_history(state: ServerState, history: KeyHistory) -> String {
    let router = Router::new()
        .route("/v1/network", get(network_handler))
        .route("/v1/key-history", get(move || async move { Json(history) }))
        .route("/v1/log/sth", get(sth_handler))
        .route("/v1/log/consistency", get(consistency_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service())
            .await
            .unwrap();
    });
    format!("http://{}", addr)
}

async fn network_handler(State(state): State<ServerState>) -> Json<NetworkConfig> {
    Json(state.network.clone())
}

async fn sth_handler(State(state): State<ServerState>) -> Json<SignedTreeHead> {
    let sth = state.latest_sth.lock().await.clone();
    Json(sth)
}

#[derive(serde::Deserialize)]
struct ConsistencyQuery {
    #[serde(rename = "first")]
    _first: u64,
    #[serde(rename = "second")]
    _second: u64,
}

async fn consistency_handler(
    State(state): State<ServerState>,
    axum::extract::Query(_q): axum::extract::Query<ConsistencyQuery>,
) -> Json<LogConsistencyProof> {
    let proof = state.consistency_proof.lock().await.clone().unwrap();
    Json(proof)
}

async fn in_mem_storage() -> Storage {
    let storage = Storage::new(":memory:").await.unwrap();
    storage.migrate().await.unwrap();
    storage
}

#[tokio::test]
async fn test_first_sth_accepted() {
    let (network, key) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let head = make_head(&network, &leaves, 1000);
    let sth = sign_sth(&network, &key, head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(sth.clone())),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage, pinned_config(&network));

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::NewSth(_)), "expected NewSth");
}

#[tokio::test]
async fn malicious_network_endpoint_cannot_change_pinned_verdict() {
    let (network, key) = test_network();
    let (malicious_network, _) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let sth = sign_sth(&network, &key, make_head(&network, &leaves, 1000));

    let state = ServerState {
        network: malicious_network,
        latest_sth: Arc::new(Mutex::new(sth)),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server_with_history(state, KeyHistory::single(pinned_config(&network))).await;
    let auditor = Auditor::new(&url, in_mem_storage().await, pinned_config(&network));

    assert!(matches!(
        auditor.tick().await.unwrap(),
        TickResult::NewSth(_)
    ));
}

#[tokio::test]
async fn test_no_change() {
    let (network, key) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let head = make_head(&network, &leaves, 1000);
    let sth = sign_sth(&network, &key, head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(sth.clone())),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    auditor.tick().await.unwrap();

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::NoChange), "expected NoChange");
}

#[tokio::test]
async fn no_change_with_wrong_pin_fails_signature_verification() {
    let (network, key) = test_network();
    let (wrong_network, _) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let sth = sign_sth(&network, &key, make_head(&network, &leaves, 1000));

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(sth)),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state).await;
    let storage = in_mem_storage().await;
    Auditor::new(&url, storage.clone(), pinned_config(&network))
        .tick()
        .await
        .unwrap();

    let result = Auditor::new(&url, storage.clone(), pinned_config(&wrong_network))
        .tick()
        .await
        .unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");

    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "sth_signature");
}

#[tokio::test]
async fn test_new_sth_verified() {
    let (network, key) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();

    let old_head = make_head(&network, &leaves[..3], 1000);
    let new_head = make_head(&network, &leaves, 2000);
    let old_sth = sign_sth(&network, &key, old_head);
    let new_sth = sign_sth(&network, &key, new_head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(old_sth.clone())),
        consistency_proof: Arc::new(Mutex::new(Some(LogConsistencyProof {
            old_sth: old_sth.clone(),
            new_sth: new_sth.clone(),
            hashes: consistency_path(3, &leaves).unwrap(),
        }))),
    };
    let url = start_server(state.clone()).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage, pinned_config(&network));

    auditor.tick().await.unwrap();

    *state.latest_sth.lock().await = new_sth;

    let result = auditor.tick().await.unwrap();
    assert!(
        matches!(result, TickResult::NewSth(ref s) if s.tree_head.tree_size == 7),
        "expected NewSth with tree_size 7"
    );
}

#[tokio::test]
async fn rotation_authenticates_both_checkpoint_epochs_and_flags_bad_signature() {
    let (old, old_key) = test_network();
    let (mut new, new_key) = test_network();
    new.key_epoch = 2;
    let genesis = pinned_config(&old);
    let current = pinned_config(&new);
    let body = KeyTransitionBody {
        network_id: old.id.clone(),
        from_epoch: old.key_epoch,
        from_key_set_digest: key_set_digest(&genesis).unwrap(),
        to: KeySet {
            key_epoch: current.key_epoch,
            witnesses: current.witnesses,
            threshold: 1,
        },
        effective_at: 1500,
        reason: TransitionReason::Routine,
        final_checkpoint: None,
    };
    let sign_transition = |key| WitnessSignature {
        witness_id: "w1".into(),
        signed_at: 1500,
        signature: sign_key_transition(&body, 1500, key).unwrap(),
    };
    let history = KeyHistory {
        genesis: genesis.clone(),
        transitions: vec![KeyTransition {
            old_signatures: vec![sign_transition(&old_key)],
            new_signatures: vec![sign_transition(&new_key)],
            body,
        }],
    };
    let leaves = [[1; 32], [2; 32]];
    let old_sth = sign_sth(&old, &old_key, make_head(&old, &leaves[..1], 1000));
    let new_sth = sign_sth(&new, &new_key, make_head(&new, &leaves, 2000));
    let state = ServerState {
        network: new,
        latest_sth: Arc::new(Mutex::new(old_sth.clone())),
        consistency_proof: Arc::new(Mutex::new(Some(LogConsistencyProof {
            old_sth,
            new_sth: new_sth.clone(),
            hashes: consistency_path(1, &leaves).unwrap(),
        }))),
    };
    let url = start_server_with_history(state.clone(), history).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), genesis);
    assert!(matches!(
        auditor.tick().await.unwrap(),
        TickResult::NewSth(_)
    ));
    *state.latest_sth.lock().await = new_sth.clone();
    assert!(matches!(
        auditor.tick().await.unwrap(),
        TickResult::NewSth(_)
    ));
    assert_eq!(
        storage.latest_sth(&url).await.unwrap(),
        Some(new_sth.clone())
    );

    let mut bad = new_sth;
    bad.signatures[0].signature[0] ^= 1;
    *state.latest_sth.lock().await = bad;
    assert!(matches!(auditor.tick().await.unwrap(), TickResult::Failed));
    assert_eq!(
        storage.recent_failures(1).await.unwrap()[0].failure_type,
        "sth_signature"
    );
}

#[tokio::test]
async fn test_tree_size_regression() {
    let (network, key) = test_network();
    let leaves_old: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
    let leaves_new: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();

    let old_head = make_head(&network, &leaves_old, 1000);
    let new_head = make_head(&network, &leaves_new, 2000);
    let old_sth = sign_sth(&network, &key, old_head);
    let new_sth = sign_sth(&network, &key, new_head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(old_sth)),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state.clone()).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    auditor.tick().await.unwrap();

    *state.latest_sth.lock().await = new_sth;

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");

    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "tree_size_regression");
}

#[tokio::test]
async fn test_root_mismatch() {
    let (network, key) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let head = make_head(&network, &leaves, 1000);
    let sth = sign_sth(&network, &key, head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(sth.clone())),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state.clone()).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    auditor.tick().await.unwrap();

    let mut tampered_leaves = leaves.clone();
    tampered_leaves[0] = [99u8; 32];
    let new_head = make_head(&network, &tampered_leaves, 2000);
    let new_sth = sign_sth(&network, &key, new_head);

    *state.latest_sth.lock().await = new_sth;

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");

    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "root_mismatch");
}

#[tokio::test]
async fn test_signature_failure() {
    let (network, _key) = test_network();
    let wrong_key = SigningKey::generate(&mut OsRng);

    let leaves: Vec<[u8; 32]> = (0u8..3).map(|i| [i; 32]).collect();
    let head = make_head(&network, &leaves, 1000);
    let bad_sth = sign_sth(&network, &wrong_key, head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(bad_sth)),
        consistency_proof: Arc::new(Mutex::new(None)),
    };
    let url = start_server(state).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");

    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "sth_signature");
}

#[tokio::test]
async fn test_consistency_failure() {
    let (network, key) = test_network();
    let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();
    let mut tampered_leaves = leaves.clone();
    tampered_leaves[1] = [99u8; 32];

    let old_head = make_head(&network, &leaves[..3], 1000);
    let new_head = make_head(&network, &tampered_leaves, 2000);
    let old_sth = sign_sth(&network, &key, old_head);
    let new_sth = sign_sth(&network, &key, new_head);

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(old_sth.clone())),
        consistency_proof: Arc::new(Mutex::new(Some(LogConsistencyProof {
            old_sth: old_sth.clone(),
            new_sth: new_sth.clone(),
            hashes: consistency_path(3, &tampered_leaves).unwrap(),
        }))),
    };
    let url = start_server(state.clone()).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    auditor.tick().await.unwrap();

    *state.latest_sth.lock().await = new_sth;

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");

    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "consistency");
}

#[tokio::test]
async fn unrelated_valid_consistency_proof_heads_are_rejected() {
    let (network, key) = test_network();
    let observed_leaves: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();
    let unrelated_leaves: Vec<[u8; 32]> = (10u8..17).map(|i| [i; 32]).collect();

    let old_sth = sign_sth(
        &network,
        &key,
        make_head(&network, &observed_leaves[..3], 1000),
    );
    let new_sth = sign_sth(&network, &key, make_head(&network, &observed_leaves, 2000));
    let unrelated_old = sign_sth(
        &network,
        &key,
        make_head(&network, &unrelated_leaves[..3], 3000),
    );
    let unrelated_new = sign_sth(&network, &key, make_head(&network, &unrelated_leaves, 4000));

    let state = ServerState {
        network: network.clone(),
        latest_sth: Arc::new(Mutex::new(old_sth)),
        consistency_proof: Arc::new(Mutex::new(Some(LogConsistencyProof {
            old_sth: unrelated_old,
            new_sth: unrelated_new,
            hashes: consistency_path(3, &unrelated_leaves).unwrap(),
        }))),
    };
    let url = start_server(state.clone()).await;
    let storage = in_mem_storage().await;
    let auditor = Auditor::new(&url, storage.clone(), pinned_config(&network));

    auditor.tick().await.unwrap();
    *state.latest_sth.lock().await = new_sth;

    let result = auditor.tick().await.unwrap();
    assert!(matches!(result, TickResult::Failed), "expected Failed");
    let failures = storage.recent_failures(10).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].failure_type, "consistency");
    assert!(failures[0].detail.contains("do not match observed chain"));
}
