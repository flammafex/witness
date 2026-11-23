use axum::{routing::get, Json, Router};
use ed25519_dalek::SigningKey;
use std::sync::{Arc, Mutex};
use witness_auditor::{
    audit::{Auditor, MonitorWitness, SignerEndpoint, TickResult},
    storage::Storage,
};
use witness_core::{
    cosign, cosigner_vkey, log_signature,
    merkle::{consistency_path, merkle_tree_hash},
    signed_checkpoint_note, Checkpoint, KeyHistory, LogConsistencyProof, NetworkVerificationConfig,
    WitnessPolicy,
};

struct Fixture {
    config: NetworkVerificationConfig,
    log: SigningKey,
    signer: SigningKey,
    external: SigningKey,
}
impl Fixture {
    fn new() -> Self {
        let log = SigningKey::from_bytes(&[1; 32]);
        let signer = SigningKey::from_bytes(&[2; 32]);
        let external = SigningKey::from_bytes(&[3; 32]);
        let config = serde_json::from_value(serde_json::json!({
            "id":"test", "key_epoch":1,
            "log":{"origin":"example.org/log","public_key":hex::encode(log.verifying_key().as_bytes())},
            "witnesses":[{"id":"signer","pubkey":hex::encode(signer.verifying_key().as_bytes())}],
            "threshold":1,"signature_scheme":"ed25519","time_policy":{"max_skew_secs":300}
        })).unwrap();
        Self {
            config,
            log,
            signer,
            external,
        }
    }
    fn note(&self, leaves: &[[u8; 32]], time: u64, external: bool) -> String {
        let checkpoint = Checkpoint {
            origin: self.config.log.origin.clone(),
            tree_size: leaves.len() as u64,
            root_hash: merkle_tree_hash(leaves),
        };
        let mut signatures = vec![cosign(&checkpoint, "signer", time, &self.signer)];
        if external {
            signatures.push(cosign(&checkpoint, "external", time, &self.external));
        }
        signed_checkpoint_note(
            &checkpoint,
            log_signature(&checkpoint, &self.log),
            signatures,
        )
    }
    fn policy(&self) -> WitnessPolicy {
        WitnessPolicy {
            witnesses: vec![cosigner_vkey("external", &self.external.verifying_key()).to_string()],
            threshold: 1,
        }
    }
}
#[derive(Clone)]
struct State {
    note: Arc<Mutex<String>>,
    proof: Arc<Mutex<Option<LogConsistencyProof>>>,
}
async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}
async fn setup(f: &Fixture, note: String) -> (State, String, Storage) {
    setup_with_history(note, KeyHistory::single(f.config.clone())).await
}
async fn setup_with_history(note: String, history: KeyHistory) -> (State, String, Storage) {
    let state = State {
        note: Arc::new(Mutex::new(note)),
        proof: Arc::new(Mutex::new(None)),
    };
    let latest = state.note.clone();
    let proof = state.proof.clone();
    let router = Router::new()
        .route(
            "/checkpoint",
            get(move || {
                let note = latest.lock().unwrap().clone();
                async move { note }
            }),
        )
        .route(
            "/v1/key-history",
            get(move || {
                let history = history.clone();
                async move { Json(history) }
            }),
        )
        .route(
            "/v1/log/consistency",
            get(move || {
                let proof = proof.lock().unwrap().clone().unwrap();
                async move { Json(proof) }
            }),
        );
    let url = serve(router).await;
    let storage = Storage::new(":memory:").await.unwrap();
    storage.migrate().await.unwrap();
    (state, url, storage)
}
fn auditor(f: &Fixture, url: &str, storage: Storage) -> Auditor {
    Auditor::new(url, storage, f.config.clone()).with_max_checkpoint_age(0)
}
async fn failure(storage: &Storage, kind: &str) {
    assert_eq!(
        storage.recent_failures(1).await.unwrap()[0].failure_type,
        kind
    );
}

#[tokio::test]
async fn accepted_checkpoint_is_stored_and_unchanged_is_no_change() {
    let f = Fixture::new();
    let (_, url, storage) = setup(&f, f.note(&[[1; 32]], 100, false)).await;
    let a = auditor(&f, &url, storage.clone());
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
    assert!(matches!(a.tick().await.unwrap(), TickResult::NoChange));
    let stored = storage
        .latest_stored_checkpoint(&url)
        .await
        .unwrap()
        .unwrap();
    let verified = witness_core::verify_checkpoint(
        &stored.note,
        &KeyHistory::single(f.config.clone())
            .verify(&f.config)
            .unwrap(),
        100,
        None,
    )
    .unwrap();
    assert_eq!(verified, stored.verified);
    assert_eq!(
        storage
            .latest_checkpoint(&url)
            .await
            .unwrap()
            .unwrap()
            .fresh_as_of,
        100
    );
}

#[tokio::test]
async fn refresh_updates_threshold_time_not_tree_position() {
    let f = Fixture::new();
    let (state, url, storage) = setup(&f, f.note(&[[1; 32]], 100, false)).await;
    let a = auditor(&f, &url, storage.clone());
    a.tick().await.unwrap();
    *state.note.lock().unwrap() = f.note(&[[1; 32]], 200, false);
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
    assert_eq!(
        storage
            .latest_checkpoint(&url)
            .await
            .unwrap()
            .unwrap()
            .fresh_as_of,
        200
    );
}

#[tokio::test]
async fn rollback_and_fork_do_not_overwrite_persistent_memory() {
    let f = Fixture::new();
    let (state, url, storage) = setup(&f, f.note(&[[1; 32], [2; 32]], 100, false)).await;
    auditor(&f, &url, storage.clone()).tick().await.unwrap();
    // Reconstruct the auditor, retaining only its database.
    let a = auditor(&f, &url, storage.clone());
    *state.note.lock().unwrap() = f.note(&[[1; 32]], 200, false);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "tree_size_regression").await;
    *state.note.lock().unwrap() = f.note(&[[9; 32], [2; 32]], 200, false);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "root_mismatch").await;
    assert_eq!(
        storage
            .latest_checkpoint(&url)
            .await
            .unwrap()
            .unwrap()
            .fresh_as_of,
        100
    );
}

#[tokio::test]
async fn consistency_is_authenticated_bound_and_verified() {
    let f = Fixture::new();
    let leaves = [[1; 32], [2; 32], [3; 32]];
    let old = f.note(&leaves[..1], 100, false);
    let new = f.note(&leaves, 200, false);
    let (state, url, storage) = setup(&f, old.clone()).await;
    let a = auditor(&f, &url, storage.clone());
    a.tick().await.unwrap();
    *state.note.lock().unwrap() = new.clone();
    let valid = LogConsistencyProof {
        old_checkpoint: old,
        new_checkpoint: new,
        hashes: consistency_path(1, &leaves).unwrap(),
    };
    let mut invalid = valid.clone();
    invalid.hashes = vec![[99; 32]];
    *state.proof.lock().unwrap() = Some(invalid);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "consistency").await;
    let mut unbound = valid.clone();
    unbound.old_checkpoint = f.note(&leaves[..2], 100, false);
    unbound.hashes = consistency_path(2, &leaves).unwrap();
    *state.proof.lock().unwrap() = Some(unbound);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    *state.proof.lock().unwrap() = Some(valid);
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
}

#[tokio::test]
async fn malformed_unsigned_and_wrong_origin_notes_are_rejected() {
    let f = Fixture::new();
    let (state, url, storage) = setup(&f, "not a note".into()).await;
    let a = auditor(&f, &url, storage.clone());
    for note in [
        "not a note".into(),
        f.note(&[[1; 32]], 100, false)
            .replace("example.org/log", "evil.org/log"),
        f.note(&[[1; 32]], 100, false)
            .split("\n\n")
            .next()
            .unwrap()
            .to_string(),
    ] {
        *state.note.lock().unwrap() = note;
        assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
        failure(&storage, "checkpoint_signature").await;
        assert!(storage.latest_checkpoint(&url).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn witness_policy_accepts_required_cosignature_and_rejects_missing() {
    let f = Fixture::new();
    let (state, url, storage) = setup(&f, f.note(&[[1; 32]], 100, false)).await;
    let a = auditor(&f, &url, storage.clone()).with_witness_policy(Some(f.policy()));
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    *state.note.lock().unwrap() = f.note(&[[1; 32]], 100, true);
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
}

#[tokio::test]
async fn stale_and_future_cosignature_times_are_rejected() {
    let f = Fixture::new();
    let (state, url, storage) = setup(&f, f.note(&[[1; 32]], 1, false)).await;
    let a = auditor(&f, &url, storage.clone()).with_max_checkpoint_age(60);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "stale_checkpoint").await;
    *state.note.lock().unwrap() = f.note(&[[1; 32]], u64::MAX, false);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "checkpoint_signature").await;
}

#[tokio::test]
async fn signer_and_external_monitor_use_origin_hash_and_detect_forks() {
    let f = Fixture::new();
    let (_, url, storage) = setup(&f, f.note(&[[1; 32]], 100, false)).await;
    let monitored = Arc::new(Mutex::new(f.note(&[[1; 32]], 100, true)));
    let current = monitored.clone();
    let path = format!(
        "/{}/checkpoint",
        witness_core::tlog_witness::origin_hash(&f.config.log.origin)
    );
    let monitor_url = serve(Router::new().route(
        &path,
        get(move || {
            let note = current.lock().unwrap().clone();
            async move { note }
        }),
    ))
    .await;
    let key = cosigner_vkey("external", &f.external.verifying_key());
    let a = auditor(&f, &url, storage.clone())
        .with_signers(vec![format!("signer={monitor_url}")
            .parse::<SignerEndpoint>()
            .unwrap()])
        .with_monitor_witnesses(vec![format!("{key}={monitor_url}")
            .parse::<MonitorWitness>()
            .unwrap()]);
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
    *monitored.lock().unwrap() = f.note(&[[9; 32]], 100, true);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "split_view").await;
    let detail: serde_json::Value =
        serde_json::from_str(&storage.recent_failures(1).await.unwrap()[0].detail).unwrap();
    let history = KeyHistory::single(f.config.clone())
        .verify(&f.config)
        .unwrap();
    for field in ["gateway_checkpoint", "witness_checkpoint"] {
        witness_core::verify_checkpoint(detail[field].as_str().unwrap(), &history, 100, None)
            .unwrap();
    }
    *monitored.lock().unwrap() = "malformed".into();
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
}

async fn monitor_server(origin: &str, note: Arc<Mutex<String>>) -> String {
    let path = format!(
        "/{}/checkpoint",
        witness_core::tlog_witness::origin_hash(origin)
    );
    serve(Router::new().route(
        &path,
        get(move || {
            let note = note.lock().unwrap().clone();
            async move { note }
        }),
    ))
    .await
}

#[tokio::test]
async fn peer_fork_evidence_retains_both_signed_notes_and_gateway_note() {
    let mut f = Fixture::new();
    let mut peer = f.config.witnesses[0].clone();
    peer.id = "external".into();
    peer.pubkey = hex::encode(f.external.verifying_key().as_bytes());
    f.config.witnesses.push(peer);
    f.config.threshold = 2;
    let (_, url, storage) = setup(&f, f.note(&[[1; 32], [2; 32]], 100, true)).await;
    let first = f.note(&[[1; 32]], 100, true);
    let second = f.note(&[[9; 32]], 100, true);
    let first_url = monitor_server(&f.config.log.origin, Arc::new(Mutex::new(first.clone()))).await;
    let second_url =
        monitor_server(&f.config.log.origin, Arc::new(Mutex::new(second.clone()))).await;
    let a = auditor(&f, &url, storage.clone()).with_signers(vec![
        format!("external={first_url}").parse().unwrap(),
        format!("signer={second_url}").parse().unwrap(),
    ]);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "split_view").await;
    let detail: serde_json::Value =
        serde_json::from_str(&storage.recent_failures(1).await.unwrap()[0].detail).unwrap();
    assert_eq!(detail["witness_checkpoint"], second);
    assert_eq!(detail["conflicting_witness_checkpoints"][0], first);
    let history = KeyHistory::single(f.config.clone())
        .verify(&f.config)
        .unwrap();
    for note in [
        detail["gateway_checkpoint"].as_str().unwrap(),
        detail["witness_checkpoint"].as_str().unwrap(),
        detail["conflicting_witness_checkpoints"][0]
            .as_str()
            .unwrap(),
    ] {
        witness_core::verify_checkpoint(note, &history, 100, None).unwrap();
    }
}

#[tokio::test]
async fn configured_signer_monitor_keys_are_bound_to_their_log_epoch() {
    use witness_core::{
        key_set_digest, sign_key_transition, KeySet, KeyTransition, KeyTransitionBody,
        TransitionReason, WitnessSignature,
    };
    let old = Fixture::new();
    let mut new = Fixture::new();
    new.log = SigningKey::from_bytes(&[4; 32]);
    new.signer = SigningKey::from_bytes(&[5; 32]);
    new.config.key_epoch = 2;
    new.config.log.public_key = hex::encode(new.log.verifying_key().as_bytes());
    new.config.witnesses[0].pubkey = hex::encode(new.signer.verifying_key().as_bytes());
    let body = KeyTransitionBody {
        network_id: old.config.id.clone(),
        from_epoch: 1,
        from_key_set_digest: key_set_digest(&old.config).unwrap(),
        to: KeySet {
            key_epoch: 2,
            log_public_key: new.config.log.public_key.clone(),
            witnesses: new.config.witnesses.clone(),
            threshold: 1,
        },
        effective_at: 100,
        reason: TransitionReason::Routine,
        final_checkpoint: None,
    };
    let signature = |key: &SigningKey| WitnessSignature {
        witness_id: "signer".into(),
        signed_at: 100,
        signature: sign_key_transition(&body, 100, key).unwrap(),
    };
    let transition = KeyTransition {
        old_signatures: vec![signature(&old.signer)],
        new_signatures: vec![signature(&new.signer)],
        body,
    };
    let mut history = KeyHistory::single(old.config.clone());
    history.transitions.push(transition);
    history.verify(&old.config).unwrap();
    let (_, url, storage) = setup_with_history(new.note(&[[1; 32]], 200, false), history).await;
    let monitored = Arc::new(Mutex::new(old.note(&[[1; 32]], 100, false)));
    let monitor_url = monitor_server(&old.config.log.origin, monitored.clone()).await;
    let a =
        auditor(&old, &url, storage.clone())
            .with_signers(vec![format!("signer={monitor_url}").parse().unwrap()]);
    assert!(matches!(
        a.tick().await.unwrap(),
        TickResult::NewCheckpoint(_)
    ));
    *monitored.lock().unwrap() = new.note(&[[1; 32]], 200, false);
    assert!(matches!(a.tick().await.unwrap(), TickResult::NoChange));
    // Valid new log signature combined with a valid old signer signature must
    // not be authenticated under either epoch.
    new.signer = old.signer.clone();
    *monitored.lock().unwrap() = new.note(&[[1; 32]], 200, false);
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "split_view").await;
}

#[tokio::test]
async fn gateway_supplied_history_cannot_replace_independent_pin() {
    let trusted = Fixture::new();
    let mut attacker = Fixture::new();
    attacker.log = SigningKey::from_bytes(&[8; 32]);
    attacker.config.log.public_key = hex::encode(attacker.log.verifying_key().as_bytes());
    let (_, url, storage) = setup(&attacker, attacker.note(&[[1; 32]], 100, false)).await;
    let a = auditor(&trusted, &url, storage.clone());
    assert!(matches!(a.tick().await.unwrap(), TickResult::Failed));
    failure(&storage, "checkpoint_signature").await;
    assert!(storage.latest_checkpoint(&url).await.unwrap().is_none());
}
