use super::*;
use crate::clock::tests::FakeClock;
use crate::clock::{ClockSample, ClockSource};
use crate::test_support::{write_private, TestDir};
use axum::{body::Body, http::Request};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::Service;
use witness_core::{
    cosigner_vkey, log_signature, merkle::merkle_tree_hash, verify_cosignature,
    verify_witness_checkpoint, Attestation, LogInfo, MerkleTree, NetworkVerificationConfig,
    SignatureScheme, VerificationWitnessInfo, WitnessSignature,
};

const NETWORK_ID: &str = "test-net";
const ORIGIN: &str = "test.example/log";
const EPOCH: u64 = 1;
const NOW: u64 = 100_000;
const CURRENT_TOKEN: &str = "current-token";
const PREVIOUS_TOKEN: &str = "previous-token";

fn log_key() -> SigningKey {
    SigningKey::from_bytes(&[9u8; 32])
}

fn test_config(dir: &FsPath) -> WitnessNodeConfig {
    WitnessNodeConfig {
        id: "witness-1".into(),
        signature_scheme: SignatureScheme::Ed25519,
        private_key: hex::encode([7u8; 32]),
        port: 3000,
        host: "127.0.0.1".into(),
        network_id: NETWORK_ID.into(),
        key_epoch: EPOCH,
        checkpoint_state_path: dir.join("checkpoint.json"),
        log_origin: ORIGIN.into(),
        log_public_key: hex::encode(log_key().verifying_key().as_bytes()),
        signing_auth_token: CURRENT_TOKEN.into(),
        previous_signing_auth_token: Some(PREVIOUS_TOKEN.into()),
        max_clock_skew: 300,
        require_clock_sync: false,
        clock_recovery_secs: 60,
    }
}

fn test_server(dir: &TestDir) -> (WitnessServer, FakeClock) {
    let source = FakeClock::new(NOW);
    let clock = Clock::with_source(Box::new(source.clone()), false, 60);
    let server = WitnessServer::with_clock(test_config(dir.path()), clock).unwrap();
    (server, source)
}

fn attestation(timestamp: u64) -> Attestation {
    Attestation {
        hash: [7u8; 32],
        timestamp,
        network_id: NETWORK_ID.into(),
        sequence: 1,
        key_epoch: EPOCH,
    }
}

fn checkpoint_for(leaves: &[[u8; 32]]) -> Checkpoint {
    Checkpoint {
        origin: ORIGIN.into(),
        tree_size: leaves.len() as u64,
        root_hash: merkle_tree_hash(leaves),
    }
}

/// A checkpoint note signed by the given log key (no cosignatures).
fn log_signed_note(checkpoint: &Checkpoint, key: &SigningKey) -> String {
    witness_core::signed_checkpoint_note(checkpoint, log_signature(checkpoint, key), vec![])
}

/// An `add-checkpoint` body for `leaves`, proving consistency from `old`.
fn add_request(leaves: &[[u8; 32]], old: u64) -> String {
    let checkpoint = checkpoint_for(leaves);
    let consistency_proof = if old == 0 {
        vec![]
    } else {
        MerkleTree::new(leaves.to_vec())
            .consistency_proof(old as usize)
            .map(|proof| proof.hashes)
            .unwrap_or_default()
    };
    AddCheckpointRequest {
        old_size: old,
        consistency_proof,
        checkpoint: log_signed_note(&checkpoint, &log_key()),
    }
    .format()
}

fn auth(token: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(token) = token {
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
    }
    headers
}

fn caller() -> ConnectInfo<SocketAddr> {
    ConnectInfo("127.0.0.1:4000".parse().unwrap())
}

async fn receipt(
    server: &WitnessServer,
    token: Option<&str>,
    attestation: Attestation,
) -> Response {
    sign_handler(
        State(server.clone()),
        caller(),
        auth(token),
        Json(SignRequest { attestation }),
    )
    .await
    .into_response()
}

async fn call(
    server: &WitnessServer,
    request: Request<Body>,
    peer: ConnectInfo<SocketAddr>,
) -> Response {
    let mut request = request;
    request.extensions_mut().insert(peer);
    server.clone().router().call(request).await.unwrap()
}

async fn add_checkpoint(server: &WitnessServer, body: String) -> Response {
    call(
        server,
        Request::post("/add-checkpoint")
            .body(Body::from(body))
            .unwrap(),
        caller(),
    )
    .await
}

fn monitor_path() -> String {
    format!("/{}/checkpoint", origin_hash(ORIGIN))
}

async fn monitor(server: &WitnessServer) -> Response {
    call(
        server,
        Request::get(monitor_path()).body(Body::empty()).unwrap(),
        caller(),
    )
    .await
}

async fn body_text(response: Response, status: StatusCode) -> String {
    let actual_status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert_eq!(actual_status, status, "body: {text}");
    text
}

async fn json_body<T: DeserializeOwned>(response: Response, status: StatusCode) -> T {
    serde_json::from_str(&body_text(response, status).await).unwrap()
}

fn verification_config(server: &WitnessServer) -> NetworkVerificationConfig {
    NetworkVerificationConfig {
        id: server.config.network_id.clone(),
        key_epoch: server.config.key_epoch,
        log: LogInfo {
            origin: ORIGIN.into(),
            public_key: server.config.log_public_key.clone(),
        },
        witnesses: vec![VerificationWitnessInfo {
            id: server.config.id.clone(),
            pubkey: server.config.public_key(),
        }],
        threshold: 1,
        signature_scheme: server.config.signature_scheme,
        time_policy: Default::default(),
    }
}

fn signer_vkey(server: &WitnessServer) -> witness_core::Vkey {
    cosigner_vkey(
        &server.config.id,
        &server.config.ed25519_verifying_key().unwrap(),
    )
}

/// Submit, then check the returned cosignature and the published note.
async fn cosign_ok(server: &WitnessServer, leaves: &[[u8; 32]], old: u64, now: u64) -> String {
    let line = body_text(
        add_checkpoint(server, add_request(leaves, old)).await,
        StatusCode::OK,
    )
    .await;
    let checkpoint = checkpoint_for(leaves);
    let signature = NoteSignature::parse_line(&line).unwrap();
    assert_eq!(signature.name, server.config.id);
    let key = server.config.ed25519_verifying_key().unwrap();
    assert_eq!(
        verify_cosignature(&checkpoint, &signature, &key).unwrap(),
        now
    );

    let published = body_text(monitor(server).await, StatusCode::OK).await;
    let (seen, timestamp) = verify_witness_checkpoint(
        &published,
        &verification_config(server),
        &signer_vkey(server),
    )
    .unwrap();
    assert_eq!(seen, checkpoint);
    assert_eq!(timestamp, now);
    assert!(
        published.ends_with(&line),
        "published note carries the returned cosignature"
    );
    published
}

#[tokio::test]
async fn receipt_signs_with_same_node_time_used_for_skew_and_both_valid_tokens() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let record = attestation(NOW - server.config.max_clock_skew);
    for token in [CURRENT_TOKEN, PREVIOUS_TOKEN] {
        let response: SignResponse = json_body(
            receipt(&server, Some(token), record.clone()).await,
            StatusCode::OK,
        )
        .await;
        let signature = WitnessSignature {
            witness_id: response.witness_id,
            signed_at: response.signed_at,
            signature: response.signature,
        };
        assert_eq!(signature.witness_id, server.config.id);
        assert_eq!(signature.signed_at, NOW);
        let key = server.config.ed25519_verifying_key().unwrap();
        witness_core::verify_receipt_signature(&record, &signature, &key).unwrap();
        let invalid_time = WitnessSignature {
            signed_at: signature.signed_at + 1,
            ..signature
        };
        assert!(witness_core::verify_receipt_signature(&record, &invalid_time, &key).is_err());
    }
}

#[tokio::test]
async fn receipt_refuses_wrong_network_epoch_skew_and_auth() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    for record in [
        Attestation {
            network_id: "other-net".into(),
            ..attestation(NOW)
        },
        Attestation {
            key_epoch: EPOCH + 1,
            ..attestation(NOW)
        },
        attestation(NOW - server.config.max_clock_skew - 1),
        attestation(NOW + server.config.max_clock_skew + 1),
    ] {
        assert_eq!(
            receipt(&server, Some(CURRENT_TOKEN), record).await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    for token in [None, Some("wrong-token")] {
        assert_eq!(
            receipt(&server, token, attestation(NOW)).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn health_and_both_signing_routes_report_unhealthy_clock() {
    let dir = TestDir::new();
    let (server, source) = test_server(&dir);
    let body: serde_json::Value = json_body(
        health_handler(State(server.clone())).await.into_response(),
        StatusCode::OK,
    )
    .await;
    assert_eq!(body, json!({"status":"ok", "clock":"ok"}));
    source.advance(Duration::ZERO, Duration::from_secs(2));
    assert_eq!(
        receipt(&server, Some(CURRENT_TOKEN), attestation(NOW + 2))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(
        add_checkpoint(&server, add_request(&[[1; 32]], 0))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE,
    );
    let body: serde_json::Value = json_body(
        health_handler(State(server.clone())).await.into_response(),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    assert_eq!(body, json!({"status":"unhealthy", "clock":"unhealthy"}));
    assert_eq!(monitor(&server).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn add_checkpoint_first_extend_refresh_and_reload() {
    let dir = TestDir::new();
    let (server, source) = test_server(&dir);
    assert_eq!(monitor(&server).await.status(), StatusCode::NOT_FOUND);

    let leaves = [[1; 32], [2; 32], [3; 32]];
    cosign_ok(&server, &leaves[..1], 0, NOW).await;
    cosign_ok(&server, &leaves, 1, NOW).await;
    source.advance(Duration::from_secs(1), Duration::from_secs(1));
    // Same tree, old = size: a refresh gets a new timestamp.
    let refreshed = cosign_ok(&server, &leaves, 3, NOW + 1).await;

    let config = server.config.as_ref().clone();
    let persisted: WitnessState =
        serde_json::from_slice(&std::fs::read(&config.checkpoint_state_path).unwrap()).unwrap();
    assert_eq!(persisted.tree_size, 3);
    assert_eq!(persisted.root_hash, merkle_tree_hash(&leaves));
    assert_eq!(persisted.note.as_deref(), Some(refreshed.as_str()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::metadata(&config.checkpoint_state_path)
            .unwrap()
            .permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
    }
    drop(server);
    let restarted = WitnessServer::new(config).unwrap();
    assert_eq!(
        body_text(monitor(&restarted).await, StatusCode::OK).await,
        refreshed
    );
    // The restarted witness still expects old = 3.
    let conflict = add_checkpoint(
        &restarted,
        add_request(&[[1; 32], [2; 32], [3; 32], [4; 32]], 0),
    )
    .await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn stale_old_size_returns_409_with_spec_body_and_content_type() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let leaves = [[1; 32], [2; 32], [3; 32]];
    cosign_ok(&server, &leaves[..2], 0, NOW).await;
    let response = add_checkpoint(&server, add_request(&leaves, 1)).await;
    assert_eq!(
        response.headers().get(CONTENT_TYPE).unwrap(),
        CONFLICT_CONTENT_TYPE
    );
    assert_eq!(body_text(response, StatusCode::CONFLICT).await, "2\n");
}

#[tokio::test]
async fn bad_proof_fork_rollback_and_empty_root_are_refused_without_state_change() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let leaves = [[1; 32], [2; 32], [3; 32]];
    let published = cosign_ok(&server, &leaves[..2], 0, NOW).await;
    let disk = std::fs::read(&server.config.checkpoint_state_path).unwrap();

    let mut bad_proof = AddCheckpointRequest::parse(&add_request(&leaves, 2)).unwrap();
    bad_proof.consistency_proof[0] = [4; 32];
    let fork = add_request(&[[1; 32], [9; 32]], 2);
    let mut fork_with_proof = AddCheckpointRequest::parse(&fork).unwrap();
    fork_with_proof.consistency_proof = vec![[0; 32]];
    for (body, status) in [
        (bad_proof.format(), StatusCode::UNPROCESSABLE_ENTITY),
        (fork, StatusCode::UNPROCESSABLE_ENTITY),
        (fork_with_proof.format(), StatusCode::UNPROCESSABLE_ENTITY),
        // A rollback has old > size: the spec's 400.
        (add_request(&leaves[..1], 2), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(add_checkpoint(&server, body).await.status(), status);
    }
    assert_eq!(
        body_text(monitor(&server).await, StatusCode::OK).await,
        published
    );
    assert_eq!(
        std::fs::read(&server.config.checkpoint_state_path).unwrap(),
        disk
    );

    // A fresh witness: size-zero checkpoints need the empty root, and a proof
    // from old size zero must be empty.
    let dir = TestDir::new();
    let (fresh, _) = test_server(&dir);
    let bad_empty = Checkpoint {
        origin: ORIGIN.into(),
        tree_size: 0,
        root_hash: [1; 32],
    };
    let body = AddCheckpointRequest {
        old_size: 0,
        consistency_proof: vec![],
        checkpoint: log_signed_note(&bad_empty, &log_key()),
    }
    .format();
    assert_eq!(
        add_checkpoint(&fresh, body).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut proof_from_zero = AddCheckpointRequest::parse(&add_request(&leaves, 0)).unwrap();
    proof_from_zero.consistency_proof = vec![[1; 32]];
    assert_eq!(
        add_checkpoint(&fresh, proof_from_zero.format())
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // The empty tree itself is accepted.
    let empty = Checkpoint {
        origin: ORIGIN.into(),
        tree_size: 0,
        root_hash: empty_root(),
    };
    let body = AddCheckpointRequest {
        old_size: 0,
        consistency_proof: vec![],
        checkpoint: log_signed_note(&empty, &log_key()),
    }
    .format();
    assert_eq!(add_checkpoint(&fresh, body).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn log_signature_origin_and_framing_are_checked() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let checkpoint = checkpoint_for(&[[1; 32]]);
    let request = |note: String| {
        AddCheckpointRequest {
            old_size: 0,
            consistency_proof: vec![],
            checkpoint: note,
        }
        .format()
    };

    // Signed by an unknown key only: 403.
    let other = SigningKey::from_bytes(&[3u8; 32]);
    assert_eq!(
        add_checkpoint(&server, request(log_signed_note(&checkpoint, &other)))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    // A trusted key ID with a bad signature: 403.
    let mut tampered = log_signature(&checkpoint, &log_key());
    tampered.signature[0] ^= 1;
    let note = witness_core::signed_checkpoint_note(&checkpoint, tampered, vec![]);
    assert_eq!(
        add_checkpoint(&server, request(note)).await.status(),
        StatusCode::FORBIDDEN
    );
    // Unknown origin: 404.
    let foreign = Checkpoint {
        origin: "other.example/log".into(),
        ..checkpoint.clone()
    };
    assert_eq!(
        add_checkpoint(&server, request(log_signed_note(&foreign, &log_key())))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    // Malformed framing: 400.
    for body in ["", "old x\n\nfoo\n", "old 0\n\nnot a note\n"] {
        assert_eq!(
            add_checkpoint(&server, body.into()).await.status(),
            StatusCode::BAD_REQUEST,
            "{body:?}"
        );
    }
    // Unknown extra signatures are ignored; no bearer token is needed.
    let extra = witness_core::cosign(&checkpoint, "someone.example/w", NOW, &other);
    let note = witness_core::signed_checkpoint_note(
        &checkpoint,
        log_signature(&checkpoint, &log_key()),
        vec![extra],
    );
    assert_eq!(
        add_checkpoint(&server, request(note)).await.status(),
        StatusCode::OK
    );
    assert_eq!(monitor(&server).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn monitor_endpoint_only_serves_the_configured_origin() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    cosign_ok(&server, &[[1; 32]], 0, NOW).await;
    for path in [
        format!("/{}/checkpoint", origin_hash("other.example/log")),
        format!("/{}/checkpoint", origin_hash(ORIGIN).to_uppercase()),
    ] {
        let response = call(
            &server,
            Request::get(path).body(Body::empty()).unwrap(),
            caller(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn monitor_read_limit_is_per_ip_and_separate_from_submission() {
    let dir = TestDir::new();
    let (mut server, _) = test_server(&dir);
    server.checkpoint_read_rate_limiter = Arc::new(RateLimiter::dashmap(Quota::per_minute(
        NonZeroU32::new(1).unwrap(),
    )));
    assert_eq!(monitor(&server).await.status(), StatusCode::NOT_FOUND);
    let same_ip = ConnectInfo("127.0.0.1:4001".parse().unwrap());
    let other_ip = ConnectInfo("127.0.0.2:4000".parse().unwrap());
    let get = || Request::get(monitor_path()).body(Body::empty()).unwrap();
    assert_eq!(
        call(&server, get(), same_ip).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        add_checkpoint(&server, add_request(&[[1; 32]], 0))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&server, get(), other_ip).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn parallel_first_checkpoints_cannot_both_advance_state() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let (a, b) = tokio::join!(
        add_checkpoint(&server, add_request(&[[1; 32]], 0)),
        add_checkpoint(&server, add_request(&[[2; 32]], 0))
    );
    assert!(matches!(
        (a.status(), b.status()),
        (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
    ));
}

#[tokio::test]
async fn failing_to_persist_prevents_cosignature_and_advancement() {
    let dir = TestDir::new();
    let mut config = test_config(dir.path());
    config.checkpoint_state_path = dir.path().join("missing/checkpoint.json");
    let clock = Clock::with_source(Box::new(FakeClock::new(NOW)), false, 60);
    let server = WitnessServer::with_clock(config, clock).unwrap();
    assert_eq!(
        add_checkpoint(&server, add_request(&[[1; 32]], 0))
            .await
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    assert_eq!(monitor(&server).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn failing_to_persist_refresh_keeps_previous_checkpoint() {
    let dir = TestDir::new();
    let (server, source) = test_server(&dir);
    let leaves = [[1; 32]];
    let published = cosign_ok(&server, &leaves, 0, NOW).await;
    // A directory at the destination makes the atomic rename fail.
    let path = &server.config.checkpoint_state_path;
    std::fs::rename(path, dir.path().join("backup.json")).unwrap();
    std::fs::create_dir(path).unwrap();
    source.advance(Duration::from_secs(1), Duration::from_secs(1));
    assert_eq!(
        add_checkpoint(&server, add_request(&leaves, 1))
            .await
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    assert_eq!(
        body_text(monitor(&server).await, StatusCode::OK).await,
        published
    );
}

struct RecheckClock {
    source: FakeClock,
    samples: AtomicUsize,
}

impl ClockSource for RecheckClock {
    fn sample(&self) -> ClockSample {
        // Samples 0 and 1 are the baseline and the cosignature time; step the
        // wall clock before the post-write recheck.
        if self.samples.fetch_add(1, Ordering::Relaxed) == 2 {
            self.source.advance(Duration::ZERO, Duration::from_secs(2));
        }
        self.source.sample()
    }

    fn is_synchronized(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn failed_post_persist_clock_recheck_still_publishes_legitimate_checkpoint() {
    let dir = TestDir::new();
    let source = RecheckClock {
        source: FakeClock::new(NOW),
        samples: AtomicUsize::new(0),
    };
    let clock = Clock::with_source(Box::new(source), false, 60);
    let config = test_config(dir.path());
    let server = WitnessServer::with_clock(config.clone(), clock).unwrap();
    let body: serde_json::Value = json_body(
        add_checkpoint(&server, add_request(&[[1; 32]], 0)).await,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    assert_eq!(
        body,
        json!({"error":"Clock check failed after saving checkpoint"})
    );
    drop(server);
    let restarted = WitnessServer::new(config).unwrap();
    let published = body_text(monitor(&restarted).await, StatusCode::OK).await;
    let (checkpoint, timestamp) = verify_witness_checkpoint(
        &published,
        &verification_config(&restarted),
        &signer_vkey(&restarted),
    )
    .unwrap();
    assert_eq!(checkpoint, checkpoint_for(&[[1; 32]]));
    assert_eq!(timestamp, NOW);
}

#[test]
fn corrupt_or_inconsistent_checkpoint_state_prevents_startup() {
    let cases: Vec<(serde_json::Value, &str)> = vec![
        (json!("not an object"), "Invalid checkpoint state JSON"),
        (
            json!({"origin": "other.example/log", "tree_size": 0, "root_hash": hex::encode(empty_root())}),
            "origin does not match",
        ),
        (
            json!({"origin": ORIGIN, "tree_size": 1, "root_hash": hex::encode([1; 32])}),
            "without a note",
        ),
        (
            json!({"origin": ORIGIN, "tree_size": 2, "root_hash": hex::encode(merkle_tree_hash(&[[1; 32]])),
                   "note": log_signed_note(&checkpoint_for(&[[1; 32]]), &log_key())}),
            "does not match checkpoint state",
        ),
    ];
    for (state, message) in cases {
        let dir = TestDir::new();
        let config = test_config(dir.path());
        write_private(
            &config.checkpoint_state_path,
            &serde_json::to_vec(&state).unwrap(),
        );
        let error = WitnessServer::new(config).err().unwrap();
        assert!(
            format!("{error:#}").contains(message),
            "{message}: {error:#}"
        );
    }
}

#[tokio::test]
async fn state_survives_log_key_rotation_under_the_same_origin() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let leaves = [[1; 32], [2; 32]];
    let published = cosign_ok(&server, &leaves[..1], 0, NOW).await;
    let mut config = server.config.as_ref().clone();
    drop(server);

    let rotated = SigningKey::from_bytes(&[11u8; 32]);
    config.log_public_key = hex::encode(rotated.verifying_key().as_bytes());
    let clock = Clock::with_source(Box::new(FakeClock::new(NOW)), false, 60);
    let server = WitnessServer::with_clock(config, clock).unwrap();
    // The historical note is still served as-is.
    assert_eq!(
        body_text(monitor(&server).await, StatusCode::OK).await,
        published
    );
    // The old log key is no longer accepted; the new one is, from the same state.
    assert_eq!(
        add_checkpoint(&server, add_request(&leaves, 1))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let checkpoint = checkpoint_for(&leaves);
    let mut body = AddCheckpointRequest::parse(&add_request(&leaves, 1)).unwrap();
    body.checkpoint = log_signed_note(&checkpoint, &rotated);
    assert_eq!(
        add_checkpoint(&server, body.format()).await.status(),
        StatusCode::OK
    );
}
