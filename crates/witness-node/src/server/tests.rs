use super::*;
use crate::clock::tests::FakeClock;
use crate::test_support::{write_private, TestDir};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::path::Path;
use std::time::Duration;
use witness_core::{Attestation, MerkleTree, SignatureScheme, TreeHead, WitnessSignature};

const NETWORK_ID: &str = "test-net";
const EPOCH: u64 = 1;
const NOW: u64 = 100_000;
const CURRENT_TOKEN: &str = "current-token";
const PREVIOUS_TOKEN: &str = "previous-token";

fn test_config(dir: &Path) -> WitnessNodeConfig {
    WitnessNodeConfig {
        id: "witness-1".into(),
        signature_scheme: SignatureScheme::Ed25519,
        private_key: hex::encode([7u8; 32]),
        port: 3000,
        host: "127.0.0.1".into(),
        network_id: NETWORK_ID.into(),
        key_epoch: EPOCH,
        checkpoint_state_path: dir.join("checkpoint.json"),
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

fn checkpoint_request(
    leaves: &[[u8; 32]],
    from_tree_size: u64,
    timestamp: u64,
) -> CheckpointSignRequest {
    let tree = MerkleTree::new(leaves.to_vec());
    let consistency_proof = tree
        .consistency_proof(from_tree_size as usize)
        .map(|proof| proof.hashes)
        .unwrap_or_default();
    CheckpointSignRequest {
        tree_head: TreeHead {
            network_id: NETWORK_ID.into(),
            key_epoch: EPOCH,
            tree_size: leaves.len() as u64,
            timestamp,
            root_hash: tree.root(),
        },
        from_tree_size,
        consistency_proof,
    }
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
) -> axum::response::Response {
    sign_handler(
        State(server.clone()),
        caller(),
        auth(token),
        Json(SignRequest { attestation }),
    )
    .await
    .into_response()
}

async fn checkpoint(
    server: &WitnessServer,
    request: CheckpointSignRequest,
) -> axum::response::Response {
    checkpoint_handler(
        State(server.clone()),
        caller(),
        auth(Some(CURRENT_TOKEN)),
        Json(request),
    )
    .await
    .into_response()
}

async fn get_state(server: &WitnessServer) -> CheckpointState {
    json_body(
        checkpoint_state_handler(State(server.clone()), auth(Some(CURRENT_TOKEN)))
            .await
            .into_response(),
        StatusCode::OK,
    )
    .await
}

async fn json_body<T: DeserializeOwned>(
    response: axum::response::Response,
    status: StatusCode,
) -> T {
    let actual_status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        actual_status,
        status,
        "body: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

fn as_signature(response: SignResponse) -> WitnessSignature {
    WitnessSignature {
        witness_id: response.witness_id,
        signed_at: response.signed_at,
        signature: response.signature,
    }
}

#[tokio::test]
async fn receipt_signs_with_same_node_time_used_for_skew_and_both_valid_tokens() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let record = attestation(NOW - server.config.max_clock_skew);
    for token in [CURRENT_TOKEN, PREVIOUS_TOKEN] {
        let response = json_body(
            receipt(&server, Some(token), record.clone()).await,
            StatusCode::OK,
        )
        .await;
        let signature = as_signature(response);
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
        checkpoint(&server, checkpoint_request(&[[1; 32]], 0, NOW + 2))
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
    assert_eq!(get_state(&server).await.tree_size, 0);
}

async fn verify_checkpoint(server: &WitnessServer, request: CheckpointSignRequest, signed_at: u64) {
    let response = json_body(checkpoint(server, request.clone()).await, StatusCode::OK).await;
    let signature = as_signature(response);
    assert_eq!(signature.witness_id, server.config.id);
    assert_eq!(signature.signed_at, signed_at);
    witness_core::verify_checkpoint_signature(
        &request.tree_head,
        &signature,
        &server.config.ed25519_verifying_key().unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn checkpoint_first_extend_resign_and_reload() {
    let dir = TestDir::new();
    let (server, source) = test_server(&dir);
    assert_eq!(
        get_state(&server).await,
        CheckpointState {
            network_id: NETWORK_ID.into(),
            tree_size: 0,
            root_hash: [0; 32],
        }
    );

    let leaves = [[1; 32], [2; 32], [3; 32]];
    let first = checkpoint_request(&leaves[..1], 0, NOW);
    let extended = checkpoint_request(&leaves, 1, NOW);
    verify_checkpoint(&server, first.clone(), NOW).await;
    assert_eq!(
        get_state(&server).await.root_hash,
        first.tree_head.root_hash
    );
    verify_checkpoint(&server, extended.clone(), NOW).await;
    source.advance(Duration::from_secs(1), Duration::from_secs(1));
    verify_checkpoint(&server, checkpoint_request(&leaves, 3, NOW + 1), NOW + 1).await;

    let config = server.config.as_ref().clone();
    let expected = CheckpointState {
        network_id: NETWORK_ID.into(),
        tree_size: 3,
        root_hash: extended.tree_head.root_hash,
    };
    let persisted: CheckpointState =
        serde_json::from_slice(&std::fs::read(&config.checkpoint_state_path).unwrap()).unwrap();
    assert_eq!(persisted, expected);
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
    assert_eq!(get_state(&restarted).await, expected);
}

#[tokio::test]
async fn checkpoint_rejects_stale_from_rollback_fork_and_bad_proof() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let leaves = [[1; 32], [2; 32], [3; 32]];
    let first = checkpoint_request(&leaves[..2], 0, NOW);
    verify_checkpoint(&server, first.clone(), NOW).await;
    let expected = get_state(&server).await;

    let stale = checkpoint_request(&leaves, 0, NOW);
    let conflict: CheckpointState =
        json_body(checkpoint(&server, stale).await, StatusCode::CONFLICT).await;
    assert_eq!(conflict, expected);

    let rollback = checkpoint_request(&leaves[..1], 2, NOW);
    let fork = checkpoint_request(&[[1; 32], [9; 32]], 2, NOW);
    let mut bad = checkpoint_request(&leaves, 2, NOW);
    bad.consistency_proof[0] = [4; 32];
    for (request, reason) in [
        (rollback, "Checkpoint rollback"),
        (fork, "Checkpoint fork"),
        (bad, "Invalid consistency proof"),
    ] {
        let body: serde_json::Value = json_body(
            checkpoint(&server, request).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
        assert_eq!(body, json!({"error": reason}));
    }
    assert_eq!(get_state(&server).await, expected);
}

#[tokio::test]
async fn checkpoint_routes_require_auth_and_signing_applies_identity_and_time_policy() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let request = checkpoint_request(&[[1; 32]], 0, NOW);
    assert_eq!(
        checkpoint_handler(
            State(server.clone()),
            caller(),
            auth(None),
            Json(request.clone())
        )
        .await
        .into_response()
        .status(),
        StatusCode::UNAUTHORIZED,
    );
    assert_eq!(
        checkpoint_state_handler(State(server.clone()), auth(None))
            .await
            .into_response()
            .status(),
        StatusCode::UNAUTHORIZED,
    );
    for tree_head in [
        TreeHead {
            network_id: "other-net".into(),
            ..request.tree_head.clone()
        },
        TreeHead {
            key_epoch: EPOCH + 1,
            ..request.tree_head.clone()
        },
        TreeHead {
            timestamp: NOW + server.config.max_clock_skew + 1,
            ..request.tree_head.clone()
        },
    ] {
        assert_eq!(
            checkpoint(
                &server,
                CheckpointSignRequest {
                    tree_head,
                    ..request.clone()
                }
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST,
        );
    }
    assert_eq!(get_state(&server).await.tree_size, 0);
}

#[tokio::test]
async fn parallel_first_checkpoints_cannot_both_advance_state() {
    let dir = TestDir::new();
    let (server, _) = test_server(&dir);
    let first = checkpoint_request(&[[1; 32]], 0, NOW);
    let competing = checkpoint_request(&[[2; 32]], 0, NOW);
    let (a, b) = tokio::join!(checkpoint(&server, first), checkpoint(&server, competing));
    assert!(matches!(
        (a.status(), b.status()),
        (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
    ));
}

#[tokio::test]
async fn failing_to_persist_checkpoint_prevents_signing_and_advancing() {
    let dir = TestDir::new();
    let mut config = test_config(dir.path());
    config.checkpoint_state_path = dir.path().join("missing/checkpoint.json");
    let clock = Clock::with_source(Box::new(FakeClock::new(NOW)), false, 60);
    let server = WitnessServer::with_clock(config, clock).unwrap();
    assert_eq!(
        checkpoint(&server, checkpoint_request(&[[1; 32]], 0, NOW))
            .await
            .status(),
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    assert_eq!(get_state(&server).await.tree_size, 0);
}

#[test]
fn corrupt_or_wrong_network_checkpoint_state_prevents_startup() {
    let dir = TestDir::new();
    let config = test_config(dir.path());
    write_private(&config.checkpoint_state_path, b"not JSON");
    let error = WitnessServer::new(config.clone()).err().unwrap();
    assert!(error.to_string().contains("Invalid checkpoint state JSON"));
    std::fs::remove_file(&config.checkpoint_state_path).unwrap();
    let wrong_network = CheckpointState {
        network_id: "other-net".into(),
        tree_size: 1,
        root_hash: [1; 32],
    };
    write_private(
        &config.checkpoint_state_path,
        &serde_json::to_vec(&wrong_network).unwrap(),
    );
    let error = WitnessServer::new(config).err().unwrap();
    assert!(error.to_string().contains("state network does not match"));
}
