//! Integration tests for `witness-client` against an `axum` mock gateway.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::Path,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use witness_client::{Error, PollConfig, WitnessClient};
use witness_core::types::{AttestationJobResponse, AttestationJobStatus};
use witness_core::{
    Attestation, DocumentEvidence, EvidencePackage, KeyHistory, NetworkConfig, ReceiptEvidence,
    SignedAttestation, VerifyRequest, VerifyResponse, WitnessInfo, EVIDENCE_PACKAGE_FORMAT,
};

const HASH: [u8; 32] = [7u8; 32];

fn pending_job() -> AttestationJobResponse {
    AttestationJobResponse {
        attestation: Attestation {
            hash: HASH,
            timestamp: 100,
            network_id: "network".to_string(),
            sequence: 1,
            key_epoch: 1,
        },
        status: AttestationJobStatus::Pending,
        signed_attestation: None,
        attempts: 0,
        next_attempt_at: Some(100),
        last_error: None,
    }
}

fn confirmed_job() -> AttestationJobResponse {
    let mut signed = SignedAttestation::new(Attestation {
        hash: HASH,
        timestamp: 100,
        network_id: "network".to_string(),
        sequence: 1,
        key_epoch: 1,
    });
    signed.add_signature("w1".to_string(), 100, vec![1, 2, 3]);
    AttestationJobResponse {
        attestation: signed.attestation.clone(),
        status: AttestationJobStatus::Confirmed,
        signed_attestation: Some(signed),
        attempts: 1,
        next_attempt_at: None,
        last_error: None,
    }
}

fn failed_job() -> AttestationJobResponse {
    AttestationJobResponse {
        attestation: Attestation {
            hash: HASH,
            timestamp: 100,
            network_id: "network".to_string(),
            sequence: 1,
            key_epoch: 1,
        },
        status: AttestationJobStatus::Failed,
        signed_attestation: None,
        attempts: 3,
        next_attempt_at: None,
        last_error: Some("witness timeout".to_string()),
    }
}

fn malformed_confirmed_job() -> AttestationJobResponse {
    AttestationJobResponse {
        attestation: Attestation {
            hash: HASH,
            timestamp: 100,
            network_id: "network".to_string(),
            sequence: 1,
            key_epoch: 1,
        },
        status: AttestationJobStatus::Confirmed,
        signed_attestation: None,
        attempts: 1,
        next_attempt_at: None,
        last_error: None,
    }
}

fn sample_network() -> NetworkConfig {
    NetworkConfig {
        log: witness_core::LogInfo {
            origin: "example.org/log".into(),
            public_key: witness_core::encode_public_key(&witness_core::generate_keypair().1),
        },
        id: "net".to_string(),
        key_epoch: 1,
        witnesses: vec![WitnessInfo {
            id: "w1".to_string(),
            pubkey: "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c".to_string(),
            endpoint: "http://localhost:1".to_string(),
            auth_token: None,
        }],
        threshold: 1,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    }
}

async fn spawn_server(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

#[tokio::test]
async fn evidence_get_preserves_receipt_bytes_and_binds_response_to_requested_hash() {
    let package = EvidencePackage {
        format: EVIDENCE_PACKAGE_FORMAT.into(),
        document: DocumentEvidence {
            sha256: HASH,
            evidence_record: vec![1, 2, 3],
        },
        receipt: ReceiptEvidence {
            content: b"{  }\n".to_vec(),
            sha256: [5; 32],
            evidence_record: vec![4, 5, 6],
        },
        proof_bundle: None,
        key_history: KeyHistory::single(sample_network().verification_config().unwrap()),
    };
    let url = spawn_server(Router::new().route(
        "/v1/evidence/:hash",
        get(move |Path(hash): Path<String>| {
            let package = package.clone();
            async move {
                if hash == hex::encode([0; 32]) {
                    return (StatusCode::NOT_FOUND, "no evidence yet").into_response();
                }
                Json(package).into_response()
            }
        }),
    ))
    .await;
    let client = WitnessClient::new(&url).unwrap();
    assert_eq!(
        client.evidence(HASH).await.unwrap().receipt.content,
        b"{  }\n"
    );
    assert!(matches!(
        client.evidence([1; 32]).await,
        Err(Error::ResponseMismatch { .. })
    ));
    assert!(matches!(
        client.evidence([0; 32]).await,
        Err(Error::NotFound(body)) if body == "no evidence yet"
    ));
}

fn fast_poll() -> PollConfig {
    PollConfig {
        interval: Duration::from_millis(10),
        timeout: Duration::from_secs(5),
        respect_next_attempt_at: false,
    }
}

#[tokio::test]
async fn create_attestation_sends_normal_no_token_request() {
    let expected_hash = hex::encode(HASH);
    let app = Router::new()
        .route(
            "/v1/attestations",
            post(|Json(request): Json<serde_json::Value>| async move {
                assert_eq!(request, serde_json::json!({ "hash": hex::encode(HASH) }));
                Json(pending_job())
            }),
        )
        .route(
            "/v1/attestations/:hash",
            get(move |Path(hash): Path<String>| {
                let expected_hash = expected_hash.clone();
                async move {
                    assert_eq!(hash, expected_hash);
                    Json(pending_job())
                }
            }),
        );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let created = client.create_attestation(HASH).await.unwrap();
    assert_eq!(created.status, AttestationJobStatus::Pending);

    let fetched = client.get_attestation(HASH).await.unwrap();
    assert_eq!(fetched.attestation, created.attestation);
}

#[tokio::test]
async fn job_routes_reject_hash_substitution_and_inconsistent_receipts() {
    let mut wrong_hash = confirmed_job();
    wrong_hash.attestation.hash = [8; 32];
    wrong_hash.signed_attestation.as_mut().unwrap().attestation = wrong_hash.attestation.clone();

    let mut wrong_receipt = confirmed_job();
    // Keep both hashes equal; all the signed tuple fields must match, not just the hash.
    wrong_receipt
        .signed_attestation
        .as_mut()
        .unwrap()
        .attestation
        .sequence += 1;

    for (job, message) in [
        (wrong_hash, "job hash"),
        (wrong_receipt, "signed_attestation.attestation"),
    ] {
        let respond = move || {
            let job = job.clone();
            async move { Json(job) }
        };
        let app = Router::new()
            .route("/v1/attestations", post(respond.clone()))
            .route("/v1/attestations/:hash", get(respond));
        let url = spawn_server(app).await;
        let client = WitnessClient::new(&url).unwrap();

        for error in [
            client.create_attestation(HASH).await.unwrap_err(),
            client.get_attestation(HASH).await.unwrap_err(),
            client
                .wait_for_confirmation(HASH, fast_poll())
                .await
                .unwrap_err(),
        ] {
            assert!(
                matches!(&error, Error::ResponseMismatch { reason } if reason.contains(message)),
                "expected response mismatch for {message}, got {error:?}"
            );
        }
    }
}

#[tokio::test]
async fn wait_for_confirmation_accepted() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls2 = calls.clone();
    let app = Router::new().route(
        "/v1/attestations/:hash",
        get(move |Path(_): Path<String>| {
            let calls = calls2.clone();
            async move {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Json(pending_job())
                } else {
                    Json(confirmed_job())
                }
            }
        }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let signed = client
        .wait_for_confirmation(HASH, fast_poll())
        .await
        .unwrap();
    assert_eq!(signed.attestation.hash, HASH);
}

#[tokio::test]
async fn wait_for_confirmation_failed_job() {
    let app = Router::new().route(
        "/v1/attestations/:hash",
        get(|| async { Json(failed_job()) }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let err = client
        .wait_for_confirmation(HASH, fast_poll())
        .await
        .unwrap_err();
    match err {
        Error::JobFailed {
            hash,
            attempts,
            last_error,
        } => {
            assert_eq!(hash, hex::encode(HASH));
            assert_eq!(attempts, 3);
            assert_eq!(last_error.as_deref(), Some("witness timeout"));
        }
        other => panic!("expected JobFailed, got {other:?}"),
    }
}

#[tokio::test]
async fn wait_for_confirmation_timeout() {
    let app = Router::new().route(
        "/v1/attestations/:hash",
        get(|| async { Json(pending_job()) }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let poll = PollConfig {
        interval: Duration::from_millis(5),
        timeout: Duration::from_millis(50),
        respect_next_attempt_at: false,
    };
    let err = client.wait_for_confirmation(HASH, poll).await.unwrap_err();
    match err {
        Error::ConfirmationTimeout {
            hash, last_status, ..
        } => {
            assert_eq!(hash, hex::encode(HASH));
            assert_eq!(last_status, AttestationJobStatus::Pending);
        }
        other => panic!("expected ConfirmationTimeout, got {other:?}"),
    }
}

#[tokio::test]
async fn wait_for_confirmation_deadline_covers_slow_http_attempt() {
    let app = Router::new().route(
        "/v1/attestations/:hash",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            Json(pending_job())
        }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();
    let poll = PollConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_millis(100),
        respect_next_attempt_at: false,
    };

    let started = tokio::time::Instant::now();
    let err = client.wait_for_confirmation(HASH, poll).await.unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the caller deadline must not wait for the normal 30s request timeout"
    );
    assert!(
        matches!(err, Error::ConfirmationTimeout { .. }),
        "expected ConfirmationTimeout, got {err:?}"
    );
}

#[tokio::test]
async fn wait_for_confirmation_confirmed_without_signatures_is_decode_error() {
    let app = Router::new().route(
        "/v1/attestations/:hash",
        get(|| async { Json(malformed_confirmed_job()) }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let err = client
        .wait_for_confirmation(HASH, fast_poll())
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Decode(_)),
        "expected Decode, got {err:?}"
    );
}

#[tokio::test]
async fn bundle_404_is_not_found() {
    let app = Router::new().route(
        "/v1/bundle/:hash",
        get(|| async { (StatusCode::NOT_FOUND, "not found").into_response() }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let err = client.bundle(HASH).await.unwrap_err();
    assert!(
        matches!(err, Error::NotFound(_)),
        "expected NotFound, got {err:?}"
    );
}

#[tokio::test]
async fn network_and_key_history_fetch() {
    let config = sample_network().verification_config().unwrap();
    let history = witness_core::KeyHistory::single(config.clone());
    let app = Router::new()
        .route("/v1/network", get(move || async move { Json(config) }))
        .route("/v1/key-history", get(move || async move { Json(history) }));
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let fetched = client.network().await.unwrap();
    assert_eq!(fetched.id, "net");

    let history = client.key_history().await.unwrap();
    assert_eq!(history.verify(&fetched).unwrap().current(), &fetched);
}

#[tokio::test]
async fn bundle_response_is_bound_to_requested_hash() {
    let mut signed = confirmed_job().signed_attestation.unwrap();
    signed.attestation.hash = [0; 32];
    let app = Router::new().route(
        "/v1/bundle/:hash",
        get(move || async move {
            Json(witness_core::ProofBundle {
                signed_attestation: signed,
                log_inclusion: None,
            })
        }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();
    assert!(matches!(
        client.bundle(HASH).await,
        Err(Error::HashMismatch { .. })
    ));
    assert!(client.bundle([0; 32]).await.is_ok());
}

#[tokio::test]
async fn verify_remote_posts_to_verify() {
    let app = Router::new().route(
        "/v1/verify",
        post(|Json(_req): Json<VerifyRequest>| async move {
            Json(VerifyResponse {
                valid: true,
                verified_signatures: 1,
                required_signatures: 1,
                signed_at_latest: Some(100),
                message: "ok".to_string(),
            })
        }),
    );
    let url = spawn_server(app).await;
    let client = WitnessClient::new(&url).unwrap();

    let signed = SignedAttestation::new(Attestation {
        hash: HASH,
        timestamp: 100,
        network_id: "network".to_string(),
        sequence: 1,
        key_epoch: 1,
    });
    let resp = client.verify_remote(&signed).await.unwrap();
    assert!(resp.valid);
}
