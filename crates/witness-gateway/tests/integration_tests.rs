use axum::{routing::get, routing::post, Json, Router};
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use witness_core::{
    encode_public_key, generate_keypair, sign_attestation, NetworkConfig, SignRequest,
    SignResponse, SignatureScheme, WitnessInfo,
};
use witness_gateway::node_client::NodeClient;
use witness_gateway::reconciler::{AttestationWorker, Reconciler};
use witness_gateway::server::{GatewayServer, ReadRateLimits};
use witness_gateway::storage::Storage;
use witness_gateway::AttestationJobPolicy;

#[test]
fn bls_network_config_is_rejected_by_core() {
    let config = serde_json::json!({
        "id": "test-network",
        "witnesses": [],
        "threshold": 1,
        "signature_scheme": "bls"
    });

    assert!(serde_json::from_value::<NetworkConfig>(config).is_err());
}

fn get_metrics_handle() -> metrics_exporter_prometheus::PrometheusHandle {
    static HANDLE: std::sync::OnceLock<metrics_exporter_prometheus::PrometheusHandle> =
        std::sync::OnceLock::new();
    HANDLE
        .get_or_init(|| {
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .install_recorder()
                .expect("failed to install metrics recorder")
        })
        .clone()
}

fn unlimited_read_limits() -> ReadRateLimits {
    ReadRateLimits {
        attestation_poll_rps: 0,
        attestation_poll_burst: 0,
        read_rps: 0,
        read_burst: 0,
    }
}

struct TestApp {
    client: reqwest::Client,
    gateway_url: String,
    cancel: CancellationToken,
    storage: Arc<Storage>,
}

impl TestApp {
    async fn new() -> Self {
        Self::new_with_worker(true).await
    }

    async fn new_with_worker(start_worker: bool) -> Self {
        Self::new_with_options(start_worker, true).await
    }

    async fn new_with_options(start_worker: bool, valid_witness_signature: bool) -> Self {
        Self::new_with_limits(start_worker, valid_witness_signature, None, 600, Vec::new()).await
    }

    async fn new_with_limits(
        start_worker: bool,
        valid_witness_signature: bool,
        job_policy: Option<AttestationJobPolicy>,
        global_rate_limit_per_minute: u32,
        trusted_proxies: Vec<IpNet>,
    ) -> Self {
        Self::new_with_full_options(
            start_worker,
            valid_witness_signature,
            job_policy,
            global_rate_limit_per_minute,
            trusted_proxies,
            None,
            unlimited_read_limits(),
        )
        .await
    }

    async fn new_with_ws_token(ws_auth_token: Option<String>) -> Self {
        Self::new_with_full_options(
            true,
            true,
            None,
            600,
            Vec::new(),
            ws_auth_token,
            unlimited_read_limits(),
        )
        .await
    }

    async fn new_with_read_limits(read_rate_limits: ReadRateLimits) -> Self {
        Self::new_with_full_options(true, true, None, 600, Vec::new(), None, read_rate_limits).await
    }

    async fn new_with_full_options(
        start_worker: bool,
        valid_witness_signature: bool,
        job_policy: Option<AttestationJobPolicy>,
        global_rate_limit_per_minute: u32,
        trusted_proxies: Vec<IpNet>,
        ws_auth_token: Option<String>,
        read_rate_limits: ReadRateLimits,
    ) -> Self {
        let (signing_key, verifying_key) = generate_keypair();
        let signing_key = Arc::new(signing_key);

        let witness_cancel = CancellationToken::new();
        let witness_cancel_clone = witness_cancel.clone();
        let sk = signing_key.clone();

        let (port_tx, port_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/v1/sign",
                    post(move |Json(req): Json<SignRequest>| {
                        let sk = sk.clone();
                        async move {
                            let signature = if valid_witness_signature {
                                sign_attestation(&req.attestation, sk.as_ref())
                            } else {
                                vec![0; 64]
                            };
                            Json(SignResponse {
                                witness_id: "test-witness-1".to_string(),
                                signature,
                            })
                        }
                    }),
                )
                .route("/health", get(|| async { "ok" }));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let _ = port_tx.send(port);

            axum::serve(listener, app)
                .with_graceful_shutdown(async move { witness_cancel_clone.cancelled().await })
                .await
                .unwrap();
        });

        let witness_port = port_rx.await.unwrap();

        let gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gateway_port = gateway_listener.local_addr().unwrap().port();
        drop(gateway_listener);

        let network_config = Arc::new(NetworkConfig {
            id: "test-network".to_string(),
            witnesses: vec![WitnessInfo {
                id: "test-witness-1".to_string(),
                pubkey: encode_public_key(&verifying_key),
                endpoint: format!("http://127.0.0.1:{}", witness_port),
                auth_token: Some("test-auth-token".to_string()),
            }],
            threshold: 1,
            signature_scheme: SignatureScheme::Ed25519,
            federation: Default::default(),
            external_anchors: Default::default(),
            federation_peers: vec![],
        });

        let storage = Arc::new(match job_policy {
            Some(policy) => Storage::new_with_policy("sqlite::memory:", policy)
                .await
                .expect("failed to create storage"),
            None => Storage::new("sqlite::memory:")
                .await
                .expect("failed to create storage"),
        });
        storage.migrate().await.expect("failed to migrate storage");

        let (event_tx, _) = tokio::sync::broadcast::channel(256);

        let server = GatewayServer::new_with_global_limit(
            network_config.clone(),
            storage.clone(),
            get_metrics_handle(),
            ws_auth_token,
            None,
            trusted_proxies,
            global_rate_limit_per_minute,
        )
        .with_event_sender(event_tx.clone())
        .with_read_rate_limits(read_rate_limits);

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        if start_worker {
            let worker = AttestationWorker::new(
                network_config,
                storage.clone(),
                Arc::new(NodeClient::new()),
            )
            .with_event_tx(event_tx.clone());
            tokio::spawn(Reconciler::new(worker, cancel.clone()).run());
        }

        let handle = tokio::spawn(async move {
            server
                .run("127.0.0.1", gateway_port, None, None, cancel_clone)
                .await
        });

        let gateway_url = format!("http://127.0.0.1:{}", gateway_port);
        for _ in 0..100 {
            if handle.is_finished() {
                panic!("Gateway server failed to start on port {}", gateway_port);
            }
            if reqwest::get(format!("{}/health", gateway_url))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Self {
            client: reqwest::Client::new(),
            gateway_url,
            cancel,
            storage,
        }
    }

    async fn post_attestation(&self, hash: &str) -> reqwest::Response {
        self.post_attestation_with_xff(hash, None).await
    }

    async fn post_attestation_with_xff(
        &self,
        hash: &str,
        x_forwarded_for: Option<&str>,
    ) -> reqwest::Response {
        let mut request = self
            .client
            .post(format!("{}/v1/attestations", self.gateway_url))
            .json(&serde_json::json!({ "hash": hash }));
        if let Some(x_forwarded_for) = x_forwarded_for {
            request = request.header("x-forwarded-for", x_forwarded_for);
        }
        request
            .send()
            .await
            .expect("failed to send attestation request")
    }

    async fn post_attestation_body(&self, body: serde_json::Value) -> reqwest::Response {
        self.client
            .post(format!("{}/v1/attestations", self.gateway_url))
            .json(&body)
            .send()
            .await
            .expect("failed to send attestation request")
    }

    async fn get_attestation(&self, hash: &str) -> reqwest::Response {
        self.client
            .get(format!("{}/v1/attestations/{}", self.gateway_url, hash))
            .send()
            .await
            .expect("failed to get attestation job")
    }

    async fn wait_confirmed(&self, hash: &str) -> serde_json::Value {
        for _ in 0..200 {
            let response = self.get_attestation(hash).await;
            if response.status().is_success() {
                let body: serde_json::Value = response.json().await.unwrap();
                if body["status"] == "confirmed" {
                    return body;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("attestation job did not confirm")
    }

    fn ws_url(&self) -> String {
        format!(
            "{}/ws/events",
            self.gateway_url.replacen("http://", "ws://", 1)
        )
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[tokio::test]
async fn test_submit_attestation() {
    let app = TestApp::new().await;

    let hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    let response = app.post_attestation(hash).await;

    let status = response.status();
    let body_text = response.text().await.unwrap();
    assert_eq!(status, 202, "Expected 202 Accepted, got {:?}", body_text);
    let body: serde_json::Value = serde_json::from_str(&body_text).unwrap();
    assert_eq!(body["status"], "pending");
    assert_eq!(body["attestation"]["hash"], hash);
    assert!(body.get("signed_attestation").is_none());

    let body = app.wait_confirmed(hash).await;
    assert_eq!(body["signed_attestation"]["attestation"]["hash"], hash);
    assert!(
        body["signed_attestation"]["signatures"]["signatures"][0]["signature"]
            .as_str()
            .is_some_and(|signature| signature
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())),
        "signature should be canonical lowercase hex"
    );
}

#[tokio::test]
async fn test_get_attestation_status() {
    let app = TestApp::new().await;
    let hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    let response = app.post_attestation(hash).await;
    assert_eq!(response.status(), 202);
    app.wait_confirmed(hash).await;

    let response = app.get_attestation(hash).await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["status"], "confirmed");
}

#[tokio::test]
async fn test_submit_duplicate() {
    let app = TestApp::new().await;
    let hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    let first = app.post_attestation(hash).await;
    assert_eq!(first.status(), 202);
    let first: serde_json::Value = first.json().await.unwrap();

    let duplicate = app.post_attestation(hash).await;
    assert_eq!(duplicate.status(), 202);
    let duplicate: serde_json::Value = duplicate.json().await.unwrap();
    assert_eq!(duplicate["attestation"], first["attestation"]);

    app.wait_confirmed(hash).await;
    let confirmed_duplicate = app.post_attestation(hash).await;
    assert_eq!(confirmed_duplicate.status(), 200);
    let body: serde_json::Value = confirmed_duplicate.json().await.unwrap();
    assert_eq!(body["status"], "confirmed");
}

#[tokio::test]
async fn legacy_freebird_token_is_rejected_by_attestation_handler() {
    let app = TestApp::new_with_worker(false).await;
    let response = app
        .post_attestation_body(serde_json::json!({
            "hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
            "freebird_token": { "token_b64": "legacy" }
        }))
        .await;

    assert_eq!(response.status(), 422);
}

#[tokio::test]
async fn active_capacity_returns_503_and_preserves_duplicate_lookup() {
    let policy = AttestationJobPolicy::new(1_000, 1, 1).unwrap();
    let app = TestApp::new_with_limits(false, true, Some(policy), 100, Vec::new()).await;
    let first_hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    let second_hash = "b591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    let first = app.post_attestation(first_hash).await;
    assert_eq!(first.status(), 202);
    let first: serde_json::Value = first.json().await.unwrap();

    let duplicate = app.post_attestation(first_hash).await;
    assert_eq!(duplicate.status(), 202);
    let duplicate: serde_json::Value = duplicate.json().await.unwrap();
    assert_eq!(duplicate["attestation"], first["attestation"]);

    let capacity = app.post_attestation(second_hash).await;
    assert_eq!(capacity.status(), 503);
    assert_eq!(capacity.headers().get("retry-after").unwrap(), "1");
}

#[tokio::test]
async fn configurable_global_attestation_quota_returns_429() {
    let app = TestApp::new_with_limits(false, true, None, 1, Vec::new()).await;

    assert_eq!(
        app.post_attestation("a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e")
            .await
            .status(),
        202
    );
    assert_eq!(
        app.post_attestation("b591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e")
            .await
            .status(),
        429
    );
}

#[tokio::test]
async fn per_ip_attestation_quota_is_enforced() {
    let app = TestApp::new_with_limits(false, true, None, 100, Vec::new()).await;

    for index in 0..30 {
        let response = app.post_attestation(&format!("{index:064x}")).await;
        assert_eq!(response.status(), 202, "request {index} should be accepted");
    }

    let exhausted_hash = format!("{:064x}", 31);
    assert_eq!(app.post_attestation(&exhausted_hash).await.status(), 429);
}

#[tokio::test]
async fn trusted_xff_is_used_only_for_trusted_immediate_peers() {
    let trusted_proxy: IpNet = "127.0.0.0/8".parse().unwrap();
    let trusted_app = TestApp::new_with_limits(false, true, None, 100, vec![trusted_proxy]).await;

    for index in 0..30 {
        let response = trusted_app
            .post_attestation_with_xff(&format!("{index:064x}"), Some("198.51.100.1"))
            .await;
        assert_eq!(
            response.status(),
            202,
            "trusted request {index} should be accepted"
        );
    }
    let trusted_new_hash = format!("{:064x}", 30);
    assert_eq!(
        trusted_app
            .post_attestation_with_xff(&trusted_new_hash, Some("198.51.100.2"))
            .await
            .status(),
        202,
        "a trusted XFF client change should select a new keyed limiter bucket"
    );

    let untrusted_app = TestApp::new_with_limits(false, true, None, 100, Vec::new()).await;
    for index in 0..30 {
        let response = untrusted_app
            .post_attestation_with_xff(&format!("{index:064x}"), Some("198.51.100.1"))
            .await;
        assert_eq!(
            response.status(),
            202,
            "untrusted request {index} should be accepted"
        );
    }
    let untrusted_spoof_hash = format!("{:064x}", 30);
    assert_eq!(
        untrusted_app
            .post_attestation_with_xff(&untrusted_spoof_hash, Some("198.51.100.2"))
            .await
            .status(),
        429,
        "an untrusted peer must not spoof a new client identity with XFF"
    );
}

#[tokio::test]
async fn legacy_timestamp_routes_are_removed() {
    let app = TestApp::new().await;
    let hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(
        app.client
            .post(format!("{}/v1/timestamp", app.gateway_url))
            .json(&serde_json::json!({ "hash": hash }))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        app.client
            .get(format!("{}/v1/timestamp/{hash}", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn federation_anchor_route_is_removed() {
    let app = TestApp::new().await;
    assert_eq!(
        app.client
            .post(format!("{}/v1/federation/anchor", app.gateway_url))
            .json(&serde_json::json!({ "batch": {} }))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn pending_jobs_cannot_return_proofs_or_bundles() {
    let app = TestApp::new_with_worker(false).await;
    let hash = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.post_attestation(hash).await.status(), 202);
    assert_eq!(
        app.client
            .get(format!("{}/v1/proof/{hash}", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        app.client
            .get(format!("{}/v1/bundle/{hash}", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn confirmed_batched_job_preserves_proof_and_bundle_behavior() {
    let app = TestApp::new().await;
    let hash = "d591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.post_attestation(hash).await.status(), 202);
    app.wait_confirmed(hash).await;
    let hash_array: [u8; 32] = hex::decode(hash).unwrap().try_into().unwrap();
    let leaves = vec![hash_array];
    let batch = witness_core::AttestationBatch {
        id: 0,
        network_id: "test-network".to_string(),
        merkle_root: witness_core::MerkleTree::new(leaves.clone()).root(),
        period_start: 1,
        period_end: 2,
        attestation_count: 1,
    };
    app.storage.store_batch(&batch, &leaves).await.unwrap();

    let proof = app
        .client
        .get(format!("{}/v1/proof/{hash}", app.gateway_url))
        .send()
        .await
        .unwrap();
    assert_eq!(proof.status(), 200);
    let proof: serde_json::Value = proof.json().await.unwrap();
    assert_eq!(proof["hash"], hash);
    assert_eq!(proof["index"], 0);

    let bundle = app
        .client
        .get(format!("{}/v1/bundle/{hash}", app.gateway_url))
        .send()
        .await
        .unwrap();
    assert_eq!(bundle.status(), 200);
    let bundle: witness_core::ProofBundle = bundle.json().await.unwrap();
    assert_eq!(bundle.signed_attestation.attestation.hash, hash_array);
    assert!(bundle.batch_inclusion.is_some());
}

#[tokio::test]
async fn non_power_of_two_proof_includes_tree_size_for_position_aware_verification() {
    let app = TestApp::new().await;
    let hashes = [
        "e591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
        "f591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
        "0591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
    ];

    for hash in hashes {
        assert_eq!(app.post_attestation(hash).await.status(), 202);
        app.wait_confirmed(hash).await;
    }

    let leaves: Vec<[u8; 32]> = hashes
        .iter()
        .map(|hash| hex::decode(hash).unwrap().try_into().unwrap())
        .collect();
    let generated = witness_core::MerkleTree::new(leaves.clone())
        .inclusion_proof(1)
        .unwrap();
    let batch = witness_core::AttestationBatch {
        id: 0,
        network_id: "test-network".to_string(),
        merkle_root: generated.root,
        period_start: 1,
        period_end: 2,
        attestation_count: leaves.len() as u64,
    };
    let batch_id = app.storage.store_batch(&batch, &leaves).await.unwrap();

    let response = app
        .client
        .get(format!("{}/v1/proof/{}", app.gateway_url, hashes[1]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response: witness_core::MerkleProofResponse = response.json().await.unwrap();

    assert_eq!(response.batch_id, batch_id as u64);
    assert_eq!(response.index, generated.leaf_index as usize);
    assert_eq!(response.tree_size, generated.tree_size);
    assert_eq!(response.tree_size, batch.attestation_count);

    let leaf: [u8; 32] = hex::decode(&response.hash).unwrap().try_into().unwrap();
    let siblings: Vec<[u8; 32]> = response
        .proof
        .iter()
        .map(|sibling| hex::decode(sibling).unwrap().try_into().unwrap())
        .collect();
    let root: [u8; 32] = hex::decode(&response.merkle_root)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(witness_core::merkle::verify_inclusion(
        &leaf,
        response.index as u64,
        response.tree_size,
        &siblings,
        &root,
    ));
}

#[tokio::test]
async fn invalid_quorum_is_visible_as_retryable_api_state() {
    let app = TestApp::new_with_options(true, false).await;
    let hash = "b591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.post_attestation(hash).await.status(), 202);
    for _ in 0..200 {
        let response = app.get_attestation(hash).await;
        let body: serde_json::Value = response.json().await.unwrap();
        if body["status"] == "retryable" {
            assert!(body.get("signed_attestation").is_none());
            assert!(body["attempts"].as_u64().unwrap() >= 1);
            assert!(body["next_attempt_at"].as_u64().is_some());
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("invalid quorum never became API-visible retryable state");
}

#[tokio::test]
async fn test_cors_headers() {
    let app = TestApp::new().await;

    let response = app
        .client
        .get(format!("{}/v1/config", app.gateway_url))
        .header("Origin", "http://example.com")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert!(
        response
            .headers()
            .contains_key("access-control-allow-origin"),
        "Expected CORS Access-Control-Allow-Origin header"
    );
}

#[tokio::test]
async fn test_body_limit() {
    let app = TestApp::new().await;

    let large_payload = serde_json::json!({
        "hash": "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e",
        "data": "x".repeat(70_000)
    });

    let response = app
        .client
        .post(format!("{}/v1/attestations", app.gateway_url))
        .json(&large_payload)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 413);
}

// ============================================================================
// WebSocket event stream
// ============================================================================

type GatewaySocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn next_json(socket: &mut GatewaySocket) -> serde_json::Value {
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("timed out waiting for a websocket message")
        .expect("websocket stream ended without a message")
        .expect("websocket read error");
    match message {
        Message::Text(text) => serde_json::from_str(&text).expect("websocket frame must be JSON"),
        other => panic!("expected a text frame, got {other:?}"),
    }
}

/// Connect and complete the first-message `auth_required` handshake.
async fn connect_authenticated(url: &str, token: &str) -> GatewaySocket {
    let (mut socket, _) = tokio_tungstenite::connect_async(url)
        .await
        .expect("websocket handshake failed");
    let challenge = next_json(&mut socket).await;
    assert_eq!(challenge["type"], "auth_required");
    socket
        .send(Message::Text(
            serde_json::json!({ "token": token }).to_string(),
        ))
        .await
        .unwrap();
    socket
}

#[tokio::test]
async fn websocket_upgrade_is_rejected_without_configured_token() {
    let app = TestApp::new_with_ws_token(None).await;

    let error = tokio_tungstenite::connect_async(app.ws_url())
        .await
        .expect_err("accepting an upgrade without a configured token must be rejected");

    match error {
        tokio_tungstenite::tungstenite::Error::Http(response) => {
            assert_eq!(
                response.status(),
                503,
                "a disabled WebSocket endpoint must reject the upgrade with 503"
            )
        }
        other => panic!("expected an HTTP rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn websocket_rejects_wrong_token_with_close_code_4001() {
    let app = TestApp::new_with_ws_token(Some("ws-secret".to_string())).await;

    let (mut socket, _) = tokio_tungstenite::connect_async(app.ws_url())
        .await
        .expect("websocket handshake failed");
    let challenge = next_json(&mut socket).await;
    assert_eq!(challenge["type"], "auth_required");

    socket
        .send(Message::Text(
            serde_json::json!({ "token": "wrong-token" }).to_string(),
        ))
        .await
        .unwrap();

    let close = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Close(frame))) => break frame,
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => break None,
            }
        }
    })
    .await
    .expect("timed out waiting for the unauthorized close frame")
    .expect("server must send a close frame after a bad token");

    assert_eq!(
        close.code,
        tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Library(4001)
    );
}

#[tokio::test]
async fn websocket_receives_confirmed_attestation_event_after_authentication() {
    let app = TestApp::new_with_ws_token(Some("ws-secret".to_string())).await;
    let mut socket = connect_authenticated(&app.ws_url(), "ws-secret").await;

    let hash = "c591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.post_attestation(hash).await.status(), 202);

    let event = next_json(&mut socket).await;
    assert_eq!(event["type"], "attestation");
    assert_eq!(event["hash"], hash);
    assert!(event["timestamp"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn websocket_does_not_broadcast_job_creation() {
    // No worker: the job stays pending, so no confirmed event may ever fire.
    let app = TestApp::new_with_full_options(
        false,
        true,
        None,
        600,
        Vec::new(),
        Some("ws-secret".to_string()),
        unlimited_read_limits(),
    )
    .await;
    let mut socket = connect_authenticated(&app.ws_url(), "ws-secret").await;

    let hash = "d591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.post_attestation(hash).await.status(), 202);

    let result = tokio::time::timeout(Duration::from_millis(300), socket.next()).await;
    assert!(
        result.is_err(),
        "a reserved-but-unconfirmed job must not be broadcast"
    );
}

// ============================================================================
// /v1 GET read rate limits
// ============================================================================

#[tokio::test]
async fn read_rate_limit_returns_429_with_retry_after() {
    let app = TestApp::new_with_read_limits(ReadRateLimits {
        attestation_poll_rps: 0,
        attestation_poll_burst: 0,
        read_rps: 1,
        read_burst: 1,
    })
    .await;

    let first = app
        .client
        .get(format!("{}/v1/config", app.gateway_url))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);

    let limited = app
        .client
        .get(format!("{}/v1/config", app.gateway_url))
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);
    let retry_after = limited
        .headers()
        .get("retry-after")
        .expect("429 must carry Retry-After")
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(retry_after >= 1);
}

#[tokio::test]
async fn read_rate_limit_exempts_health_metrics_and_post_routes() {
    let app = TestApp::new_with_read_limits(ReadRateLimits {
        attestation_poll_rps: 0,
        attestation_poll_burst: 0,
        read_rps: 1,
        read_burst: 1,
    })
    .await;

    // Drain the single token available to /v1/config so the buckets are empty.
    assert_eq!(
        app.client
            .get(format!("{}/v1/config", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        app.client
            .get(format!("{}/v1/config", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        429
    );

    for _ in 0..5 {
        assert_eq!(
            app.client
                .get(format!("{}/health", app.gateway_url))
                .send()
                .await
                .unwrap()
                .status(),
            200,
            "/health must stay exempt"
        );
        assert_eq!(
            app.client
                .get(format!("{}/metrics", app.gateway_url))
                .send()
                .await
                .unwrap()
                .status(),
            200,
            "/metrics must stay exempt"
        );
    }

    assert_eq!(
        app.post_attestation("a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e")
            .await
            .status(),
        202,
        "POST routes are outside the read limiter"
    );
}

#[tokio::test]
async fn read_rate_limit_disabled_by_zero_is_unlimited() {
    let app = TestApp::new_with_read_limits(unlimited_read_limits()).await;

    for index in 0..20 {
        assert_eq!(
            app.client
                .get(format!("{}/v1/config", app.gateway_url))
                .send()
                .await
                .unwrap()
                .status(),
            200,
            "request {index} must not be limited when the class is disabled"
        );
    }
}

#[tokio::test]
async fn attestation_poll_and_other_reads_use_separate_rate_limit_classes() {
    let app = TestApp::new_with_read_limits(ReadRateLimits {
        attestation_poll_rps: 1,
        attestation_poll_burst: 1,
        read_rps: 0,
        read_burst: 0,
    })
    .await;

    let hash = "b591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";
    assert_eq!(app.get_attestation(hash).await.status(), 404);
    assert_eq!(app.get_attestation(hash).await.status(), 429);

    assert_eq!(
        app.client
            .get(format!("{}/v1/config", app.gateway_url))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "other /v1 reads have their own (here disabled) bucket"
    );
}
