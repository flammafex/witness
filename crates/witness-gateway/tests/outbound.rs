//! The signer client goes exactly where the configuration points: private
//! hostnames and addresses work, redirects are not followed, and proxy
//! environment variables are ignored.
//!
//! This file holds a single test so the proxy variables it sets cannot race
//! another test.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use axum::{
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    Router,
};
use tokio::net::TcpListener;
use witness_core::{Attestation, WitnessInfo};
use witness_gateway::node_client::NodeClient;

/// A local server that answers every request with `respond` and counts them.
struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
}

impl Server {
    async fn start<F>(respond: F) -> Self
    where
        F: Fn() -> Response + Clone + Send + Sync + 'static,
    {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().fallback(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let response = respond();
            async move { response }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { port, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

fn witness(endpoint: String) -> WitnessInfo {
    WitnessInfo {
        id: "signer-1".into(),
        pubkey: "00".repeat(32),
        endpoint,
        auth_token: Some("signer-token".into()),
    }
}

fn attestation() -> Attestation {
    Attestation {
        hash: [7; 32],
        timestamp: 1,
        network_id: "test-net".into(),
        sequence: 0,
        key_epoch: 1,
    }
}

#[tokio::test]
async fn signer_client_goes_only_to_the_configured_url() {
    let proxy = Server::start(|| StatusCode::BAD_GATEWAY.into_response()).await;
    let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        std::env::set_var(name, &proxy_url);
    }
    std::env::remove_var("NO_PROXY");
    std::env::remove_var("no_proxy");

    let client = NodeClient::new();

    // Accepted: a hostname that resolves to a private address, as Docker
    // Compose service names do, and an address literal.
    let signer = Server::start(|| StatusCode::OK.into_response()).await;
    assert!(
        client
            .health_check(&witness(format!("http://localhost:{}", signer.port)))
            .await
    );
    assert!(
        client
            .health_check(&witness(format!("http://127.0.0.1:{}", signer.port)))
            .await
    );
    assert_eq!(signer.hits(), 2);

    // Rejected: a signer cannot forward the request and its bearer token
    // to another server with a redirect.
    let elsewhere = Server::start(|| StatusCode::OK.into_response()).await;
    let target = format!("http://127.0.0.1:{}/v1/sign", elsewhere.port);
    let redirector = Server::start(move || Redirect::temporary(&target).into_response()).await;
    let error = client
        .request_signature(
            &witness(format!("http://127.0.0.1:{}", redirector.port)),
            &attestation(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("307"), "{error:#}");
    assert_eq!(redirector.hits(), 1);
    assert_eq!(elsewhere.hits(), 0);

    // Rejected: nothing went through the proxy from the environment.
    assert_eq!(proxy.hits(), 0);
}
