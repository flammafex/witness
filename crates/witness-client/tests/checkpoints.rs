use axum::{routing::get, Json, Router};
use serde_json::json;
use sha2::{Digest, Sha256};
use witness_client::{Error, WitnessClient};
use witness_core::{note::Note, Checkpoint};

#[tokio::test]
async fn checkpoint_routes_use_notes_and_bind_requested_size() {
    let checkpoint = Checkpoint {
        origin: "example.org/log".into(),
        tree_size: 7,
        root_hash: [42; 32],
    };
    let (key, _) = witness_core::generate_keypair();
    let note = Note {
        text: checkpoint.to_note_text(),
        signatures: vec![witness_core::log_signature(&checkpoint, &key)],
    }
    .format();
    let latest = note.clone();
    let historical = note.clone();
    let mismatched = note.clone();
    let monitored = note.clone();
    let path = format!(
        "/{}/checkpoint",
        hex::encode(Sha256::digest(checkpoint.origin.as_bytes()))
    );
    let app = Router::new()
        .route(
            "/v1/log/checkpoint",
            get(move || async move { Json(json!({"checkpoint": latest})) }),
        )
        .route(
            "/v1/log/checkpoint/7",
            get(move || async move { Json(json!({"checkpoint": historical})) }),
        )
        .route(
            "/v1/log/checkpoint/8",
            get(move || async move { Json(json!({"checkpoint": mismatched})) }),
        )
        .route(&path, get(move || async move { monitored }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = WitnessClient::new(&url).unwrap();
    assert_eq!(client.checkpoint().await.unwrap(), note);
    assert_eq!(client.checkpoint_at_size(7).await.unwrap(), note);
    assert!(matches!(
        client.checkpoint_at_size(8).await,
        Err(Error::ResponseMismatch { .. })
    ));
    assert!(matches!(
        client.checkpoint_at_size(9).await,
        Err(Error::NotFound(_))
    ));
    assert_eq!(
        client
            .signer_checkpoint(&url, &checkpoint.origin)
            .await
            .unwrap(),
        note
    );
    assert!(matches!(
        client.signer_checkpoint(&url, "unknown").await,
        Err(Error::NotFound(_))
    ));
}
