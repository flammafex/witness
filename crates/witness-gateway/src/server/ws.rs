use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{
        ws::{CloseFrame, Message, WebSocket},
        State, WebSocketUpgrade,
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast;

use super::{AttestationEvent, CoreState};

/// WebSocket endpoint for attestation events.
///
/// Upgrades to a WebSocket connection. The full protocol (auth handshake,
/// 5s window, close code 4001, `AttestationEvent` schema) is documented in
/// `docs/asyncapi.yaml`.
//
// There is no unauthenticated mode: when `WITNESS_WS_AUTH_TOKEN` is not
// configured the endpoint is disabled and the upgrade request is rejected
// outright, so a rejected upgrade never exposes attestation metadata to an
// anonymous subscriber. (Kept out of the doc comment above so the generated
// OpenAPI description stays in sync with docs/openapi.yaml.)
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/ws/events",
    responses(
        (status = 101, description = "Switching Protocols: WebSocket upgrade. See docs/asyncapi.yaml for the event protocol.")
    )
))]
pub(super) async fn ws_events_handler(
    ws: WebSocketUpgrade,
    State(state): State<CoreState>,
) -> Response {
    let Some(token) = state.ws_auth_token.clone() else {
        tracing::warn!("Rejecting WebSocket upgrade: WITNESS_WS_AUTH_TOKEN is not configured");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "WebSocket disabled" })),
        )
            .into_response();
    };

    ws.on_upgrade(move |socket| handle_ws_connection(socket, state.event_tx.subscribe(), token))
        .into_response()
}

// ============================================================================
// WebSocket handler
// ============================================================================

pub(super) async fn handle_ws_connection(
    socket: WebSocket,
    mut event_rx: broadcast::Receiver<AttestationEvent>,
    required_token: Arc<str>,
) {
    let (mut sender, mut receiver) = socket.split();

    tracing::info!("WebSocket client connected");

    // First-message authentication: always challenge the client before
    // forwarding any events. The protocol shape is unchanged; only the
    // tokenless bypass is gone.
    if sender
        .send(Message::Text(r#"{"type":"auth_required"}"#.to_string()))
        .await
        .is_err()
    {
        return;
    }

    let auth_msg = tokio::time::timeout(Duration::from_secs(5), receiver.next()).await;

    match auth_msg {
        Ok(Some(Ok(Message::Text(text)))) => {
            let provided = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v.get("token").and_then(|t| t.as_str()).map(str::to_owned));

            if !provided
                .as_deref()
                .map(|t| witness_core::constant_time_eq(t, &required_token))
                .unwrap_or(false)
            {
                tracing::warn!("WebSocket client failed authentication");
                let _ = sender
                    .send(Message::Close(Some(CloseFrame {
                        code: 4001,
                        reason: "Unauthorized".into(),
                    })))
                    .await;
                return;
            }
            tracing::info!("WebSocket client authenticated");
        }
        _ => {
            tracing::warn!("WebSocket auth timeout or protocol error");
            return;
        }
    }

    let send_task = tokio::spawn(async move {
        while let Ok(event) = event_rx.recv().await {
            match serde_json::to_string(&event) {
                Ok(json) => {
                    if sender.send(Message::Text(json)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Failed to serialize event: {}", e);
                }
            }
        }
    });

    while let Some(msg) = receiver.next().await {
        match msg {
            Ok(Message::Close(_)) => {
                tracing::info!("WebSocket client sent close frame");
                break;
            }
            Ok(Message::Ping(data)) => {
                tracing::debug!("Received ping: {:?}", data);
            }
            Err(e) => {
                tracing::debug!("WebSocket receive error: {}", e);
                break;
            }
            _ => {}
        }
    }

    send_task.abort();
    tracing::info!("WebSocket client disconnected");
}
