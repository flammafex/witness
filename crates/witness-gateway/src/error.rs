use axum::{http::StatusCode, response::IntoResponse, Json};

use crate::storage::ReserveJobError;

pub enum AppError {
    InvalidHash,
    InvalidConsistencyRange,
    NotFound,
    NoEvidenceYet,
    InvalidSignature,
    InsufficientSignatures { got: usize, required: usize },
    InternalError,
    Unauthorized,
    RateLimited,
    ActiveJobCapacity,
    DatabaseError(sqlx::Error),
    Other(anyhow::Error),
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError::DatabaseError(e)
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError::Other(e)
    }
}

impl From<ReserveJobError> for AppError {
    fn from(error: ReserveJobError) -> Self {
        match error {
            ReserveJobError::Capacity => AppError::ActiveJobCapacity,
            ReserveJobError::Database(error) => AppError::DatabaseError(error),
            ReserveJobError::Other(error) => AppError::Other(error),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let (status, message) = match self {
            AppError::InvalidHash => (StatusCode::BAD_REQUEST, "Invalid hash format".to_string()),
            AppError::InvalidConsistencyRange => (
                StatusCode::BAD_REQUEST,
                "Expected 1 <= first <= second <= closed log size".to_string(),
            ),
            AppError::NotFound => (StatusCode::NOT_FOUND, "Attestation not found".to_string()),
            AppError::NoEvidenceYet => {
                return (
                    StatusCode::NOT_FOUND,
                    [(axum::http::header::CACHE_CONTROL, "no-store")],
                    Json(serde_json::json!({ "error": "No evidence yet for this hash" })),
                )
                    .into_response();
            }
            AppError::InvalidSignature => {
                (StatusCode::BAD_REQUEST, "Invalid signature".to_string())
            }
            AppError::InsufficientSignatures { got, required } => {
                tracing::error!(
                    "Insufficient signatures: got {}, required {}",
                    got,
                    required
                );
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Service temporarily unavailable".to_string(),
                )
            }
            AppError::InternalError => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error".to_string(),
            ),
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized".to_string()),
            AppError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests".to_string(),
            ),
            AppError::ActiveJobCapacity => {
                let mut response = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "Active job capacity exhausted" })),
                )
                    .into_response();
                response.headers_mut().insert(
                    axum::http::header::RETRY_AFTER,
                    axum::http::HeaderValue::from_static("1"),
                );
                return response;
            }
            AppError::DatabaseError(e) => {
                tracing::error!("Database error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Database error".to_string(),
                )
            }
            AppError::Other(e) => {
                tracing::error!("Error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal error".to_string(),
                )
            }
        };

        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}
