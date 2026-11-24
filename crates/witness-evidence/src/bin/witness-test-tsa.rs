//! Test-only HTTP time-stamp authority.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use clap::Parser;
use witness_evidence::testing::{TestPki, TestPkiOptions, ROOT_PEM_FILE};

#[derive(Parser)]
#[command(about = "TEST ONLY: RFC 3161 time-stamp authority with a local untrusted CA")]
struct Args {
    #[arg(long)]
    listen: SocketAddr,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long, default_value_t = 31_536_000)]
    tsa_validity_secs: u64,
    #[arg(long, default_value_t = 0, allow_negative_numbers = true)]
    clock_offset_secs: i64,
}

struct App {
    pki: TestPki,
    clock_offset_secs: i64,
}

fn wall_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl App {
    fn now(&self) -> Result<u64, StatusCode> {
        wall_time()
            .checked_add_signed(self.clock_offset_secs)
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

async fn timestamp(State(state): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let accepts_query = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/timestamp-query")
        });
    if !accepts_query {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let now = match state.now() {
        Ok(now) => now,
        Err(status) => return status.into_response(),
    };
    match state.pki.issue(&body, now) {
        Ok(reply) => (
            [(header::CONTENT_TYPE, "application/timestamp-reply")],
            reply,
        )
            .into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn crl(State(state): State<Arc<App>>) -> Result<Response, StatusCode> {
    let now = state.now()?;
    let next = now
        .checked_add(3600)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let body = state
        .pki
        .crl(now, next, &[])
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/pkix-crl"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

async fn root(State(state): State<Arc<App>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/x-pem-file")],
        state.pki.root_pem().to_owned(),
    )
        .into_response()
}

async fn intermediates(State(state): State<Arc<App>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/x-pem-file")],
        state.pki.intermediate_pem().unwrap_or_default().to_owned(),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    eprintln!("WARNING: TEST ONLY. Do not trust this CA or TSA in production.");
    let now = wall_time();
    if args.tsa_validity_secs == 0 {
        return Err("--tsa-validity-secs must be positive".into());
    }
    let options = TestPkiOptions {
        not_before: now.saturating_sub(60),
        not_after: now
            .checked_add(args.tsa_validity_secs)
            .ok_or("TSA validity overflow")?,
        ..TestPkiOptions::default()
    };
    let pki = TestPki::load_or_create(&args.state_dir, options)?;
    let state = Arc::new(App {
        pki,
        clock_offset_secs: args.clock_offset_secs,
    });
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!("Root PEM: {}", args.state_dir.join(ROOT_PEM_FILE).display());
    println!("Listening on http://{}", listener.local_addr()?);
    let app = Router::new()
        .route("/", post(timestamp))
        .route("/crl", get(crl))
        .route("/root.pem", get(root))
        .route("/intermediates.pem", get(intermediates))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state);
    axum::serve(listener, app).await?;
    Ok(())
}
