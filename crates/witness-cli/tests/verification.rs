use axum::{extract::Query, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let name = format!(
                "witness-cli-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create {path:?}: {e}"),
            }
        }
    }

    fn write(&self, filename: &str, content: impl AsRef<[u8]>) -> String {
        let path = self.0.join(filename);
        fs::write(&path, content).unwrap();
        path.into_os_string().into_string().unwrap()
    }

    fn json(&self, filename: &str, value: &Value) -> String {
        self.write(filename, value.to_string())
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/verification.json")).unwrap()
}

fn witness(gateway: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_witness"));
    command.args(["--gateway", gateway]).args(args);
    command
}

fn json_output(output: &Output, valid: bool) -> Value {
    assert_eq!(output.status.code(), Some(i32::from(!valid)), "{output:?}");
    let json: Value = serde_json::from_slice(&output.stdout).expect("JSON verification verdict");
    assert_eq!(json["valid"], valid);
    json
}

#[test]
fn verify_pins_the_config_and_binds_the_hash_or_data() {
    let dir = TestDir::new();
    let fixture = fixture();
    let network = dir.json("network.json", &fixture["network"]);
    let receipt = dir.json("receipt.json", &fixture["signed"]);
    let data = dir.write("data.txt", fixture["data"].as_str().unwrap());
    let hash = fixture["signed"]["attestation"]["hash"].as_str().unwrap();

    for (option, expected, valid) in [
        ("--hash", hash, true),
        ("--data", data.as_str(), true),
        ("--hash", &"00".repeat(32), false),
        ("--data", network.as_str(), false),
    ] {
        let output = witness(
            "not-a-url",
            &[
                "verify",
                &receipt,
                "--network-config",
                &network,
                "--output",
                "json",
                option,
                expected,
            ],
        )
        .output()
        .unwrap();
        let json = json_output(&output, valid);
        assert_eq!(json["trust"], "pinned");
        assert_eq!(json["hash"], hash);
        if !valid {
            assert!(json["error"]
                .as_str()
                .unwrap()
                .contains("does not match expected hash"));
        }
    }
}

#[tokio::test]
async fn verify_discloses_gateway_trust_in_text_and_json() {
    let dir = TestDir::new();
    let fixture = fixture();
    let receipt = dir.json("receipt.json", &fixture["signed"]);
    let network = fixture["network"].clone();
    let gateway =
        serve(Router::new().route("/v1/network", get(move || async move { Json(network) }))).await;

    let mut command = witness(&gateway, &["verify", &receipt, "--trust-gateway"]);
    let text = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(text.status.success());
    assert!(String::from_utf8_lossy(&text.stderr).contains("Warning: trusting verification keys"));
    assert!(String::from_utf8_lossy(&text.stdout)
        .contains(fixture["signed"]["attestation"]["hash"].as_str().unwrap()));

    let mut command = witness(
        &gateway,
        &["verify", &receipt, "--trust-gateway", "--output", "json"],
    );
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert_eq!(json_output(&output, true)["trust"], "gateway");
    assert!(output.stderr.is_empty());
}

#[test]
fn verify_proof_rejects_present_invalid_batch_paths_and_cross_anchors() {
    let dir = TestDir::new();
    let fixture = fixture();
    let network = dir.json("network.json", &fixture["network"]);
    let root = &fixture["sth"]["tree_head"]["root_hash"];
    let valid_batch = json!({
        "batch": {
            "id": 1, "network_id": fixture["network"]["id"], "merkle_root": root,
            "period_start": 1700000000, "period_end": 1700000002, "attestation_count": 1,
        },
        "merkle_proof": {
            "leaf": fixture["signed"]["attestation"]["hash"],
            "siblings": [], "leaf_index": 0, "tree_size": 1, "root": root,
        },
    });

    let proof_path = dir.json(
        "bundle.json",
        &json!({"signed_attestation": fixture["signed"], "batch_inclusion": valid_batch}),
    );
    let command = |format| {
        witness(
            "not-a-url",
            &[
                "verify-proof",
                "--bundle",
                &proof_path,
                "--network-config",
                &network,
                "--output",
                format,
            ],
        )
        .output()
        .unwrap()
    };
    assert_eq!(
        json_output(&command("json"), true)["batch_inclusion_verified"],
        true
    );
    let text = String::from_utf8(command("text").stdout).unwrap();
    assert!(text.contains("Batch path: matches bundle root (not proof of publication)"));

    let mut invalid_batch = valid_batch.clone();
    invalid_batch["merkle_proof"]["leaf_index"] = json!(1);
    dir.json(
        "bundle.json",
        &json!({"signed_attestation": fixture["signed"], "batch_inclusion": invalid_batch}),
    );
    assert_eq!(
        json_output(&command("json"), false)["batch_inclusion_verified"],
        false
    );
    let output = command("text");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("INVALID: Batch inclusion path"));

    dir.json(
        "bundle.json",
        &json!({
            "signed_attestation": fixture["signed"],
            "batch_inclusion": valid_batch,
            "cross_anchors": [{
                "batch": valid_batch["batch"],
                "witnessing_network": "unknown-peer",
                "witness_attestation": fixture["signed"],
                "timestamp": 1700000003,
            }],
        }),
    );
    let json = json_output(&command("json"), false);
    assert_eq!(
        json["cross_anchors_verified"],
        json!([["unknown-peer", false]])
    );
}

#[tokio::test]
async fn verify_proof_requires_a_log_proof_against_the_fetched_head() {
    let dir = TestDir::new();
    let fixture = fixture();
    let network = dir.json("network.json", &fixture["network"]);
    let bundle = dir.json(
        "bundle.json",
        &json!({"signed_attestation": fixture["signed"]}),
    );
    let hash = fixture["signed"]["attestation"]["hash"].as_str().unwrap();

    for (proof_head, expected_error) in [
        (Some(fixture["sth"].clone()), None),
        (
            Some(fixture["other_sth"].clone()),
            Some("does not match the latest tree head"),
        ),
        (None, Some("attestation may not yet be logged")),
    ] {
        let sth = fixture["sth"].clone();
        let hash = hash.to_owned();
        let server = Router::new()
            .route("/v1/log/sth", get(move || async move { Json(sth) }))
            .route(
                "/v1/log/proof",
                get(
                    move |Query(query): Query<HashMap<String, String>>| async move {
                        assert_eq!(query.get("hash"), Some(&hash));
                        assert_eq!(query.get("tree_size").map(String::as_str), Some("1"));
                        match proof_head {
                            Some(sth) => Json(json!({
                                "leaf_index": 0, "tree_size": 1, "audit_path": [], "sth": sth,
                            }))
                            .into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    },
                ),
            );
        let gateway = serve(server).await;
        let mut command = witness(
            &gateway,
            &[
                "verify-proof",
                "--bundle",
                &bundle,
                "--network-config",
                &network,
                "--require-log-inclusion",
                "--output",
                "json",
            ],
        );
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        let valid = expected_error.is_none();
        let json = json_output(&output, valid);
        assert_eq!(json["log_inclusion_verified"], valid);
        assert_eq!(json["tree_size"], 1);
        if let Some(message) = expected_error {
            assert!(json["error"].as_str().unwrap().contains(message), "{json}");
        }
    }
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    format!("http://{addr}")
}
