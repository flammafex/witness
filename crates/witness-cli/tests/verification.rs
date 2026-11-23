use axum::{extract::Query, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use witness_core::{
    encode_public_key, generate_keypair, hash_content, key_set_digest, merkle::merkle_tree_hash,
    receipt_leaf, sign_key_transition, sign_receipt, Attestation, Checkpoint, KeyHistory, KeySet,
    KeyTransition, KeyTransitionBody, LogCheckpointRef, NetworkVerificationConfig,
    SignedAttestation, TransitionReason, VerificationWitnessInfo, WitnessSignature,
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
    let (old_key, old_public) = generate_keypair();
    let (new_key, new_public) = generate_keypair();
    let (log_key, log_public) = generate_keypair();
    let network = NetworkVerificationConfig {
        id: "cli-test-network".into(),
        key_epoch: 1,
        log: witness_core::LogInfo {
            origin: "example.org/log".into(),
            public_key: encode_public_key(&log_public),
        },
        witnesses: vec![VerificationWitnessInfo {
            id: "w1".into(),
            pubkey: encode_public_key(&old_public),
        }],
        threshold: 1,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    };
    let mut next = network.clone();
    next.key_epoch = 2;
    next.witnesses[0].pubkey = encode_public_key(&new_public);
    let data = "Witness CLI verification fixture\n";
    let attestation = Attestation {
        hash: hash_content(data.as_bytes()),
        timestamp: 1_700_000_001,
        network_id: network.id.clone(),
        sequence: 1,
        key_epoch: 1,
    };
    let root = merkle_tree_hash(&[receipt_leaf(&attestation)]);
    let mut signed = SignedAttestation::new(attestation);
    signed.add_signature(
        "w1".into(),
        1_700_000_004,
        sign_receipt(&signed.attestation, 1_700_000_004, &old_key),
    );
    let sth = |timestamp| {
        let checkpoint = Checkpoint {
            origin: network.log.origin.clone(),
            tree_size: 1,
            root_hash: root,
        };
        json!(witness_core::note::Note {
            text: checkpoint.to_note_text(),
            signatures: vec![
                witness_core::log_signature(&checkpoint, &log_key),
                witness_core::cosign(&checkpoint, "w1", timestamp, &old_key)
            ],
        }
        .format())
    };
    let history = |reason| {
        let body = KeyTransitionBody {
            network_id: network.id.clone(),
            from_epoch: 1,
            from_key_set_digest: key_set_digest(&network).unwrap(),
            to: KeySet {
                key_epoch: 2,
                witnesses: next.witnesses.clone(),
                threshold: 1,
                log_public_key: next.log.public_key.clone(),
            },
            effective_at: 1_700_000_010,
            reason,
            final_checkpoint: (reason == TransitionReason::Compromise).then_some(
                LogCheckpointRef {
                    tree_size: 1,
                    root_hash: root,
                },
            ),
        };
        let sign = |key| WitnessSignature {
            witness_id: "w1".into(),
            signed_at: 1_700_000_011,
            signature: sign_key_transition(&body, 1_700_000_011, key).unwrap(),
        };
        KeyHistory {
            genesis: network.clone(),
            transitions: vec![KeyTransition {
                old_signatures: vec![sign(&old_key)],
                new_signatures: vec![sign(&new_key)],
                body,
            }],
        }
    };
    json!({
        "policy": {"witnesses": [witness_core::cosigner_vkey("w1", &old_public).to_string()], "threshold": 1},
        "missing_policy": {"witnesses": [witness_core::cosigner_vkey("other", &new_public).to_string()], "threshold": 1},
        "data": data, "network": network, "current": next, "signed": signed,
        "sth": sth(1_700_000_005), "other_sth": sth(1_700_000_006),
        "routine": history(TransitionReason::Routine),
        "compromise": history(TransitionReason::Compromise),
    })
}

#[tokio::test]
async fn checkpoint_consistency_and_bundle_enforce_witness_policy() {
    let dir = TestDir::new();
    let f = fixture();
    let network = dir.json("network.json", &f["network"]);
    let history = dir.json("history.json", &f["routine"]);
    let policy = dir.json("policy.json", &f["policy"]);
    let missing = dir.json("missing.json", &f["missing_policy"]);
    let malformed = dir.write("malformed.json", "{");
    let invalid = dir.json("invalid.json", &json!({"witnesses": [], "threshold": 0}));
    let bundle = dir.json("bundle.json", &json!({
        "signed_attestation": f["signed"],
        "log_inclusion": {"leaf_index": 0, "tree_size": 1, "audit_path": [], "checkpoint": f["sth"]}
    }));
    let note = f["sth"].clone();
    let proof = json!({"old_checkpoint": note, "new_checkpoint": note, "hashes": []});
    let gateway = serve(
        Router::new()
            .route(
                "/v1/log/checkpoint",
                get(move || async move { Json(json!({"checkpoint": note})) }),
            )
            .route(
                "/v1/log/consistency",
                get(move || async move { Json(proof) }),
            ),
    )
    .await;
    for (policy, valid) in [
        (&policy, true),
        (&missing, false),
        (&malformed, false),
        (&invalid, false),
    ] {
        for mut args in [
            vec!["log", "checkpoint", "--verify"],
            vec![
                "log",
                "consistency",
                "--first",
                "1",
                "--second",
                "1",
                "--verify",
            ],
            vec!["verify-proof", "--bundle", &bundle],
        ] {
            args.extend([
                "--network-config",
                &network,
                "--key-history",
                &history,
                "--witness-policy",
                policy,
                "--output",
                "json",
            ]);
            let mut command = witness(&gateway, &args);
            let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                .await
                .unwrap();
            assert_eq!(output.status.success(), valid, "{output:?}");
        }
    }
    // An explicit policy also requires evidence: no receipt-only success.
    let no_proof = dir.json("no-proof.json", &json!({"signed_attestation": f["signed"]}));
    let output = witness(
        "http://127.0.0.1:1",
        &[
            "verify-proof",
            "--bundle",
            &no_proof,
            "--network-config",
            &network,
            "--key-history",
            &history,
            "--witness-policy",
            &policy,
            "--output",
            "json",
        ],
    )
    .output()
    .unwrap();
    json_output(&output, false);
    let output = witness(
        "not-a-url",
        &["keys", "vkeys", "--network-config", &network],
    )
    .output()
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    let lines: Vec<_> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 2);
    for line in lines {
        witness_core::note::Vkey::parse(line).unwrap();
    }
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
        if valid {
            assert_eq!(json["key_history"], "unchecked");
            assert_eq!(json["signed_at_latest"], 1_700_000_004);
            assert_eq!(json["existed_no_later_than"], 1_700_000_004);
            assert_eq!(json["key_epoch"], 1);
        } else {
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
    assert!(String::from_utf8_lossy(&text.stderr).contains("Warning: key history unchecked"));
    assert!(String::from_utf8_lossy(&text.stdout)
        .contains(fixture["signed"]["attestation"]["hash"].as_str().unwrap()));
    assert!(String::from_utf8_lossy(&text.stdout).contains(
        "Existed no later than: 2023-11-14T22:13:24Z (latest signer clock, if at least one counted signer is honest)"
    ));

    let mut command = witness(
        &gateway,
        &["verify", &receipt, "--trust-gateway", "--output", "json"],
    );
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let json = json_output(&output, true);
    assert_eq!(json["trust"], "gateway");
    assert_eq!(json["key_history"], "unchecked");
    assert!(output.stderr.is_empty());
}

#[test]
fn verify_proof_checks_included_evidence_offline() {
    let dir = TestDir::new();
    let fixture = fixture();
    let network = dir.json("network.json", &fixture["network"]);
    let history = dir.json("history.json", &fixture["routine"]);
    let inclusion = json!({
        "leaf_index": 0, "tree_size": 1, "audit_path": [], "checkpoint": fixture["sth"],
    });

    let proof_path = dir.json(
        "bundle.json",
        &json!({"signed_attestation": fixture["signed"], "log_inclusion": inclusion}),
    );
    let command = |format, age: Option<&str>| {
        let mut command = witness(
            "not-a-url",
            &[
                "verify-proof",
                "--bundle",
                &proof_path,
                "--network-config",
                &network,
                "--key-history",
                &history,
                "--require-log-inclusion",
                "--output",
                format,
            ],
        );
        if let Some(age) = age {
            command.args(["--max-checkpoint-age", age]);
        }
        command.output().unwrap()
    };
    let verified = json_output(&command("json", Some("18446744073709551615")), true);
    assert_eq!(verified["log_inclusion_verified"], true);
    assert_eq!(verified["key_history"], "verified");
    assert!(verified["checkpoint_age_secs"].as_u64().unwrap() > 3600);
    let text = String::from_utf8(command("text", None).stdout).unwrap();
    assert!(text.contains("Log inclusion: verified at tree size 1"));
    assert!(text.contains("Checkpoint age: "));

    let stale = json_output(&command("json", Some("3600")), false);
    assert!(stale["error"]
        .as_str()
        .unwrap()
        .contains("Stale checkpoint"));
    assert!(stale["checkpoint_age_secs"].as_u64().unwrap() > 3600);

    let mut invalid = inclusion;
    invalid["leaf_index"] = json!(1);
    dir.json(
        "bundle.json",
        &json!({"signed_attestation": fixture["signed"], "log_inclusion": invalid}),
    );
    let json = json_output(&command("json", None), false);
    assert!(json["error"]
        .as_str()
        .unwrap()
        .contains("invalid log inclusion path"));
}

#[tokio::test]
async fn same_epoch_receipt_and_bundle_always_check_for_retirement() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["network"]);
    let receipt = dir.json("receipt.json", &f["signed"]);
    let bundle = dir.json("bundle.json", &json!({"signed_attestation": f["signed"]}));
    let unrelated = json!({"genesis": f["current"], "transitions": []});

    for (history, status, expected_error) in [
        (None, Some("unchecked"), None),
        (Some(f["routine"].clone()), Some("verified"), None),
        (
            Some(f["compromise"].clone()),
            Some("verified"),
            Some("compromised"),
        ),
        (
            Some(unrelated),
            None,
            Some("pinned config does not match key history"),
        ),
        (
            Some(json!({"malformed": true})),
            None,
            Some("failed to decode gateway response"),
        ),
    ] {
        let gateway = serve(Router::new().route(
            "/v1/key-history",
            get(move || async move {
                match history {
                    Some(history) => Json(history).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        ))
        .await;

        for args in [
            vec!["verify", &receipt],
            vec!["verify-proof", "--bundle", &bundle],
        ] {
            let mut command = witness(&gateway, &args);
            command.args(["--network-config", &pin, "--output", "json"]);
            let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                .await
                .unwrap();
            let verdict = json_output(&output, expected_error.is_none());
            assert_eq!(verdict["key_history"].as_str(), status);
            if let Some(error) = expected_error {
                assert!(
                    verdict["error"].as_str().unwrap().contains(error),
                    "{verdict}"
                );
            } else {
                assert!(output.stderr.is_empty());
            }
        }
    }
}

#[tokio::test]
async fn log_checkpoints_check_key_history_at_same_epoch() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["network"]);
    for (history, expected_status) in [
        (None, Some("unchecked")),
        (Some(f["routine"].clone()), Some("verified")),
        (Some(f["compromise"].clone()), None),
    ] {
        let sth = f["sth"].clone();
        let proof = json!({"old_checkpoint": sth, "new_checkpoint": sth, "hashes": []});
        let gateway = serve(
            Router::new()
                .route(
                    "/v1/log/checkpoint",
                    get(move || async move { Json(json!({"checkpoint": sth})) }),
                )
                .route(
                    "/v1/log/consistency",
                    get(move || async move { Json(proof) }),
                )
                .route(
                    "/v1/key-history",
                    get(move || async move {
                        match history {
                            Some(history) => Json(history).into_response(),
                            None => StatusCode::NOT_FOUND.into_response(),
                        }
                    }),
                ),
        )
        .await;

        for args in [
            vec!["log", "checkpoint"],
            vec!["log", "consistency", "--first", "1", "--second", "1"],
        ] {
            let mut command = witness(&gateway, &args);
            command.args(["--verify", "--network-config", &pin, "--output", "json"]);
            let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                .await
                .unwrap();
            assert_eq!(
                output.status.success(),
                expected_status.is_some(),
                "{output:?}"
            );
            if let Some(status) = expected_status {
                let json: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(json["key_history"], status);
            } else {
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("retired due to compromise")
                );
            }
        }
    }
}

#[tokio::test]
async fn log_sth_enforces_optional_checkpoint_age() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["network"]);
    let history = dir.json("history.json", &f["routine"]);
    let sth = f["sth"].clone();
    let gateway = serve(Router::new().route(
        "/v1/log/checkpoint",
        get(move || async move { Json(json!({"checkpoint": sth})) }),
    ))
    .await;
    for (max, valid) in [("3600", false), ("18446744073709551615", true)] {
        let mut command = witness(
            &gateway,
            &[
                "log",
                "checkpoint",
                "--verify",
                "--network-config",
                &pin,
                "--key-history",
                &history,
                "--max-checkpoint-age",
                max,
                "--output",
                "json",
            ],
        );
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert_eq!(output.status.success(), valid, "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(result["checkpoint_age_secs"].as_u64().unwrap() > 3600);
        if !valid {
            assert!(result["error"]
                .as_str()
                .unwrap()
                .contains("Stale checkpoint"));
        }
    }
}

#[test]
fn verify_across_epochs_rejects_wrong_history_and_compromised_receipts() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["current"]);
    let receipt = dir.json("receipt.json", &f["signed"]);
    for (history, expected_error) in [
        (f["routine"].clone(), None),
        (
            json!({"genesis": f["network"], "transitions": []}),
            Some("pinned config does not match key history"),
        ),
        (
            f["compromise"].clone(),
            Some("log anchoring at the final checkpoint"),
        ),
    ] {
        let path = dir.json("history.json", &history);
        let output = witness(
            "not-a-url",
            &[
                "verify",
                &receipt,
                "--network-config",
                &pin,
                "--key-history",
                &path,
                "--output",
                "json",
            ],
        )
        .output()
        .unwrap();
        let result = json_output(&output, expected_error.is_none());
        if let Some(error) = expected_error {
            assert!(
                result["error"].as_str().unwrap().contains(error),
                "{result}"
            );
        } else {
            assert_eq!(result["existed_no_later_than"], 1_700_000_004);
        }
    }
}

#[test]
fn keys_verify_and_digest_use_the_pinned_configuration() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["current"]);
    let path = dir.json("history.json", &f["routine"]);
    let output = witness(
        "not-a-url",
        &[
            "keys",
            "verify",
            "--network-config",
            &pin,
            "--key-history",
            &path,
        ],
    )
    .output()
    .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Verified epochs: 1, 2"));
    assert!(text.contains("Current epoch: 2"));

    let output = witness("not-a-url", &["keys", "digest", "--network-config", &pin])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let config = serde_json::from_value(f["current"].clone()).unwrap();
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        hex::encode(key_set_digest(&config).unwrap())
    );
}

#[tokio::test]
async fn compromise_fetches_final_checkpoint_and_uses_transition_time() {
    let dir = TestDir::new();
    let f = fixture();
    let pin = dir.json("pin.json", &f["current"]);
    let bundle = dir.json("bundle.json", &json!({"signed_attestation": f["signed"]}));
    let hash = f["signed"]["attestation"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    for present in [false, true] {
        let history = f["compromise"].clone();
        let hash = hash.clone();
        let proof =
            json!({"leaf_index": 0, "tree_size": 1, "audit_path": [], "checkpoint": f["sth"]});
        let gateway = serve(
            Router::new()
                .route("/v1/key-history", get(move || async move { Json(history) }))
                .route(
                    "/v1/log/proof",
                    get(
                        move |Query(query): Query<HashMap<String, String>>| async move {
                            assert_eq!(query.get("hash"), Some(&hash));
                            assert_eq!(query.get("tree_size").map(String::as_str), Some("1"));
                            if present {
                                Json(proof).into_response()
                            } else {
                                StatusCode::NOT_FOUND.into_response()
                            }
                        },
                    ),
                ),
        )
        .await;
        let mut command = witness(
            &gateway,
            &[
                "verify-proof",
                "--bundle",
                &bundle,
                "--network-config",
                &pin,
                "--output",
                "json",
            ],
        );
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        let result = json_output(&output, present);
        assert_eq!(result["key_history"], "verified");
        if present {
            assert_eq!(result["anchored_by_key_transition"], true);
            assert_eq!(result["signed_at_latest"], 1_700_000_004);
            assert_eq!(result["existed_no_later_than"], 1_700_000_010);
        } else {
            assert!(result["error"]
                .as_str()
                .unwrap()
                .contains("log anchoring at final checkpoint"));
        }
    }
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

    let mut wrong_root = fixture["sth"].clone();
    wrong_root =
        json!(wrong_root
            .as_str()
            .unwrap()
            .replacen("example.org/log", "wrong.org/log", 1));
    for (proof_head, expected_error) in [
        (Some(fixture["sth"].clone()), None),
        (Some(fixture["other_sth"].clone()), None), // same-tree refresh
        (Some(wrong_root), Some("log origin mismatch")),
        (None, Some("attestation may not yet be logged")),
    ] {
        let sth = fixture["sth"].clone();
        let hash = hash.to_owned();
        let server = Router::new()
            .route("/v1/log/checkpoint", get(move || async move { Json(json!({"checkpoint": sth})) }))
            .route(
                "/v1/log/proof",
                get(
                    move |Query(query): Query<HashMap<String, String>>| async move {
                        assert_eq!(query.get("hash"), Some(&hash));
                        assert_eq!(query.get("tree_size").map(String::as_str), Some("1"));
                        match proof_head {
                            Some(sth) => Json(json!({
                                "leaf_index": 0, "tree_size": 1, "audit_path": [], "checkpoint": sth,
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
        if valid {
            assert_eq!(json["log_inclusion_verified"], true);
            assert_eq!(json["log_tree_size"], 1);
        }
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
