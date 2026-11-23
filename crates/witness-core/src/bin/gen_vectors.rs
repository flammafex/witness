//! Deterministic golden-vector generator for Witness protocol v2.
//!
//! Emits checked-in JSON vector files under `sdk/vectors/`. Every value is
//! derived from fixed seeds — **no `OsRng`** — so regeneration is
//! byte-for-byte reproducible. The companion integration test
//! `crates/witness-core/tests/golden_vectors.rs` reads these files back and
//! verifies them.
//!
//! See `docs/architecture/protocol-v2.md` for the wire and crypto parameters.
//!
//! Usage:
//! ```text
//! cargo run -p witness-core --bin gen_vectors [OUTPUT_DIR]
//! ```
//! `OUTPUT_DIR` defaults to `sdk/vectors` relative to the current directory.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use witness_core::merkle::{consistency_path, inclusion_path, merkle_tree_hash};
use witness_core::{
    cosign, cosignature_message, cosigner_vkey, encode_public_key, key_set_digest,
    key_transition_message, log_signature, log_vkey, receipt_leaf, receipt_message,
    sign_key_transition, sign_receipt, signed_checkpoint_note, Attestation, Checkpoint, KeySet,
    KeyTransition, KeyTransitionBody, LogCheckpointRef, LogInfo, NetworkVerificationConfig,
    NoteSignature, TransitionReason, VerificationWitnessInfo, Vkey, WitnessSignature,
};

/// Bump whenever the vector format or the protocol parameters change.
const VERSION: u64 = 5;

fn main() {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("sdk/vectors"));

    std::fs::create_dir_all(&out_dir).expect("create output dir");

    write(&out_dir, "to_bytes.json", to_bytes_vectors());
    write(&out_dir, "ed25519.json", ed25519_vectors());
    write(&out_dir, "merkle.json", merkle_vectors());
    write(&out_dir, "note.json", note_vectors());
    write(&out_dir, "key_transition.json", key_transition_vectors());
    write(&out_dir, "wire.json", wire_vectors());

    println!("wrote vectors to {}", out_dir.display());
}

fn write(dir: &Path, name: &str, value: Value) {
    let path = dir.join(name);
    let json = serde_json::to_string_pretty(&value).expect("serialize vector");
    std::fs::write(&path, json + "\n").expect("write vector file");
    println!("  {}", path.display());
}

/// Canonical receipt bytes, signing messages, and Merkle leaf inputs.
fn to_bytes_vectors() -> Value {
    let attestations = vec![
        (
            "empty_network_id",
            Attestation {
                hash: [0x11; 32],
                timestamp: 1_700_000_000,
                network_id: String::new(),
                sequence: 0,
                key_epoch: 1,
            },
        ),
        (
            "ascii",
            Attestation {
                hash: [0x22; 32],
                timestamp: 1_700_000_001,
                network_id: "test-network".to_string(),
                sequence: 1,
                key_epoch: 1,
            },
        ),
        (
            "cjk",
            Attestation {
                hash: [0x33; 32],
                timestamp: 1_700_000_002,
                network_id: "网络-测试".to_string(),
                sequence: 2,
                key_epoch: 256,
            },
        ),
        (
            "emoji",
            Attestation {
                hash: [0x44; 32],
                timestamp: 1_700_000_003,
                network_id: "witness🚀🌍".to_string(),
                sequence: 3,
                key_epoch: 257,
            },
        ),
        // Length-prefix boundary: 255 vs 256 bytes (u8 boundary of the u32
        // length prefix). Guards against truncation to a single byte.
        (
            "boundary_255",
            Attestation {
                hash: [0x55; 32],
                timestamp: 1_700_000_004,
                network_id: "a".repeat(255),
                sequence: 4,
                key_epoch: 258,
            },
        ),
        (
            "boundary_256",
            Attestation {
                hash: [0x66; 32],
                timestamp: 1_700_000_005,
                network_id: "b".repeat(256),
                sequence: 5,
                key_epoch: 259,
            },
        ),
    ];

    let vectors: Vec<Value> = attestations
        .into_iter()
        .map(|(name, a)| {
            let signed_at = a.timestamp + 11;
            json!({
                "name": name,
                "attestation": a,
                "to_bytes_hex": hex::encode(a.to_bytes()),
                "signed_at": signed_at,
                "receipt_message_hex": hex::encode(receipt_message(&a, signed_at)),
                "receipt_leaf_hex": hex::encode(receipt_leaf(&a)),
            })
        })
        .collect();

    json!({ "version": VERSION, "vectors": vectors })
}

/// Ed25519 receipt signatures with accepted and rejected cases.
fn ed25519_vectors() -> Value {
    // Fixed per-witness seeds (no OsRng).
    let keys: Vec<(String, SigningKey)> = (1..=3)
        .map(|i| (format!("w{i}"), SigningKey::from_bytes(&[i as u8; 32])))
        .collect();
    // A key that is NOT registered for any witness (used for wrong-key cases).
    let evil = SigningKey::from_bytes(&[0xEE; 32]);

    let witnesses: Vec<Value> = keys
        .iter()
        .map(|(id, sk)| {
            json!({
                "id": id,
                "pubkey": hex::encode(sk.verifying_key().as_bytes()),
            })
        })
        .collect();

    let threshold = 2;
    let attestation = Attestation {
        hash: [0xAB; 32],
        timestamp: 1_700_000_000,
        network_id: "ed25519-net".to_string(),
        sequence: 7,
        key_epoch: 3,
    };

    let signed_at = attestation.timestamp + 7;
    let sign = |sk: &SigningKey| sign_receipt(&attestation, signed_at, sk);

    let sig_w1 = sign(&keys[0].1);
    let sig_w2 = sign(&keys[1].1);
    let sig_w3 = sign(&keys[2].1);
    let sig_evil = sign(&evil);

    let multisig = |sigs: Vec<(String, Vec<u8>)>| -> Value {
        json!(sigs
            .into_iter()
            .map(|(id, s)| json!({ "witness_id": id, "signature": hex::encode(s), "signed_at": signed_at }))
            .collect::<Vec<_>>())
    };

    let mut cases = Vec::new();

    // Accepted: two valid signatures meet threshold.
    cases.push(json!({
        "name": "valid",
        "attestation": attestation,
        "signatures": multisig(vec![("w1".into(), sig_w1.clone()), ("w2".into(), sig_w2.clone())]),
        "expect": "accept",
    }));

    // Rejected: below threshold (single signature).
    cases.push(json!({
        "name": "below_threshold",
        "attestation": attestation,
        "signatures": multisig(vec![("w1".into(), sig_w1.clone())]),
        "expect": "reject",
    }));

    // Rejected: duplicate signer.
    cases.push(json!({
        "name": "duplicate_signer",
        "attestation": attestation,
        "signatures": multisig(vec![("w1".into(), sig_w1.clone()), ("w1".into(), sig_w1.clone())]),
        "expect": "reject",
    }));

    // Rejected: unknown witness (id not present in the config).
    cases.push(json!({
        "name": "unknown_witness",
        "attestation": attestation,
        "signatures": multisig(vec![("w1".into(), sig_w1.clone()), ("ghost".into(), sig_w3.clone())]),
        "expect": "reject",
    }));

    // Rejected: wrong key (signature made by a key not registered for w1).
    cases.push(json!({
        "name": "wrong_key",
        "attestation": attestation,
        "signatures": multisig(vec![("w1".into(), sig_evil.clone()), ("w2".into(), sig_w2.clone())]),
        "expect": "reject",
    }));

    // Rejected: tampered message (attestation differs from what was signed).
    let tampered = Attestation {
        sequence: 999,
        ..attestation.clone()
    };
    cases.push(json!({
        "name": "tampered_message",
        "attestation": tampered,
        "signatures": multisig(vec![("w1".into(), sig_w1.clone()), ("w2".into(), sig_w2.clone())]),
        "expect": "reject",
    }));

    let mut altered_time = multisig(vec![
        ("w1".into(), sig_w1.clone()),
        ("w2".into(), sig_w2.clone()),
    ]);
    altered_time[1]["signed_at"] = json!(signed_at + 1);
    cases.push(json!({
        "name": "tampered_signed_at",
        "attestation": attestation,
        "signatures": altered_time,
        "expect": "reject",
    }));
    let late = attestation.timestamp + 301;
    let mut outside_skew = multisig(vec![
        ("w1".into(), sig_w1),
        ("w2".into(), sign_receipt(&attestation, late, &keys[1].1)),
    ]);
    outside_skew[1]["signed_at"] = json!(late);
    cases.push(json!({
        "name": "outside_skew",
        "attestation": attestation,
        "signatures": outside_skew,
        "expect": "reject",
    }));

    json!({
        "version": VERSION,
        "key_epoch": attestation.key_epoch,
        "log": {
            "origin": "example.org/witness/ed25519-net",
            "public_key": encode_public_key(&SigningKey::from_bytes(&[0xa0; 32]).verifying_key()),
        },
        "time_policy": {"max_skew_secs": 300},
        "threshold": threshold,
        "witnesses": witnesses,
        "cases": cases,
    })
}

/// Merkle roots/inclusion/consistency for tree sizes 0..=17 plus
/// rejected inclusion cases.
fn merkle_vectors() -> Value {
    let mut trees = Vec::new();

    for size in 0..=17usize {
        let leaves: Vec<[u8; 32]> = (0..size).map(|i| [i as u8; 32]).collect();
        let root = merkle_tree_hash(&leaves);

        let mut tree = json!({
            "size": size,
            "leaves": leaves.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode(root),
        });

        if size > 0 {
            let inclusion: Vec<Value> = (0..size)
                .map(|i| {
                    let path = inclusion_path(i, &leaves).unwrap();
                    json!({
                        "leaf_index": i,
                        "siblings": path.iter().map(hex::encode).collect::<Vec<_>>(),
                    })
                })
                .collect();
            tree["inclusion"] = Value::Array(inclusion);

            let consistency: Vec<Value> = (1..size)
                .map(|first| {
                    let hashes = consistency_path(first, &leaves).unwrap();
                    json!({
                        "first_size": first,
                        "hashes": hashes.iter().map(hex::encode).collect::<Vec<_>>(),
                    })
                })
                .collect();
            tree["consistency"] = Value::Array(consistency);
        }

        trees.push(tree);
    }

    // Rejected inclusion cases (tree size 7, leaf index 3).
    let leaves7: Vec<[u8; 32]> = (0..7).map(|i| [i as u8; 32]).collect();
    let root7 = merkle_tree_hash(&leaves7);
    let path3 = inclusion_path(3, &leaves7).unwrap();
    let leaf3 = leaves7[3];

    let mut truncated = path3.clone();
    truncated.pop();

    let rejected = vec![
        json!({
            "name": "tampered_root",
            "leaf": hex::encode(leaf3),
            "leaf_index": 3,
            "tree_size": 7,
            "siblings": path3.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode([0xFFu8; 32]),
        }),
        json!({
            "name": "wrong_index",
            "leaf": hex::encode(leaf3),
            "leaf_index": 4,
            "tree_size": 7,
            "siblings": path3.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode(root7),
        }),
        json!({
            "name": "wrong_tree_size",
            "leaf": hex::encode(leaf3),
            "leaf_index": 3,
            "tree_size": 9,
            "siblings": path3.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode(root7),
        }),
        json!({
            "name": "truncated_path",
            "leaf": hex::encode(leaf3),
            "leaf_index": 3,
            "tree_size": 7,
            "siblings": truncated.iter().map(hex::encode).collect::<Vec<_>>(),
            "root": hex::encode(root7),
        }),
    ];

    json!({ "version": VERSION, "trees": trees, "rejected": rejected })
}

/// A C2SP checkpoint note and all bytes needed by an independent verifier.
fn note_vectors() -> Value {
    let checkpoint = Checkpoint {
        origin: "example.org/witness/网络".into(),
        tree_size: 5,
        root_hash: merkle_tree_hash(&[[0xaa; 32], [0xbb; 32], [0xcc; 32], [0xdd; 32], [0xee; 32]]),
    };
    let now = 1_700_000_010;
    let origin_key = SigningKey::from_bytes(&[0x10; 32]);
    let log_sig = log_signature(&checkpoint, &origin_key);
    let log = log_vkey(&checkpoint.origin, &origin_key.verifying_key());
    let signers: Vec<_> = (1..=3u8)
        .map(|i| {
            (
                format!("example.org/witness/w{i}"),
                SigningKey::from_bytes(&[0x10 + i; 32]),
            )
        })
        .collect();
    let witnesses = signers
        .iter()
        .map(|(id, sk)| VerificationWitnessInfo {
            id: id.clone(),
            pubkey: encode_public_key(&sk.verifying_key()),
        })
        .collect();
    let config = NetworkVerificationConfig {
        id: "checkpoint-net".into(),
        key_epoch: 4,
        log: LogInfo {
            origin: checkpoint.origin.clone(),
            public_key: hex::encode(&log.public_key),
        },
        witnesses,
        threshold: 2,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    };
    let signature_vector = |sig: &NoteSignature, key: &Vkey| {
        json!({
            "name": sig.name,
            "public_key_hex": hex::encode(&key.public_key),
            "key_id": sig.key_id,
            "vkey": key.to_string(),
            "signature_hex": hex::encode(&sig.signature),
            "signature_line": sig.to_line(),
        })
    };
    let mut cosigs = Vec::new();
    let cosignatures: Vec<_> = signers
        .iter()
        .enumerate()
        .map(|(i, (name, key))| {
            let timestamp = now - i as u64 * 3;
            let sig = cosign(&checkpoint, name, timestamp, key);
            let mut vector = signature_vector(&sig, &cosigner_vkey(name, &key.verifying_key()));
            vector["timestamp"] = json!(timestamp);
            vector["message"] =
                json!(String::from_utf8(cosignature_message(&checkpoint, timestamp)).unwrap());
            cosigs.push(sig);
            vector
        })
        .collect();

    json!({
        "version": VERSION,
        "checkpoint": checkpoint,
        "note_text": checkpoint.to_note_text(),
        "note": signed_checkpoint_note(&checkpoint, log_sig.clone(), cosigs),
        "config": config,
        "log_signature": signature_vector(&log_sig, &log),
        "cosignatures": cosignatures,
        "now": now,
        "fresh_as_of": now - 3,
    })
}

/// Transition messages for both retirement reasons and checkpoint flag values.
fn key_transition_vectors() -> Value {
    let old = SigningKey::from_bytes(&[0x81; 32]);
    let new = SigningKey::from_bytes(&[0x82; 32]);
    let genesis = NetworkVerificationConfig {
        id: "rotation-网络".into(),
        key_epoch: 255,
        log: LogInfo {
            origin: "example.org/witness/rotation-网络".into(),
            public_key: encode_public_key(&SigningKey::from_bytes(&[0x83; 32]).verifying_key()),
        },
        witnesses: vec![VerificationWitnessInfo {
            id: "old".into(),
            pubkey: encode_public_key(&old.verifying_key()),
        }],
        threshold: 1,
        signature_scheme: Default::default(),
        time_policy: witness_core::TimePolicy { max_skew_secs: 600 },
    };
    let digest = key_set_digest(&genesis).unwrap();
    let to = KeySet {
        key_epoch: 256,
        log_public_key: encode_public_key(&SigningKey::from_bytes(&[0x84; 32]).verifying_key()),
        witnesses: vec![VerificationWitnessInfo {
            id: "new-🚀".into(),
            pubkey: encode_public_key(&new.verifying_key()),
        }],
        threshold: 1,
    };
    let vectors: Vec<Value> = [
        ("routine", TransitionReason::Routine, None),
        (
            "compromise",
            TransitionReason::Compromise,
            Some(LogCheckpointRef {
                tree_size: 257,
                root_hash: [0x90; 32],
            }),
        ),
    ]
    .into_iter()
    .map(|(name, reason, final_checkpoint)| {
        let body = KeyTransitionBody {
            network_id: genesis.id.clone(),
            from_epoch: genesis.key_epoch,
            from_key_set_digest: digest,
            to: to.clone(),
            effective_at: 1_700_000_020,
            reason,
            final_checkpoint,
        };
        let signed_at = body.effective_at + 10;
        let transition = KeyTransition {
            old_signatures: vec![WitnessSignature {
                witness_id: "old".into(),
                signed_at,
                signature: sign_key_transition(&body, signed_at, &old).unwrap(),
            }],
            new_signatures: vec![WitnessSignature {
                witness_id: "new-🚀".into(),
                signed_at,
                signature: sign_key_transition(&body, signed_at, &new).unwrap(),
            }],
            body,
        };
        json!({
            "name": name,
            "transition": transition,
            "to_bytes_hex": hex::encode(transition.body.to_bytes().unwrap()),
            "signed_at": signed_at,
            "key_transition_message_hex": hex::encode(key_transition_message(&transition.body, signed_at).unwrap()),
        })
    })
    .collect();
    json!({
        "version": VERSION,
        "genesis": genesis,
        "key_set_digest_hex": hex::encode(digest),
        "vectors": vectors,
    })
}

/// Flat signature arrays, hex adapters, enums, and rejected wire shapes.
fn wire_vectors() -> Value {
    let multisig = json!([
        { "witness_id": "w1", "signed_at": 1_700_000_003, "signature": "01".repeat(64) },
        { "witness_id": "w2", "signed_at": 1_700_000_005, "signature": "ab".repeat(64) }
    ]);
    let malformed = [
        ("not_array", json!("not-an-array")),
        ("nested_v1", json!({ "signatures": multisig })),
        (
            "aggregate_only",
            json!({ "signature": "deadbeef", "signers": ["w1"] }),
        ),
        (
            "missing_signed_at",
            json!([{ "witness_id": "w1", "signature": "01".repeat(64) }]),
        ),
        (
            "bad_hex",
            json!([{ "witness_id": "w1", "signed_at": 7, "signature": "ZZ" }]),
        ),
    ]
    .into_iter()
    .map(|(name, input)| json!({ "name": name, "json": input.to_string(), "expect": "reject" }))
    .collect::<Vec<_>>();

    // Hex-adapter wire format, pinned through concrete types: an `Attestation`
    // (array32 hash) and a `WitnessSignature` (vec signature). The generator
    // serializes them so the stored JSON is exactly what serde emits.
    let att = Attestation {
        hash: [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff,
        ],
        timestamp: 1_700_000_000,
        network_id: "hex-net".to_string(),
        sequence: 1,
        key_epoch: 1,
    };
    let ws = WitnessSignature {
        witness_id: "w1".to_string(),
        signed_at: att.timestamp,
        signature: [0xde, 0xad, 0xbe, 0xef].repeat(16),
    };

    // Hex decode rule (spec §3.4): decoders accept mixed-case hex and reject
    // odd-length strings and non-hex characters (matching `hex::decode`); all
    // emitters produce lowercase. `bytes` pins the decoded bytes; `reserialize`
    // pins that Rust re-serialization emits lowercase (a double assertion).
    let hex_decode_accept = vec![
        json!({
            "name": "uppercase",
            "input": "DEADBEEF",
            "bytes": "deadbeef",
            "reserialize": "deadbeef",
        }),
        json!({
            "name": "mixed_case",
            "input": "DeAdBeEf",
            "bytes": "deadbeef",
            "reserialize": "deadbeef",
        }),
    ];
    let hex_decode_reject = vec![
        json!({ "name": "odd_length", "input": "abc" }),
        json!({ "name": "non_hex", "input": "zz" }),
    ];

    json!({
        "version": VERSION,
        "multisig_json": multisig.to_string(),
        "malformed": malformed,
        "enums": {
            "signature_scheme": { "ed25519": "ed25519" },
            "attestation_job_status": {
                "pending": "pending",
                "retryable": "retryable",
                "confirmed": "confirmed",
                "failed": "failed"
            }
        },
        "hex_adapters": {
            "array32": { "json": serde_json::to_string(&att).unwrap() },
            "vec": { "json": serde_json::to_string(&ws).unwrap() },
            "decode": {
                "accept": hex_decode_accept,
                "reject": hex_decode_reject
            }
        }
    })
}
