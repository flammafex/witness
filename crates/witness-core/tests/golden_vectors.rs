//! Golden-vector conformance tests for Witness protocol v2.
//!
//! Reads the checked-in JSON vector files under `sdk/vectors/` (produced by
//! `crates/witness-core/src/bin/gen_vectors.rs`) and verifies each one:
//! recomputes canonical bytes, messages, and receipt leaves; verifies
//! signatures, Merkle proofs, and key transitions; and checks wire encodings.
//!
//! These vectors are the conformance contract the TypeScript SDK
//! (`@witness/sdk`, Phase 2) is tested against. Regenerate with:
//! ```text
//! cargo run -p witness-core --bin gen_vectors
//! ```

use std::path::PathBuf;

use serde_json::Value;
use witness_core::merkle::{merkle_tree_hash, verify_consistency, verify_inclusion};
use witness_core::{
    checkpoint_message, key_set_digest, key_transition_message, receipt_leaf, receipt_message,
    Attestation, AttestationJobStatus, KeyHistory, KeyTransition, NetworkVerificationConfig,
    SignatureScheme, SignedAttestation, SignedTreeHead, TreeHead, VerificationWitnessInfo,
    WitnessSignature,
};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdk/vectors")
}

fn load(name: &str) -> Value {
    let path = vectors_dir().join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {path:?}: {e}"));
    assert_eq!(value["version"], 4, "version of {name}");
    value
}

fn hex_to_32(s: &str) -> [u8; 32] {
    let b = hex::decode(s).unwrap();
    b.try_into().unwrap()
}

fn assert_expect<T: std::fmt::Debug>(name: &str, expect: &str, result: witness_core::Result<T>) {
    match expect {
        "accept" => assert!(result.is_ok(), "case {name} should accept: {result:?}"),
        "reject" => assert!(result.is_err(), "case {name} should reject"),
        other => panic!("unknown expect {other}"),
    }
}

#[test]
fn to_bytes_vectors() {
    let v = load("to_bytes.json");
    for vec in v["vectors"].as_array().unwrap() {
        let a: Attestation = serde_json::from_value(vec["attestation"].clone()).unwrap();
        let expected = vec["to_bytes_hex"].as_str().unwrap();
        assert_eq!(hex::encode(a.to_bytes()), expected, "case {}", vec["name"]);
        let signed_at = vec["signed_at"].as_u64().unwrap();
        assert_eq!(
            hex::encode(receipt_message(&a, signed_at)),
            vec["receipt_message_hex"].as_str().unwrap(),
            "receipt signing message {}",
            vec["name"]
        );
        assert_eq!(
            hex::encode(receipt_leaf(&a)),
            vec["receipt_leaf_hex"].as_str().unwrap(),
            "receipt leaf {}",
            vec["name"]
        );
    }
}

#[test]
fn ed25519_vectors() {
    let v = load("ed25519.json");
    let threshold = v["threshold"].as_u64().unwrap() as usize;
    let witnesses = serde_json::from_value(v["witnesses"].clone()).unwrap();
    let config = NetworkVerificationConfig {
        id: "ed25519-net".to_string(),
        key_epoch: v["key_epoch"].as_u64().unwrap(),
        witnesses,
        threshold,
        signature_scheme: SignatureScheme::Ed25519,
        time_policy: serde_json::from_value(v["time_policy"].clone()).unwrap(),
    };

    for case in v["cases"].as_array().unwrap() {
        let signed: SignedAttestation = serde_json::from_value(case.clone()).unwrap();
        let expect = case["expect"].as_str().unwrap();
        let result = witness_core::verify_signed_attestation(&signed, &config);
        assert_expect(case["name"].as_str().unwrap(), expect, result);
    }
}

#[test]
fn merkle_vectors() {
    let v = load("merkle.json");

    for tree in v["trees"].as_array().unwrap() {
        let size = tree["size"].as_u64().unwrap() as usize;
        let leaves: Vec<[u8; 32]> = tree["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| hex_to_32(l.as_str().unwrap()))
            .collect();
        let root = hex_to_32(tree["root"].as_str().unwrap());
        assert_eq!(merkle_tree_hash(&leaves), root, "root for size {size}");

        if let Some(inclusion) = tree.get("inclusion") {
            for p in inclusion.as_array().unwrap() {
                let idx = p["leaf_index"].as_u64().unwrap();
                let siblings: Vec<[u8; 32]> = p["siblings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| hex_to_32(h.as_str().unwrap()))
                    .collect();
                assert!(
                    verify_inclusion(&leaves[idx as usize], idx, size as u64, &siblings, &root),
                    "inclusion idx {idx} size {size}"
                );
            }
        }

        if let Some(consistency) = tree.get("consistency") {
            for p in consistency.as_array().unwrap() {
                let first = p["first_size"].as_u64().unwrap() as usize;
                let old_root = merkle_tree_hash(&leaves[..first]);
                let hashes: Vec<[u8; 32]> = p["hashes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| hex_to_32(h.as_str().unwrap()))
                    .collect();
                assert!(
                    verify_consistency(first as u64, size as u64, &old_root, &root, &hashes),
                    "consistency first {first} size {size}"
                );
            }
        }
    }

    for r in v["rejected"].as_array().unwrap() {
        let leaf = hex_to_32(r["leaf"].as_str().unwrap());
        let idx = r["leaf_index"].as_u64().unwrap();
        let size = r["tree_size"].as_u64().unwrap();
        let siblings: Vec<[u8; 32]> = r["siblings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| hex_to_32(h.as_str().unwrap()))
            .collect();
        let root = hex_to_32(r["root"].as_str().unwrap());
        assert!(
            !verify_inclusion(&leaf, idx, size, &siblings, &root),
            "rejected case {} should fail",
            r["name"]
        );
    }
}

#[test]
fn sth_vectors() {
    let v = load("sth.json");

    for d in v["messages"].as_array().unwrap() {
        let th: TreeHead = serde_json::from_value(d["tree_head"].clone()).unwrap();
        assert_eq!(
            hex::encode(th.to_bytes()),
            d["to_bytes_hex"].as_str().unwrap(),
            "tree head bytes {}",
            d["name"]
        );
        let signed_at = d["signed_at"].as_u64().unwrap();
        assert_eq!(
            hex::encode(checkpoint_message(&th, signed_at)),
            d["checkpoint_message_hex"].as_str().unwrap(),
            "checkpoint message {}",
            d["name"]
        );
    }

    let sec = &v["ed25519"];
    let threshold = sec["threshold"].as_u64().unwrap() as usize;
    let witnesses: Vec<VerificationWitnessInfo> =
        serde_json::from_value(sec["witnesses"].clone()).unwrap();
    let sth: SignedTreeHead = serde_json::from_value(sec["sth"].clone()).unwrap();
    let config = NetworkVerificationConfig {
        id: sth.tree_head.network_id.clone(),
        key_epoch: sth.tree_head.key_epoch,
        witnesses,
        threshold,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    };
    assert_eq!(
        witness_core::verify_signed_tree_head(&sth, &config).unwrap(),
        threshold
    );
}

#[test]
fn key_transition_vectors() {
    let vectors = load("key_transition.json");
    let genesis: NetworkVerificationConfig =
        serde_json::from_value(vectors["genesis"].clone()).unwrap();
    assert_eq!(
        hex::encode(key_set_digest(&genesis).unwrap()),
        vectors["key_set_digest_hex"].as_str().unwrap()
    );
    for vector in vectors["vectors"].as_array().unwrap() {
        let transition: KeyTransition =
            serde_json::from_value(vector["transition"].clone()).unwrap();
        let body = &transition.body;
        let signed_at = vector["signed_at"].as_u64().unwrap();
        assert_eq!(
            hex::encode(body.to_bytes().unwrap()),
            vector["to_bytes_hex"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(key_transition_message(body, signed_at).unwrap()),
            vector["key_transition_message_hex"].as_str().unwrap()
        );
        let new_epoch = body.to.key_epoch;
        let history = KeyHistory {
            genesis: genesis.clone(),
            transitions: vec![transition],
        };
        assert_eq!(
            history.verify(&genesis).unwrap().current().key_epoch,
            new_epoch
        );
    }
}

#[test]
fn wire_vectors() {
    let v = load("wire.json");

    // MultiSig round-trip.
    let ms: Vec<WitnessSignature> =
        serde_json::from_str(v["multisig_json"].as_str().unwrap()).expect("multisig parses");
    assert_eq!(ms.len(), 2);
    assert_eq!(
        serde_json::to_value(&ms).unwrap(),
        serde_json::from_str::<Value>(v["multisig_json"].as_str().unwrap()).unwrap()
    );

    // A flat, signer-timed signature list replaces all v1 wire shapes.
    for m in v["malformed"].as_array().unwrap() {
        let res: Result<Vec<WitnessSignature>, _> =
            serde_json::from_str(m["json"].as_str().unwrap());
        assert!(res.is_err(), "malformed case {} should reject", m["name"]);
    }

    // Enums: SignatureScheme (lowercase, Ed25519 only).
    let schemes = &v["enums"]["signature_scheme"];
    assert_eq!(
        serde_json::to_string(&SignatureScheme::Ed25519).unwrap(),
        format!("\"{}\"", schemes["ed25519"].as_str().unwrap())
    );
    assert_eq!(
        serde_json::from_str::<SignatureScheme>(&format!(
            "\"{}\"",
            schemes["ed25519"].as_str().unwrap()
        ))
        .unwrap(),
        SignatureScheme::Ed25519
    );
    assert!(serde_json::from_str::<SignatureScheme>("\"bls\"").is_err());

    // Enums: AttestationJobStatus (snake_case).
    let statuses = &v["enums"]["attestation_job_status"];
    for (variant, expected) in [
        (AttestationJobStatus::Pending, "pending"),
        (AttestationJobStatus::Retryable, "retryable"),
        (AttestationJobStatus::Confirmed, "confirmed"),
        (AttestationJobStatus::Failed, "failed"),
    ] {
        assert_eq!(
            serde_json::to_string(&variant).unwrap(),
            format!("\"{expected}\"")
        );
        assert_eq!(
            serde_json::from_str::<AttestationJobStatus>(&format!("\"{expected}\"")).unwrap(),
            variant
        );
        assert_eq!(statuses[expected].as_str().unwrap(), expected);
    }

    // Hex adapters: array32 (Attestation.hash) and vec (WitnessSignature).
    let a32 = &v["hex_adapters"]["array32"];
    let att: Attestation = serde_json::from_str(a32["json"].as_str().unwrap()).unwrap();
    assert_eq!(
        serde_json::to_string(&att).unwrap(),
        a32["json"].as_str().unwrap()
    );

    let vec = &v["hex_adapters"]["vec"];
    let ws: WitnessSignature = serde_json::from_str(vec["json"].as_str().unwrap()).unwrap();
    assert_eq!(
        serde_json::to_string(&ws).unwrap(),
        vec["json"].as_str().unwrap()
    );

    // Hex decode rule (spec §3.4): decoders accept mixed-case hex and reject
    // odd-length strings and non-hex characters (matching `hex::decode`); all
    // emitters produce lowercase. `bytes` pins the decoded bytes; `reserialize`
    // pins that Rust re-serialization emits lowercase (a double assertion).
    let decode = &v["hex_adapters"]["decode"];
    for a in decode["accept"].as_array().unwrap() {
        let decoded = hex::decode(a["input"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("accept {} should decode: {e}", a["name"]));
        assert_eq!(
            hex::encode(&decoded),
            a["bytes"].as_str().unwrap(),
            "decoded bytes for {}",
            a["name"]
        );
        assert_eq!(
            hex::encode(&decoded),
            a["reserialize"].as_str().unwrap(),
            "re-serialization for {} must be lowercase",
            a["name"]
        );
    }
    for r in decode["reject"].as_array().unwrap() {
        assert!(
            hex::decode(r["input"].as_str().unwrap()).is_err(),
            "reject case {} should fail to decode",
            r["name"]
        );
    }
}
