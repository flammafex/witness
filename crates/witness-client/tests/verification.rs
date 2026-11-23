use witness_client::{
    receipt_leaf, verify_for_hash, verify_log_inclusion, Attestation, Error, LogInclusionProof,
    NetworkVerificationConfig, SignedAttestation,
};
use witness_core::{
    encode_public_key, generate_keypair, merkle::merkle_tree_hash, sign_receipt, Checkpoint,
    KeyHistory, VerificationWitnessInfo, WitnessError,
};

#[test]
fn receipt_and_inclusion_bind_hash_and_full_record() {
    let (key, public) = generate_keypair();
    let (log_key, log_public) = generate_keypair();
    let config = NetworkVerificationConfig {
        id: "net".into(),
        key_epoch: 2,
        log: witness_core::LogInfo {
            origin: "example.org/log".into(),
            public_key: encode_public_key(&log_public),
        },
        witnesses: vec![VerificationWitnessInfo {
            id: "w1".into(),
            pubkey: encode_public_key(&public),
        }],
        threshold: 1,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    };
    let hash = [0xab; 32];
    let mut receipt = SignedAttestation::new(Attestation {
        hash,
        timestamp: 100,
        network_id: config.id.clone(),
        sequence: 7,
        key_epoch: config.key_epoch,
    });
    receipt.add_signature(
        "w1".into(),
        101,
        sign_receipt(&receipt.attestation, 101, &key),
    );
    let signed_receipt = receipt.clone();
    let verified = verify_for_hash(&receipt, hash, &config).unwrap();
    assert_eq!(verified.verified_signatures, 1);
    assert_eq!(verified.signed_at_latest, 101);
    assert!(matches!(
        verify_for_hash(&receipt, [0; 32], &config),
        Err(Error::HashMismatch { .. })
    ));

    receipt.signatures.clear();
    assert!(matches!(
        verify_for_hash(&receipt, [0; 32], &config),
        Err(Error::HashMismatch { .. })
    ));
    assert!(matches!(
        verify_for_hash(&receipt, hash, &config),
        Err(Error::Verification(
            WitnessError::InsufficientSignatures { .. }
        ))
    ));

    let leaf = receipt_leaf(&receipt.attestation);
    let checkpoint = Checkpoint {
        origin: config.log.origin.clone(),
        tree_size: 1,
        root_hash: merkle_tree_hash(&[leaf]),
    };
    let note = witness_core::note::Note {
        text: checkpoint.to_note_text(),
        signatures: vec![
            witness_core::log_signature(&checkpoint, &log_key),
            witness_core::cosign(&checkpoint, "w1", 110, &key),
        ],
    }
    .format();
    let history = KeyHistory::single(config.clone()).verify(&config).unwrap();
    let proof = LogInclusionProof {
        leaf_index: 0,
        tree_size: 1,
        audit_path: vec![],
        checkpoint: note,
    };
    assert_eq!(
        verify_log_inclusion(&proof, leaf, &history, 110, None)
            .unwrap()
            .fresh_as_of,
        110
    );
    let policy = witness_client::WitnessPolicy {
        witnesses: vec![witness_core::cosigner_vkey("w1", &public).to_string()],
        threshold: 1,
    };
    assert!(verify_log_inclusion(&proof, leaf, &history, 110, Some(&policy)).is_ok());
    let (_, independent) = generate_keypair();
    let missing = witness_client::WitnessPolicy {
        witnesses: vec![witness_core::cosigner_vkey("independent", &independent).to_string()],
        threshold: 1,
    };
    assert!(verify_log_inclusion(&proof, leaf, &history, 110, Some(&missing)).is_err());
    let invalid = witness_client::WitnessPolicy {
        witnesses: vec![],
        threshold: 0,
    };
    assert!(verify_log_inclusion(&proof, leaf, &history, 110, Some(&invalid)).is_err());
    let bundle = witness_client::ProofBundle {
        signed_attestation: signed_receipt,
        log_inclusion: None,
    };
    assert!(witness_client::verify_proof_bundle(&bundle, &history, 110, None).is_ok());
    assert!(witness_client::verify_proof_bundle(&bundle, &history, 110, Some(&policy)).is_err());
    let bundle = witness_client::ProofBundle {
        log_inclusion: Some(proof.clone()),
        ..bundle
    };
    assert!(witness_client::verify_proof_bundle(&bundle, &history, 110, Some(&policy)).is_ok());
    assert!(witness_client::verify_proof_bundle(&bundle, &history, 110, Some(&missing)).is_err());
    let consistency = witness_client::LogConsistencyProof {
        old_checkpoint: proof.checkpoint.clone(),
        new_checkpoint: proof.checkpoint.clone(),
        hashes: vec![],
    };
    assert!(witness_client::verify_consistency(&consistency, &history, 110, Some(&policy)).is_ok());
    assert!(
        witness_client::verify_consistency(&consistency, &history, 110, Some(&missing)).is_err()
    );
    let mut wrong_receipt = receipt.attestation.clone();
    wrong_receipt.sequence += 1;
    assert!(
        verify_log_inclusion(&proof, receipt_leaf(&wrong_receipt), &history, 110, None).is_err()
    );
    assert!(verify_log_inclusion(&proof, hash, &history, 110, None).is_err());
    let mut wrong_size = proof.clone();
    wrong_size.tree_size += 1;
    assert!(verify_log_inclusion(&wrong_size, leaf, &history, 110, None).is_err());
    let mut wrong_signature = proof;
    wrong_signature.checkpoint = wrong_signature
        .checkpoint
        .replace("example.org/log", "other.org/log");
    assert!(verify_log_inclusion(&wrong_signature, leaf, &history, 110, None).is_err());
}

#[test]
fn checkpoint_freshness_uses_quorum_time_not_newest_signature() {
    let (log_key, log_public) = generate_keypair();
    let keys: Vec<_> = (0..3).map(|_| generate_keypair()).collect();
    let config = NetworkVerificationConfig {
        id: "freshness".into(),
        key_epoch: 1,
        log: witness_core::LogInfo {
            origin: "example.org/freshness".into(),
            public_key: encode_public_key(&log_public),
        },
        witnesses: keys
            .iter()
            .enumerate()
            .map(|(i, (_, public))| VerificationWitnessInfo {
                id: format!("w{i}"),
                pubkey: encode_public_key(public),
            })
            .collect(),
        threshold: 2,
        signature_scheme: Default::default(),
        time_policy: Default::default(),
    };
    let history = KeyHistory::single(config.clone()).verify(&config).unwrap();
    let checkpoint = Checkpoint {
        origin: config.log.origin.clone(),
        tree_size: 0,
        root_hash: merkle_tree_hash(&[]),
    };
    let mut note = witness_core::note::Note {
        text: checkpoint.to_note_text(),
        signatures: vec![witness_core::log_signature(&checkpoint, &log_key)],
    };
    for (i, timestamp) in [10, 20, 100].into_iter().enumerate() {
        note.signatures.push(witness_core::cosign(
            &checkpoint,
            &format!("w{i}"),
            timestamp,
            &keys[i].0,
        ));
    }
    assert_eq!(
        witness_client::verify_checkpoint(&note.format(), &history, 100, None)
            .unwrap()
            .fresh_as_of,
        20
    );
    note.signatures[3] = witness_core::cosign(&checkpoint, "w2", 1000, &keys[2].0);
    assert!(witness_client::verify_checkpoint(&note.format(), &history, 100, None).is_err());
    note.signatures.truncate(2);
    assert!(witness_client::verify_checkpoint(&note.format(), &history, 100, None).is_err());
}
