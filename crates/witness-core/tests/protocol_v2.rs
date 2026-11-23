use ed25519_dalek::SigningKey;
use witness_core::merkle::{consistency_path, inclusion_path, merkle_tree_hash};
use witness_core::*;

const TIMESTAMP: u64 = 1_700_000_000;

fn log_key(epoch: u64) -> SigningKey {
    SigningKey::from_bytes(&[0x80 ^ epoch as u8; 32])
}

fn config(
    epoch: u64,
    first_seed: u8,
    count: u8,
    threshold: usize,
) -> (NetworkVerificationConfig, Vec<SigningKey>) {
    let keys: Vec<_> = (first_seed..first_seed + count)
        .map(|seed| SigningKey::from_bytes(&[seed; 32]))
        .collect();
    let witnesses = keys
        .iter()
        .enumerate()
        .map(|(i, key)| VerificationWitnessInfo {
            id: format!("w{}", i + 1),
            pubkey: encode_public_key(&key.verifying_key()),
        })
        .collect();
    (
        NetworkVerificationConfig {
            id: "test-network".into(),
            key_epoch: epoch,
            log: LogInfo {
                origin: "example.org/witness/test-network".into(),
                public_key: encode_public_key(&log_key(epoch).verifying_key()),
            },
            witnesses,
            threshold,
            signature_scheme: SignatureScheme::Ed25519,
            time_policy: TimePolicy { max_skew_secs: 10 },
        },
        keys,
    )
}

fn receipt(config: &NetworkVerificationConfig) -> Attestation {
    Attestation {
        hash: [0x42; 32],
        timestamp: TIMESTAMP,
        network_id: config.id.clone(),
        sequence: 1,
        key_epoch: config.key_epoch,
    }
}

fn signed_receipt(
    cfg: &NetworkVerificationConfig,
    keys: &[SigningKey],
    times: &[u64],
) -> SignedAttestation {
    let attestation = receipt(cfg);
    let signatures = cfg
        .witnesses
        .iter()
        .zip(keys)
        .zip(times)
        .map(|((witness, key), &signed_at)| WitnessSignature {
            witness_id: witness.id.clone(),
            signed_at,
            signature: sign_receipt(&attestation, signed_at, key),
        })
        .collect();
    SignedAttestation {
        attestation,
        signatures,
    }
}

fn checkpoint_note(
    cfg: &NetworkVerificationConfig,
    keys: &[SigningKey],
    leaves: &[[u8; 32]],
) -> String {
    let checkpoint = head(cfg, leaves);
    let cosigs = cfg
        .witnesses
        .iter()
        .zip(keys)
        .take(cfg.threshold)
        .map(|(witness, key)| cosign(&checkpoint, &witness.id, TIMESTAMP + 3, key))
        .collect();
    signed_checkpoint_note(
        &checkpoint,
        log_signature(&checkpoint, &log_key(cfg.key_epoch)),
        cosigs,
    )
}

fn inclusion(index: usize, leaves: &[[u8; 32]], checkpoint: String) -> LogInclusionProof {
    LogInclusionProof {
        leaf_index: index as u64,
        tree_size: leaves.len() as u64,
        audit_path: inclusion_path(index, leaves).unwrap(),
        checkpoint,
    }
}

fn transition(
    old: (&NetworkVerificationConfig, &[SigningKey]),
    new: (&NetworkVerificationConfig, &[SigningKey]),
    effective_at: u64,
    reason: TransitionReason,
    final_checkpoint: Option<LogCheckpointRef>,
) -> KeyTransition {
    let body = KeyTransitionBody {
        network_id: old.0.id.clone(),
        from_epoch: old.0.key_epoch,
        from_key_set_digest: key_set_digest(old.0).unwrap(),
        to: KeySet {
            key_epoch: new.0.key_epoch,
            log_public_key: new.0.log.public_key.clone(),
            witnesses: new.0.witnesses.clone(),
            threshold: new.0.threshold,
        },
        effective_at,
        reason,
        final_checkpoint,
    };
    let old_signatures = transition_signatures(&body, old.0, old.1);
    let new_signatures = transition_signatures(&body, new.0, new.1);
    KeyTransition {
        body,
        old_signatures,
        new_signatures,
    }
}

fn transition_signatures(
    body: &KeyTransitionBody,
    cfg: &NetworkVerificationConfig,
    keys: &[SigningKey],
) -> Vec<WitnessSignature> {
    // Well outside the config's skew; transition signatures have no skew rule.
    let signed_at = body.effective_at + 10_000;
    cfg.witnesses
        .iter()
        .zip(keys)
        .take(cfg.threshold)
        .map(|(witness, key)| WitnessSignature {
            witness_id: witness.id.clone(),
            signed_at,
            signature: sign_key_transition(body, signed_at, key).unwrap(),
        })
        .collect()
}

#[test]
fn receipt_counts_only_valid_in_policy_signatures() {
    let (cfg, keys) = config(1, 1, 4, 3);
    let mut signed = signed_receipt(
        &cfg,
        &keys,
        &[TIMESTAMP - 10, TIMESTAMP + 1, TIMESTAMP + 2, TIMESTAMP + 9],
    );
    // Fourth signer is in skew but does not have a valid signature.
    signed.signatures[3].signature[0] ^= 1;
    assert_eq!(
        verify_signed_attestation(&signed, &cfg).unwrap(),
        ReceiptVerification {
            verified_signatures: 3,
            required_signatures: 3,
            signed_at_earliest: TIMESTAMP - 10,
            signed_at_latest: TIMESTAMP + 2,
        }
    );

    let late = TIMESTAMP + 11;
    signed.signatures[3].signed_at = late;
    signed.signatures[3].signature = sign_receipt(&signed.attestation, late, &keys[3]);
    assert_eq!(
        verify_signed_attestation(&signed, &cfg)
            .unwrap()
            .signed_at_latest,
        TIMESTAMP + 2
    );
    signed.signatures.remove(1);
    assert!(matches!(
        verify_signed_attestation(&signed, &cfg),
        Err(WitnessError::InsufficientSignatures {
            got: 2,
            required: 3
        })
    ));
}

#[test]
fn receipt_rejects_wrong_epoch_network_time_and_signer_ids() {
    let (cfg, keys) = config(1, 1, 1, 1);
    let signed = signed_receipt(&cfg, &keys, &[TIMESTAMP]);
    let mut altered = signed.clone();
    altered.attestation.key_epoch = 2;
    assert!(matches!(
        verify_signed_attestation(&altered, &cfg),
        Err(WitnessError::KeyEpochMismatch {
            expected: 1,
            actual: 2
        })
    ));

    altered = signed.clone();
    altered.attestation.network_id = "other".into();
    assert!(matches!(
        verify_signed_attestation(&altered, &cfg),
        Err(WitnessError::NetworkIdMismatch { .. })
    ));

    altered = signed.clone();
    altered.signatures[0].signed_at += 1;
    assert!(matches!(
        verify_receipt_signature(
            &altered.attestation,
            &altered.signatures[0],
            &keys[0].verifying_key()
        ),
        Err(WitnessError::InvalidSignature)
    ));
    assert!(matches!(
        verify_signed_attestation(&altered, &cfg),
        Err(WitnessError::InsufficientSignatures {
            got: 0,
            required: 1
        })
    ));

    altered = signed.clone();
    altered.signatures.push(altered.signatures[0].clone());
    altered.signatures[1].signed_at = u64::MAX;
    assert!(matches!(
        verify_signed_attestation(&altered, &cfg),
        Err(WitnessError::DuplicateSigner(id)) if id == "w1"
    ));
    altered.signatures[1].witness_id = "unknown".into();
    assert!(matches!(
        verify_signed_attestation(&altered, &cfg),
        Err(WitnessError::WitnessNotFound(id)) if id == "unknown"
    ));
}

#[test]
fn checkpoint_and_receipt_signatures_are_not_interchangeable() {
    let (cfg, keys) = config(1, 1, 1, 1);
    let receipt = signed_receipt(&cfg, &keys, &[TIMESTAMP]);
    let checkpoint = head(&cfg, &[receipt_leaf(&receipt.attestation)]);
    let key = keys[0].verifying_key();
    let cosig = cosign(&checkpoint, &cfg.witnesses[0].id, TIMESTAMP, &keys[0]);

    verify_receipt_signature(&receipt.attestation, &receipt.signatures[0], &key).unwrap();
    verify_cosignature(&checkpoint, &cosig, &key).unwrap();
    let mut adapted_cosig = cosig.clone();
    adapted_cosig.signature[8..].copy_from_slice(&receipt.signatures[0].signature);
    assert!(verify_cosignature(&checkpoint, &adapted_cosig, &key).is_err());
    let mut adapted_receipt = receipt.signatures[0].clone();
    adapted_receipt.signature = cosig.signature[8..].to_vec();
    assert!(verify_receipt_signature(&receipt.attestation, &adapted_receipt, &key).is_err());
}

#[test]
fn config_validates_majority_skew_ids_and_keys() {
    let (mut cfg, _) = config(1, 1, 4, 2);
    assert!(cfg.validate().is_err());
    cfg.threshold = 3;
    cfg.validate().unwrap();
    for skew in [0, 1, 3600, 3601] {
        cfg.time_policy.max_skew_secs = skew;
        assert_eq!(cfg.validate().is_ok(), (1..=3600).contains(&skew));
    }
    cfg.time_policy = TimePolicy::default();
    let (single, _) = config(1, 1, 1, 1);
    single.validate().unwrap();

    let original = cfg.clone();
    cfg.witnesses[1].id = cfg.witnesses[0].id.clone();
    assert!(cfg.validate().is_err());
    cfg = original;
    cfg.witnesses[1].pubkey = cfg.witnesses[0].pubkey.to_uppercase();
    assert!(cfg.validate().is_err());
    let mut cfg = single.clone();
    for bad_name in ["", "w +", "w\u{2000}1", "w\u{7f}1", &"é".repeat(128)] {
        cfg.log.origin = bad_name.into();
        assert!(cfg.validate().is_err());
        cfg.log.origin = single.log.origin.clone();
        cfg.witnesses[0].id = bad_name.into();
        assert!(cfg.validate().is_err());
        cfg.witnesses[0].id = single.witnesses[0].id.clone();
    }
    cfg.log.public_key = cfg.witnesses[0].pubkey.to_uppercase();
    assert!(cfg.validate().is_err());
    cfg.log.public_key = "not-a-key".into();
    assert!(cfg.validate().is_err());

    let mut identity = [0; 32];
    identity[0] = 1;
    assert!(decode_public_key(&hex::encode(identity)).is_err());
    let bad_key = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    let sig = WitnessSignature {
        witness_id: "w1".into(),
        signed_at: TIMESTAMP,
        signature: [identity, [0; 32]].concat(),
    };
    assert!(verify_receipt_signature(&receipt(&single), &sig, &bad_key).is_err());
}

#[test]
fn config_reserves_a_checkpoint_signature_line_for_the_log() {
    let limit = note::MAX_SIGNATURES as u8;
    let (fits, _) = config(1, 1, limit - 1, usize::from(limit / 2));
    fits.validate().unwrap();
    let (oversized, _) = config(1, 1, limit, usize::from(limit / 2 + 1));
    assert!(matches!(
        oversized.validate(),
        Err(WitnessError::InvalidVerificationConfig(reason))
            if reason.contains("too many signers")
    ));
}

#[test]
fn operator_config_projects_only_public_fields_and_defaults_skew() {
    let (cfg, _) = config(1, 1, 1, 1);
    let input = serde_json::json!({
        "id": cfg.id,
        "key_epoch": cfg.key_epoch,
        "log": cfg.log,
        "threshold": cfg.threshold,
        "witnesses": [{
            "id": cfg.witnesses[0].id,
            "pubkey": cfg.witnesses[0].pubkey,
            "endpoint": "http://localhost",
            "auth_token": "test-only",
        }],
        "federation": false,
        "external_anchors": false,
        "time_policy": {}
    });
    let cfg: NetworkConfig = serde_json::from_value(input.clone()).unwrap();
    assert_eq!(cfg.witnesses[0].auth_token.as_deref(), Some("test-only"));
    assert!(serde_json::to_value(&cfg).unwrap()["witnesses"][0]
        .get("auth_token")
        .is_none());
    let projected = cfg.verification_config().unwrap();
    assert_eq!(projected.time_policy.max_skew_secs, 300);
    let public = serde_json::to_value(&projected).unwrap();
    assert!(public["witnesses"][0].get("endpoint").is_none());
    assert!(public["witnesses"][0].get("auth_token").is_none());
    assert_eq!(
        serde_json::from_value::<NetworkVerificationConfig>(input).unwrap(),
        projected
    );
}

#[test]
fn receipt_leaf_commits_to_every_field() {
    let (cfg, _) = config(1, 1, 1, 1);
    let a = receipt(&cfg);
    let leaf = receipt_leaf(&a);
    for changed in [
        Attestation {
            timestamp: a.timestamp + 1,
            ..a.clone()
        },
        Attestation {
            sequence: a.sequence + 1,
            ..a.clone()
        },
        Attestation {
            key_epoch: a.key_epoch + 1,
            ..a.clone()
        },
        Attestation {
            hash: [0; 32],
            ..a.clone()
        },
        Attestation {
            network_id: "other".into(),
            ..a.clone()
        },
    ] {
        assert_ne!(receipt_leaf(&changed), leaf);
    }
}

#[test]
fn signed_checkpoint_and_inclusion_require_authentic_head_and_path() {
    let (cfg, keys) = config(1, 1, 1, 1);
    let history = KeyHistory::single(cfg.clone()).verify(&cfg).unwrap();
    let leaves = [[0; 32], receipt_leaf(&receipt(&cfg)), [2; 32]];
    let text = checkpoint_note(&cfg, &keys, &leaves);
    let proof = inclusion(1, &leaves, text.clone());
    let verify = |proof: &LogInclusionProof, leaf| {
        verify_log_inclusion(proof, leaf, &history, TIMESTAMP, None)
    };
    assert_eq!(
        verify(&proof, leaves[1]).unwrap().checkpoint,
        head(&cfg, &leaves)
    );
    let decoded: LogInclusionProof =
        serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
    assert_eq!(
        verify(&decoded, leaves[1]).unwrap().fresh_as_of,
        TIMESTAMP + 3
    );
    assert!(verify(&proof, leaves[0]).is_err());
    let mut altered = proof.clone();
    altered.tree_size += 1;
    assert!(matches!(
        verify(&altered, leaves[1]),
        Err(WitnessError::InvalidProof(_))
    ));
    altered = proof.clone();
    let mut note = Note::parse(&text).unwrap();
    let mut altered_head = Checkpoint::from_note_text(&note.text).unwrap();
    altered_head.root_hash[0] ^= 1;
    note.text = altered_head.to_note_text();
    altered.checkpoint = note.format();
    assert!(matches!(
        verify(&altered, leaves[1]),
        Err(WitnessError::InvalidSignature)
    ));
    altered = proof.clone();
    let mut note = Note::parse(&text).unwrap();
    note.signatures[0].signature[0] ^= 1;
    altered.checkpoint = note.format();
    assert!(matches!(
        verify(&altered, leaves[1]),
        Err(WitnessError::InvalidSignature)
    ));
}

#[test]
fn consistency_verifies_both_checkpoints_and_supports_rotation() {
    let (cfg, keys) = config(1, 1, 1, 1);
    let (next, next_keys) = config(2, 2, 1, 1);
    let single = KeyHistory::single(cfg.clone()).verify(&cfg).unwrap();
    let history = KeyHistory {
        genesis: cfg.clone(),
        transitions: vec![transition(
            (&cfg, &keys),
            (&next, &next_keys),
            TIMESTAMP,
            TransitionReason::Routine,
            None,
        )],
    }
    .verify(&next)
    .unwrap();
    let leaves: Vec<_> = (0..7).map(|i| [i; 32]).collect();
    let proof = LogConsistencyProof {
        old_checkpoint: checkpoint_note(&cfg, &keys, &leaves[..3]),
        new_checkpoint: checkpoint_note(&cfg, &keys, &leaves),
        hashes: consistency_path(3, &leaves).unwrap(),
    };
    let mut decoded: LogConsistencyProof =
        serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
    verify_log_consistency(&decoded, &history, TIMESTAMP, None).unwrap();
    decoded.hashes[0][0] ^= 1;
    assert!(matches!(
        verify_log_consistency(&decoded, &history, TIMESTAMP, None),
        Err(WitnessError::InvalidProof(_))
    ));
    let rotated = LogConsistencyProof {
        new_checkpoint: checkpoint_note(&next, &next_keys, &leaves),
        ..proof
    };
    let (a, b) = verify_log_consistency(&rotated, &history, TIMESTAMP, None).unwrap();
    assert_eq!((a.key_epoch, b.key_epoch), (1, 2));
    assert!(verify_log_consistency(&rotated, &single, TIMESTAMP, None).is_err());
    let mut other = next;
    other.log.origin = "other.example/network".into();
    let unrelated = LogConsistencyProof {
        new_checkpoint: checkpoint_note(&other, &next_keys, &leaves),
        ..rotated
    };
    assert!(matches!(
        verify_log_consistency(&unrelated, &history, TIMESTAMP, None),
        Err(WitnessError::InvalidCheckpoint(_))
    ));
}

#[test]
fn checkpoint_chooses_newest_complete_epoch_without_mixing_keys() {
    let (old, old_keys) = config(1, 1, 3, 2);
    let (new, new_keys) = config(2, 4, 3, 2);
    let history = KeyHistory {
        genesis: old.clone(),
        transitions: vec![transition(
            (&old, &old_keys),
            (&new, &new_keys),
            TIMESTAMP,
            TransitionReason::Routine,
            None,
        )],
    }
    .verify(&new)
    .unwrap();
    let leaves = [[1; 32]];
    let first = Note::parse(&checkpoint_note(&old, &old_keys, &leaves)).unwrap();
    let second = Note::parse(&checkpoint_note(&new, &new_keys, &leaves)).unwrap();
    assert_eq!(first.text, second.text);
    let verify = |note: &Note| verify_checkpoint(&note.format(), &history, TIMESTAMP, None);

    let mut combined = first.clone();
    combined
        .signatures
        .extend_from_slice(&second.signatures[..2]);
    assert_eq!(verify(&combined).unwrap().key_epoch, 1);
    combined.signatures.push(second.signatures[2].clone());
    assert_eq!(verify(&combined).unwrap().key_epoch, 2);

    combined.signatures[0].signature[0] ^= 1;
    assert!(matches!(
        verify(&combined),
        Err(WitnessError::InvalidSignature)
    ));
    let mixed = Note {
        text: first.text,
        signatures: vec![
            second.signatures[0].clone(), // new log key
            first.signatures[1].clone(),  // old signer key
            second.signatures[2].clone(), // new signer key
        ],
    };
    assert!(matches!(
        verify(&mixed),
        Err(WitnessError::InsufficientSignatures {
            got: 1,
            required: 2
        })
    ));
}

#[test]
fn routine_chain_accepts_an_exact_pin_and_rejects_missing_or_broken_transitions() {
    let (initial, first_keys) = config(1, 1, 3, 2);
    let (next, next_keys) = config(2, 4, 3, 2);
    let (last, last_keys) = config(3, 7, 3, 2);
    let chain = KeyHistory {
        genesis: initial.clone(),
        transitions: vec![
            transition(
                (&initial, &first_keys),
                (&next, &next_keys),
                TIMESTAMP,
                TransitionReason::Routine,
                None,
            ),
            transition(
                (&next, &next_keys),
                (&last, &last_keys),
                TIMESTAMP,
                TransitionReason::Routine,
                None,
            ),
        ],
    };
    for pin in [&initial, &next, &last] {
        let verified = chain.verify(pin).unwrap();
        assert_eq!(verified.config_for_epoch(1), Some(&initial));
        assert_eq!(verified.current(), &last);
        assert_eq!(
            verified.retirement(1).unwrap(),
            &Retirement {
                reason: TransitionReason::Routine,
                effective_at: TIMESTAMP,
                final_checkpoint: None,
            }
        );
        assert!(verified.retirement(3).is_none());
        let old_receipt = signed_receipt(&initial, &first_keys, &[TIMESTAMP; 2]);
        assert_eq!(
            verify_receipt_with_history(&old_receipt, &verified)
                .unwrap()
                .verified_signatures,
            2
        );
        let mut unknown = old_receipt;
        unknown.attestation.key_epoch = 4;
        assert!(matches!(
            verify_receipt_with_history(&unknown, &verified),
            Err(WitnessError::UnknownKeyEpoch(4))
        ));
    }
    let mut bad_pin = next.clone();
    bad_pin.time_policy.max_skew_secs += 1;
    assert!(matches!(
        chain.verify(&bad_pin),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
    let mut bad_pin = next.clone();
    bad_pin.log.origin = "wrong.example/log".into();
    assert!(matches!(
        chain.verify(&bad_pin),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
    let mut changed_log_key = chain.clone();
    changed_log_key.transitions[0].body.to.log_public_key =
        encode_public_key(&log_key(200).verifying_key());
    assert!(matches!(
        changed_log_key.verify(&initial),
        Err(WitnessError::InsufficientSignatures { .. })
    ));
    let mut modified = chain.clone();
    modified.transitions[0].old_signatures.pop();
    assert!(matches!(
        modified.verify(&initial),
        Err(WitnessError::InsufficientSignatures {
            got: 1,
            required: 2
        })
    ));
    modified = chain.clone();
    modified.transitions[0].new_signatures.pop();
    assert!(matches!(
        modified.verify(&initial),
        Err(WitnessError::InsufficientSignatures {
            got: 1,
            required: 2
        })
    ));
    modified = chain.clone();
    modified.transitions[0].body.to.key_epoch += 1;
    assert!(matches!(
        modified.verify(&initial),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
    modified = chain.clone();
    modified.transitions[0].body.reason = TransitionReason::Compromise;
    assert!(matches!(
        modified.verify(&initial),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
    modified = chain;
    modified.transitions[1].body.effective_at -= 1;
    assert!(matches!(
        modified.verify(&initial),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
}

#[test]
fn later_pin_authenticates_departing_keys_through_the_signed_digest() {
    let (initial, first_keys) = config(1, 1, 1, 1);
    let (next, next_keys) = config(2, 2, 1, 1);
    let transition = transition(
        (&initial, &first_keys),
        (&next, &next_keys),
        TIMESTAMP,
        TransitionReason::Routine,
        None,
    );
    let history = KeyHistory {
        genesis: initial.clone(),
        transitions: vec![transition],
    };
    assert_eq!(
        history.verify(&next).unwrap().config_for_epoch(1),
        Some(&initial)
    );

    let mut changed_log_key = history.clone();
    changed_log_key.genesis.log.public_key = encode_public_key(&log_key(200).verifying_key());
    assert!(matches!(
        changed_log_key.verify(&next),
        Err(WitnessError::InvalidKeyHistory(_))
    ));

    let mut bad = history.clone();
    let transition = &mut bad.transitions[0];
    transition.body.from_key_set_digest[0] ^= 1;
    transition.old_signatures = transition_signatures(&transition.body, &initial, &first_keys);
    transition.new_signatures = transition_signatures(&transition.body, &next, &next_keys);
    assert!(matches!(
        bad.verify(&next),
        Err(WitnessError::InvalidKeyHistory(_))
    ));

    let (substitute, other_keys) = config(1, 99, 1, 1);
    let mut bad = history;
    bad.genesis = substitute;
    assert!(matches!(
        bad.verify(&next),
        Err(WitnessError::InvalidKeyHistory(_))
    ));
    let transition = &mut bad.transitions[0];
    transition.body.from_key_set_digest = key_set_digest(&bad.genesis).unwrap();
    transition.old_signatures = transition_signatures(&transition.body, &bad.genesis, &other_keys);
    assert!(matches!(
        bad.verify(&next),
        Err(WitnessError::InsufficientSignatures { .. })
    ));
}

#[test]
fn compromised_receipt_requires_inclusion_at_authenticated_final_checkpoint() {
    let (old, old_keys) = config(1, 1, 1, 1);
    let (new, new_keys) = config(2, 2, 1, 1);
    let signed = signed_receipt(&old, &old_keys, &[TIMESTAMP + 1]);
    let leaves = [receipt_leaf(&signed.attestation), [1; 32]];
    let checkpoint = LogCheckpointRef {
        tree_size: leaves.len() as u64,
        root_hash: merkle_tree_hash(&leaves),
    };
    let effective_at = TIMESTAMP + 500;
    let history = KeyHistory {
        genesis: old.clone(),
        transitions: vec![transition(
            (&old, &old_keys),
            (&new, &new_keys),
            effective_at,
            TransitionReason::Compromise,
            Some(checkpoint),
        )],
    }
    .verify(&new)
    .unwrap();
    assert!(matches!(
        verify_receipt_with_history(&signed, &history),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));

    let mut bundle = ProofBundle {
        signed_attestation: signed,
        log_inclusion: None,
    };
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, None),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));
    // The note is irrelevant to the transition-authenticated proof.
    let proof = inclusion(0, &leaves, "not a signed note".into());
    bundle.log_inclusion = Some(proof.clone());
    let verified = verify_proof_bundle(&bundle, &history, TIMESTAMP, None).unwrap();
    assert!(verified.anchored_by_key_transition);
    assert_eq!(verified.existed_no_later_than, effective_at);
    assert_eq!(verified.receipt.signed_at_latest, TIMESTAMP + 1);
    assert_eq!(verified.log_tree_size, Some(2));
    assert_eq!(verified.log_leaf_index, Some(0));
    assert_eq!(verified.checkpoint_fresh_as_of, None);

    // An explicit witness policy cannot be satisfied by a transition anchor.
    let witness_key = SigningKey::from_bytes(&[0x77; 32]);
    let policy = WitnessPolicy {
        witnesses: vec![
            cosigner_vkey("witness.example/w1", &witness_key.verifying_key()).to_string(),
        ],
        threshold: 1,
    };
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, Some(&policy)),
        Err(WitnessError::InvalidWitnessPolicy(_))
    ));

    let mut wrong_size = proof.clone();
    wrong_size.tree_size += 1;
    bundle.log_inclusion = Some(wrong_size);
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, None),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));
    let mut wrong_root = proof.clone();
    wrong_root.audit_path[0][0] ^= 1;
    bundle.log_inclusion = Some(wrong_root);
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, None),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));
    bundle.log_inclusion = Some(proof);
    bundle.signed_attestation.signatures.clear();
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, None),
        Err(WitnessError::InsufficientSignatures { .. })
    ));
}

#[test]
fn bundle_verifies_every_present_proof_against_trusted_checkpoint_epoch() {
    let (old, old_keys) = config(1, 1, 1, 1);
    let (new, new_keys) = config(2, 2, 1, 1);
    let mut chain = KeyHistory {
        genesis: old.clone(),
        transitions: vec![transition(
            (&old, &old_keys),
            (&new, &new_keys),
            TIMESTAMP + 500,
            TransitionReason::Routine,
            None,
        )],
    };
    let history = chain.verify(&old).unwrap();
    let signed = signed_receipt(&old, &old_keys, &[TIMESTAMP + 3]);
    let leaves = [[1; 32], receipt_leaf(&signed.attestation)];
    let mut bundle = ProofBundle {
        signed_attestation: signed,
        log_inclusion: None,
    };
    let bare = verify_proof_bundle_with_config(&bundle, &old, TIMESTAMP, None).unwrap();
    assert!(!bare.anchored_by_key_transition);
    assert_eq!(bare.existed_no_later_than, TIMESTAMP + 3);
    assert_eq!(bare.log_tree_size, None);
    assert_eq!(bare.checkpoint_fresh_as_of, None);
    let policy = WitnessPolicy {
        witnesses: vec![
            cosigner_vkey(&new.witnesses[0].id, &new_keys[0].verifying_key()).to_string(),
        ],
        threshold: 1,
    };
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, Some(&policy)),
        Err(WitnessError::InvalidWitnessPolicy(_))
    ));

    let valid = inclusion(1, &leaves, checkpoint_note(&new, &new_keys, &leaves));
    bundle.log_inclusion = Some(valid.clone());
    let verified = verify_proof_bundle(&bundle, &history, TIMESTAMP, Some(&policy)).unwrap();
    assert_eq!(verified.log_leaf_index, Some(1));
    assert_eq!(verified.checkpoint_fresh_as_of, Some(TIMESTAMP + 3));
    assert!(matches!(
        verify_proof_bundle_with_config(&bundle, &old, TIMESTAMP, None),
        Err(WitnessError::InvalidCheckpoint(_))
    ));

    bundle.log_inclusion.as_mut().unwrap().audit_path[0][0] ^= 1;
    assert!(matches!(
        verify_proof_bundle(&bundle, &history, TIMESTAMP, None),
        Err(WitnessError::InvalidProof(_))
    ));
    bundle.log_inclusion = Some(valid);
    bundle.signed_attestation = signed_receipt(&new, &new_keys, &[TIMESTAMP]);
    assert!(verify_proof_bundle(&bundle, &history, TIMESTAMP, None).is_err()); // leaf commits to epoch

    let leaves = [receipt_leaf(&bundle.signed_attestation.attestation)];
    let note = checkpoint_note(&old, &old_keys, &leaves);
    chain.transitions[0] = transition(
        (&old, &old_keys),
        (&new, &new_keys),
        TIMESTAMP + 500,
        TransitionReason::Compromise,
        Some(LogCheckpointRef {
            tree_size: 1,
            root_hash: merkle_tree_hash(&leaves),
        }),
    );
    bundle.log_inclusion = Some(inclusion(0, &leaves, note.clone()));
    let compromised = chain.verify(&new).unwrap();
    assert!(matches!(
        verify_checkpoint(&note, &compromised, TIMESTAMP, None),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));
    assert!(matches!(
        verify_proof_bundle(&bundle, &compromised, TIMESTAMP, None),
        Err(WitnessError::EpochCompromised { epoch: 1 })
    ));
}

fn head(cfg: &NetworkVerificationConfig, leaves: &[[u8; 32]]) -> Checkpoint {
    Checkpoint {
        origin: cfg.log.origin.clone(),
        tree_size: leaves.len() as u64,
        root_hash: merkle_tree_hash(leaves),
    }
}

#[test]
fn signer_checkpoint_verifies_and_rejects_tampering() {
    let (cfg, keys) = config(1, 50, 3, 2);
    let leaves: Vec<[u8; 32]> = (0u8..4).map(|i| [i; 32]).collect();
    let checkpoint = head(&cfg, &leaves);
    let timestamp = TIMESTAMP + 5_000; // monitor helper has no freshness rule
    let name = &cfg.witnesses[1].id;
    let witness = cosigner_vkey(name, &keys[1].verifying_key());
    let wrong_witness = cosigner_vkey(name, &keys[0].verifying_key());
    let log = log_signature(&checkpoint, &log_key(cfg.key_epoch));
    let sig = cosign(&checkpoint, name, timestamp, &keys[1]);
    let text = signed_checkpoint_note(&checkpoint, log.clone(), vec![sig.clone()]);
    let verify = |text: &str, witness: &Vkey| verify_witness_checkpoint(text, &cfg, witness);
    assert_eq!(
        verify(&text, &witness).unwrap(),
        (checkpoint.clone(), timestamp)
    );
    assert!(verify(&text, &wrong_witness).is_err());
    assert!(verify(&text, &log_vkey(name, &keys[1].verifying_key())).is_err());
    let mut note = Note::parse(&text).unwrap();
    note.signatures.remove(0);
    assert!(verify(&note.format(), &witness).is_err());
    let mut bad_time = sig;
    bad_time.signature[7] ^= 1;
    assert!(matches!(
        verify(
            &signed_checkpoint_note(&checkpoint, log, vec![bad_time]),
            &witness
        ),
        Err(WitnessError::InvalidSignature)
    ));
    let (other_epoch, _) = config(2, 50, 3, 2);
    assert!(verify_witness_checkpoint(&text, &other_epoch, &witness).is_err());
}

#[test]
fn checkpoint_conflict_and_extension() {
    let (cfg, _) = config(1, 60, 3, 2);
    let leaves: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();
    let mut forked = leaves.clone();
    forked[2] = [0xee; 32];

    let small = head(&cfg, &leaves[..3]);
    let big = head(&cfg, &leaves);
    let big_fork = head(&cfg, &forked);

    assert!(!checkpoints_conflict(&big, &big));
    assert!(checkpoints_conflict(&big, &big_fork));
    assert!(
        !checkpoints_conflict(&small, &big),
        "different sizes need a proof"
    );

    let proof = consistency_path(3, &leaves).unwrap();
    assert!(checkpoint_extends(&small, &big, &proof));
    assert!(checkpoint_extends(&big, &big, &[]));
    assert!(
        !checkpoint_extends(&big, &small, &proof),
        "shrinking is never an extension"
    );
    assert!(!checkpoint_extends(
        &small,
        &big_fork,
        &consistency_path(3, &forked).unwrap()
    ));
    assert!(!checkpoint_extends(&big, &big_fork, &[]));
}
