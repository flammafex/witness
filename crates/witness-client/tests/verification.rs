use witness_client::{
    receipt_leaf, verify_for_hash, verify_log_inclusion, Attestation, Error, LogInclusionProof,
    NetworkVerificationConfig, SignedAttestation, SignedTreeHead,
};
use witness_core::{
    encode_public_key, generate_keypair, merkle::merkle_tree_hash, sign_checkpoint, sign_receipt,
    TreeHead, VerificationWitnessInfo, WitnessError, WitnessSignature,
};

#[test]
fn receipt_and_inclusion_bind_hash_and_full_record() {
    let (key, public) = generate_keypair();
    let config = NetworkVerificationConfig {
        id: "net".into(),
        key_epoch: 2,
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
    let tree_head = TreeHead {
        network_id: config.id.clone(),
        key_epoch: config.key_epoch,
        tree_size: 1,
        timestamp: 110,
        root_hash: merkle_tree_hash(&[leaf]),
    };
    let proof = LogInclusionProof {
        leaf_index: 0,
        tree_size: 1,
        audit_path: vec![],
        sth: SignedTreeHead {
            signatures: vec![WitnessSignature {
                witness_id: "w1".into(),
                signed_at: 110,
                signature: sign_checkpoint(&tree_head, 110, &key),
            }],
            tree_head,
        },
    };
    assert_eq!(verify_log_inclusion(&proof, leaf, &config).unwrap(), 1);
    let mut wrong_receipt = receipt.attestation.clone();
    wrong_receipt.sequence += 1;
    assert!(verify_log_inclusion(&proof, receipt_leaf(&wrong_receipt), &config).is_err());
    assert!(verify_log_inclusion(&proof, hash, &config).is_err());
    let mut wrong_size = proof.clone();
    wrong_size.tree_size += 1;
    assert!(verify_log_inclusion(&wrong_size, leaf, &config).is_err());
    let mut wrong_signature = proof;
    wrong_signature.sth.signatures[0].signature[0] ^= 1;
    assert!(verify_log_inclusion(&wrong_signature, leaf, &config).is_err());
}
