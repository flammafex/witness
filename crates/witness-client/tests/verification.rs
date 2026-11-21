use witness_client::{
    verify_for_hash, verify_log_inclusion, verify_log_inclusion_path, Attestation, Error,
    LogInclusionProofResponse, NetworkVerificationConfig, SignedAttestation, SignedTreeHead,
};
use witness_core::{
    merkle::{inclusion_path, merkle_tree_hash},
    TreeHead, VerificationWitnessInfo, WitnessError,
};

fn config(id: &str, keys: [&str; 2]) -> NetworkVerificationConfig {
    NetworkVerificationConfig {
        id: id.into(),
        witnesses: keys
            .iter()
            .enumerate()
            .map(|(index, key)| VerificationWitnessInfo {
                id: format!("w{}", index + 1),
                pubkey: (*key).into(),
            })
            .collect(),
        threshold: 2,
        signature_scheme: Default::default(),
        federation: Default::default(),
    }
}

fn signed(attestation: Attestation, signatures: [&str; 2]) -> SignedAttestation {
    let mut signed = SignedAttestation::new(attestation);
    for (index, signature) in signatures.iter().enumerate() {
        signed.add_signature(format!("w{}", index + 1), hex::decode(signature).unwrap());
    }
    signed
}

#[test]
fn receipt_verification_binds_expected_hash_before_checking_signatures() {
    // Accepted receipt from sdk/vectors/ed25519.json, also usable in crate-only builds.
    let config = config(
        "ed25519-net",
        [
            "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
            "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
        ],
    );
    let hash = [0xAB; 32];
    let mut signed = signed(
        Attestation {
            hash,
            timestamp: 1_700_000_000,
            network_id: config.id.clone(),
            sequence: 7,
        },
        [
            "69d0812417ebbf12698f6cd2cedd54f6c97adf555072fdb7f2520fc0031ba0b5709c0a72c0a1e448e4aa31fa5f2d7dc39369e04408b316c5e80157052f659905",
            "c344597f84350740859c4532eaa9a6175d4a83a2451201150c97022b165d1c9cd67240ae80a85ffe9bb1c8511e13d58754a4c03880141b39136f7eb096c8850c",
        ],
    );

    assert_eq!(verify_for_hash(&signed, hash, &config).unwrap(), 2);
    assert!(matches!(
        verify_for_hash(&signed, [0; 32], &config),
        Err(Error::HashMismatch { .. })
    ));
    signed.signatures.signatures.clear();
    assert!(matches!(
        verify_for_hash(&signed, [0; 32], &config),
        Err(Error::HashMismatch { .. })
    ));
    assert!(matches!(
        verify_for_hash(&signed, hash, &config),
        Err(Error::Verification(
            WitnessError::InsufficientSignatures { .. }
        ))
    ));
}

#[test]
fn log_inclusion_authenticates_the_head_and_binds_the_leaf_and_size() {
    // Accepted STH from sdk/vectors/sth.json and its generator's leaves.
    let mut config = config(
        "sth-ed25519",
        [
            "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
            "204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c21",
        ],
    );
    let leaves = [[0xAA; 32], [0xBB; 32], [0xCC; 32], [0xDD; 32], [0xEE; 32]];
    let tree_head = TreeHead {
        network_id: config.id.clone(),
        tree_size: leaves.len() as u64,
        timestamp: 1_700_000_010,
        root_hash: merkle_tree_hash(&leaves),
    };
    let sth = SignedTreeHead {
        signed_attestation: signed(
            tree_head.to_attestation(),
            [
                "02e071354c8d3fa101d03fe633b055a6a33044ec0dbc931db91c4bd6c331c8e3fb3ee2f62871ddadcd6e6ff83997817a8ee917f9a65237fbbc6b0e6f4baca80b",
                "f4dc0f101961daeb158caa06e1c221c2ac3fc66f057dc5acf14cb28fa68da7cbc1d8e6bfbcffc1565dd37c204b49a54e073931565648fda106edbf85f9fdfb08",
            ],
        ),
        tree_head,
    };
    let proof = LogInclusionProofResponse {
        leaf_index: 4,
        tree_size: sth.tree_size(),
        audit_path: inclusion_path(4, &leaves)
            .unwrap()
            .into_iter()
            .map(hex::encode)
            .collect(),
        sth,
    };
    assert_eq!(verify_log_inclusion(&proof, leaves[4], &config).unwrap(), 2);
    assert!(verify_log_inclusion(&proof, leaves[3], &config).is_err());

    let mut wrong_size = proof.clone();
    wrong_size.tree_size -= 1;
    assert!(verify_log_inclusion(&wrong_size, leaves[4], &config).is_err());

    let mut bad_signature = proof.clone();
    bad_signature.sth.signed_attestation.signatures.signatures[0].signature[0] ^= 1;
    assert!(verify_log_inclusion_path(&bad_signature, leaves[4]).is_ok());
    assert!(verify_log_inclusion(&bad_signature, leaves[4], &config).is_err());

    config.id = "wrong-network".into();
    assert!(matches!(
        verify_log_inclusion(&proof, leaves[4], &config),
        Err(Error::Verification(WitnessError::NetworkIdMismatch { .. }))
    ));
}
