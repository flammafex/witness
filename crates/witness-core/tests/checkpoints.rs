use ed25519_dalek::{Signature, SigningKey};
use witness_core::*;

const SPEC_VKEY: &str = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";
const SPEC_NOTE: &str = concat!(
    "This is an example message.\n\n",
    "— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n",
);

#[test]
fn verifies_the_c2sp_signed_note_example() {
    let vkey = Vkey::parse(SPEC_VKEY).unwrap();
    assert_eq!(vkey.to_string(), SPEC_VKEY);
    assert_eq!(vkey.sig_type, SIG_TYPE_ED25519);
    assert_eq!(vkey.key_id, 0x530d903a);
    let note = Note::parse(SPEC_NOTE).unwrap();
    assert_eq!(note.format(), SPEC_NOTE);
    assert_eq!(note.text, "This is an example message.\n");
    assert_eq!(note.signatures.len(), 1);
    assert_eq!(note.signatures[0].name, vkey.name);
    assert_eq!(note.signatures[0].key_id, vkey.key_id);
    let key = vkey.verifying_key().unwrap();
    let signature = Signature::from_slice(&note.signatures[0].signature).unwrap();
    key.verify_strict(note.text.as_bytes(), &signature).unwrap();
    assert!(key.verify_strict(b"not the note\n", &signature).is_err());
    let mut tampered = signature.to_bytes();
    tampered[0] ^= 1;
    assert!(key
        .verify_strict(note.text.as_bytes(), &Signature::from_bytes(&tampered))
        .is_err());
}

#[test]
fn note_requires_canonical_framing_and_base64() {
    for bad in [
        SPEC_NOTE.replace("message.", "message.\r"),
        SPEC_NOTE.replace("message.", "message.\t"),
        SPEC_NOTE.replace("message.", "message.\u{7f}"),
        SPEC_NOTE.replace("message.", "message.\u{0085}"),
        SPEC_NOTE.replace("— ", "– "),
        SPEC_NOTE.replace("— ", "—  "),
        SPEC_NOTE.replace("QM=", "QN="), // decodes identically if unused bits are ignored
        SPEC_NOTE.replace("QM=", "QM"),
        SPEC_NOTE.replace("QM=", "QM=="),
        SPEC_NOTE.replace("\n\n", "\n"),
        SPEC_NOTE.trim_end_matches('\n').into(),
        "message\n\n".into(),
        "message\n\n— example.com/foo AA==\n".into(),
        format!("{SPEC_NOTE}\n"),
    ] {
        assert!(Note::parse(&bad).is_err(), "{bad:?}");
    }

    let with_empty_lines = SPEC_NOTE.replace("This ", "\nIntro\n\nThis ");
    assert_eq!(
        Note::parse(&with_empty_lines).unwrap().format(),
        with_empty_lines
    );

    let mut note = Note::parse(SPEC_NOTE).unwrap();
    let sig = note.signatures[0].clone();
    note.signatures.extend((1..64).map(|id| NoteSignature {
        key_id: id,
        ..sig.clone()
    }));
    assert_eq!(Note::parse(&note.format()).unwrap().signatures.len(), 64);
    note.signatures.push(NoteSignature {
        key_id: 64,
        ..sig.clone()
    });
    assert!(Note::parse(&note.format()).is_err());
    note.signatures.truncate(1);
    note.signatures.push(sig);
    assert!(Note::parse(&note.format()).is_err());
}

#[test]
fn vkeys_require_canonical_ids_names_and_key_encoding() {
    for bad in [
        SPEC_VKEY.replace("530d903a", "530D903A"),
        SPEC_VKEY.replace("530d903a", "530d903b"),
        SPEC_VKEY.replace("530d903a", "530d903"),
        SPEC_VKEY.replace("example.com/foo", "example.com\u{a0}/foo"),
        format!("{SPEC_VKEY}="),
    ] {
        assert!(Vkey::parse(&bad).is_err(), "{bad:?}");
    }
    validate_name(&"é".repeat(127)).unwrap();
    assert!(validate_name(&"é".repeat(128)).is_err());
    assert!(validate_name("example.org+signer").is_err());
}

#[test]
fn checkpoint_text_and_cosignature_match_the_c2sp_example() {
    let text = concat!(
        "example.com/behind-the-sofa\n",
        "20852163\n",
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n",
    );
    let checkpoint = Checkpoint::from_note_text(text).unwrap();
    assert_eq!(checkpoint.tree_size, 20_852_163);
    assert_eq!(checkpoint.to_note_text(), text);
    assert_eq!(
        cosignature_message(&checkpoint, 1_679_315_147),
        b"cosignature/v1\ntime 1679315147\nexample.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
    );
    let time = 0x0123_4567_89ab_cdef;
    let key = SigningKey::from_bytes(&[0x21; 32]);
    let sig = cosign(&checkpoint, "example.org/witness", time, &key);
    assert_eq!(&sig.signature[..8], &[1, 35, 69, 103, 137, 171, 205, 239]);
    assert_eq!(
        verify_cosignature(&checkpoint, &sig, &key.verifying_key()).unwrap(),
        time
    );
    assert_eq!(
        Checkpoint::from_note_text(&text.replace("20852163", "0"))
            .unwrap()
            .tree_size,
        0
    );
    for bad in [
        format!("{text}extension\n"),
        format!("{text}\n"),
        text.replace("20852163", "020852163"),
        text.replace("20852163", "+20852163"),
        text.replace("20852163", "18446744073709551616"),
        text.replace("20852163", "２０８５２１６３"),
        text.replace("q2I=", "q2J="),
        text.replace("q2I=", "q2I"),
        text.replace("CsUYapGGPo4d", ""),
        text.trim_end_matches('\n').into(),
    ] {
        assert!(Checkpoint::from_note_text(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn checkpoint_quorum_known_key_failures_and_independent_policy() {
    let now = 1_700_000_000;
    let checkpoint = Checkpoint {
        origin: "log.example/checkpoint".into(),
        tree_size: 10,
        root_hash: [0x55; 32],
    };
    let log_key = SigningKey::from_bytes(&[0x10; 32]);
    let log_sig = log_signature(&checkpoint, &log_key);
    let signers: Vec<_> = (1..=3u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let config = NetworkVerificationConfig {
        id: "test".into(),
        key_epoch: 1,
        log: LogInfo {
            origin: checkpoint.origin.clone(),
            public_key: encode_public_key(&log_key.verifying_key()),
        },
        threshold: 2,
        witnesses: signers
            .iter()
            .enumerate()
            .map(|(i, key)| VerificationWitnessInfo {
                id: format!("signer.example/w{i}"),
                pubkey: encode_public_key(&key.verifying_key()),
            })
            .collect(),
        signature_scheme: SignatureScheme::Ed25519,
        time_policy: TimePolicy { max_skew_secs: 10 },
    };
    let [a, b, c] = [now - 40, now - 20, now + 10];
    let cosigs: Vec<_> = [a, b, c]
        .into_iter()
        .enumerate()
        .map(|(i, time)| cosign(&checkpoint, &config.witnesses[i].id, time, &signers[i]))
        .collect();
    let history = KeyHistory::single(config.clone()).verify(&config).unwrap();
    let format = |cosigs: Vec<_>| signed_checkpoint_note(&checkpoint, log_sig.clone(), cosigs);
    let check = |note: &str| verify_checkpoint(note, &history, now, None);
    let good = format(cosigs.iter().rev().cloned().collect());
    let verified = check(&good).unwrap();
    assert_eq!(verified.checkpoint, checkpoint);
    assert_eq!(verified.key_epoch, config.key_epoch);
    assert_eq!(verified.fresh_as_of, b);
    assert_eq!(
        verified
            .cosignatures
            .iter()
            .map(|c| c.timestamp)
            .collect::<Vec<_>>(),
        [a, b, c]
    );
    assert_eq!(
        verify_checkpoint_with_config(&good, &config, now, None).unwrap(),
        verified
    );
    assert!(verify_checkpoint_with_config(&good, &config, u64::MAX, None).is_ok());

    let no_log = Note {
        text: checkpoint.to_note_text(),
        signatures: cosigs.clone(),
    };
    assert!(matches!(
        check(&no_log.format()),
        Err(WitnessError::InvalidCheckpoint(_))
    ));
    assert!(matches!(
        check(&format(cosigs[..1].to_vec())),
        Err(WitnessError::InsufficientSignatures {
            got: 1,
            required: 2
        })
    ));
    let mut unknown = Note::parse(&good).unwrap();
    unknown.signatures.push(NoteSignature {
        name: cosigs[0].name.clone(),
        key_id: cosigs[0].key_id ^ 1,
        signature: vec![0],
    });
    unknown.signatures.push(NoteSignature {
        name: "unknown".into(),
        key_id: cosigs[0].key_id,
        signature: vec![0],
    });
    assert_eq!(check(&unknown.format()).unwrap(), verified);

    let mut bad = cosigs.clone(); // Still has a valid quorum, but a known signature failed.
    bad[2].signature[8] ^= 1;
    assert!(matches!(
        check(&format(bad)),
        Err(WitnessError::InvalidSignature)
    ));
    let mut future = cosigs.clone();
    future[2] = cosign(&checkpoint, &cosigs[2].name, now + 11, &signers[2]);
    assert!(matches!(
        check(&format(future)),
        Err(WitnessError::InvalidTimestamp)
    ));

    let external_key = SigningKey::from_bytes(&[0x40; 32]);
    let name = "independent.example/witness";
    let external = cosign(&checkpoint, name, now + 9, &external_key);
    let policy = WitnessPolicy {
        witnesses: vec![cosigner_vkey(name, &external_key.verifying_key()).to_string()],
        threshold: 1,
    };
    policy.validate().unwrap();
    let check_policy = |text: &str| verify_checkpoint(text, &history, now, Some(&policy));
    assert!(matches!(
        check_policy(&good),
        Err(WitnessError::InsufficientSignatures {
            got: 0,
            required: 1
        })
    ));
    let with_external = format([cosigs.clone(), vec![external.clone()]].concat());
    let verified = check_policy(&with_external).unwrap();
    assert_eq!(verified.fresh_as_of, b);
    assert_eq!(verified.cosignatures.len(), 4);
    assert_eq!(check(&with_external).unwrap().cosignatures.len(), 3);
    assert!(matches!(
        check_policy(&format(vec![cosigs[0].clone(), external])),
        Err(WitnessError::InsufficientSignatures {
            got: 1,
            required: 2
        })
    ));

    let duplicate = WitnessPolicy {
        witnesses: vec![
            policy.witnesses[0].clone(),
            cosigner_vkey("alias", &external_key.verifying_key()).to_string(),
        ],
        threshold: 2,
    };
    assert!(duplicate.validate().is_err());
    assert!(WitnessPolicy {
        witnesses: vec![log_vkey(name, &external_key.verifying_key()).to_string()],
        threshold: 1
    }
    .validate()
    .is_err());
}
