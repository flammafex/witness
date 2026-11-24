use std::time::Duration;

use cms::{
    content_info::{CmsVersion, ContentInfo},
    signed_data::{EncapsulatedContentInfo, SignedData, SignerInfos},
};
use const_oid::db::{rfc5911::ID_SIGNED_DATA, rfc5912::ID_SHA_256};
use der::{
    asn1::{Any, GeneralizedTime, Int, ObjectIdentifier, OctetString},
    Decode, Encode,
};
use spki::AlgorithmIdentifierOwned;
use witness_evidence::{
    asn1::{EncryptionInfo, EvidenceRecord},
    record, sha256, Digest, EvidenceError,
};
use x509_tsp::{MessageImprint, TspVersion, TstInfo};

const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const WRONG_ALG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

fn algorithm(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    }
}

// A structurally encoded CMS/TSTInfo fixture, deliberately unsigned. Only
// construction and pre-token-verification error paths use these tokens.
fn unsigned_token(oid: ObjectIdentifier, imprint: &[u8], gen_time: u64) -> Vec<u8> {
    let info = TstInfo {
        version: TspVersion::V1,
        policy: ObjectIdentifier::new_unwrap("1.2.3.4"),
        message_imprint: MessageImprint {
            hash_algorithm: algorithm(oid),
            hashed_message: OctetString::new(imprint).unwrap(),
        },
        serial_number: Int::new(&[1]).unwrap(),
        gen_time: GeneralizedTime::from_unix_duration(Duration::from_secs(gen_time)).unwrap(),
        accuracy: None,
        ordering: false,
        nonce: None,
        tsa: None,
        extensions: None,
    };
    let octets = OctetString::new(info.to_der().unwrap()).unwrap();
    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: Default::default(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: TST_INFO,
            econtent: Some(Any::encode_from(&octets).unwrap()),
        },
        certificates: None,
        crls: None,
        signer_infos: SignerInfos(Default::default()),
    };
    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).unwrap(),
    }
    .to_der()
    .unwrap()
}

fn singleton_record() -> (Digest, Vec<u8>, Vec<u8>) {
    let leaf = sha256(b"single object");
    let token = unsigned_token(ID_SHA_256, &leaf, 100);
    let record = record::create(&[vec![leaf]], &token).unwrap();
    (leaf, token, record)
}

#[test]
fn singleton_record_and_renewal_round_trip_and_preserve_exact_token_bytes() {
    let (leaf, initial_token, initial) = singleton_record();
    let digest = sha256(&initial_token);
    assert_eq!(record::renewal_leaf(&initial).unwrap(), digest);
    let next_token = unsigned_token(ID_SHA_256, &digest, 200);
    let renewed = record::append_renewal(&initial, &next_token).unwrap();
    assert_eq!(record::renewal_leaf(&renewed).unwrap(), sha256(&next_token));

    for (der, expected) in [
        (&initial, vec![(&initial_token, leaf)]),
        (
            &renewed,
            vec![(&initial_token, leaf), (&next_token, digest)],
        ),
    ] {
        let decoded = EvidenceRecord::from_der(der).unwrap();
        assert_eq!(&decoded.to_der().unwrap(), der);
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.digest_algorithms, [algorithm(ID_SHA_256)]);
        let [chain] = decoded.archive_time_stamp_sequence.as_slice() else {
            panic!("expected one chain");
        };
        assert_eq!(chain.len(), expected.len());
        for (stamp, (token, leaf)) in chain.iter().zip(expected) {
            assert_eq!(stamp.time_stamp.as_der(), token);
            assert_eq!(stamp.digest_algorithm, None);
            let tree = stamp.reduced_hashtree.as_ref().unwrap();
            assert_eq!(tree, &[vec![OctetString::new(leaf).unwrap()]]);
        }
    }
}

#[test]
fn malformed_trailing_and_noncanonical_der_are_rejected() {
    let (_, token, valid) = singleton_record();
    let mut trailing = valid.clone();
    trailing.extend([5, 0]); // extra DER NULL
    assert!(matches!(
        record::renewal_leaf(&trailing),
        Err(EvidenceError::Encoding(_))
    ));
    assert!(matches!(
        record::renewal_leaf(&valid[..valid.len() - 1]),
        Err(EvidenceError::Encoding(_))
    ));

    let leaf = sha256(b"single object");
    let algorithm = hex::decode("300b0609608648016503040201").unwrap();
    let algorithm_oid = &algorithm[2..];
    let partial = tlv(0x30, &tlv(0x04, &leaf));
    let implicit_tree = tlv(0xa2, &partial);
    let mut stamp_body = implicit_tree.clone();
    stamp_body.extend(&token);
    let known = wire_record(&algorithm, &[], &stamp_body);
    assert_eq!(known, valid);

    // [2] IMPLICIT directly contains PartialHashtree(s), not a wrapper.
    let mut explicit_tree = tlv(0xa2, &tlv(0x30, &partial));
    explicit_tree.extend(&token);
    assert!(matches!(
        record::renewal_leaf(&wire_record(&algorithm, &[], &explicit_tree)),
        Err(EvidenceError::Encoding(_))
    ));

    // der's optional-context decoder otherwise silently skips the
    // duplicate [0] when it looks ahead for [1].
    let implicit_algorithm = tlv(0xa0, algorithm_oid);
    let mut duplicate_field = implicit_algorithm.clone();
    duplicate_field.extend(&implicit_algorithm);
    duplicate_field.extend(&implicit_tree);
    duplicate_field.extend(&token);
    assert!(matches!(
        record::renewal_leaf(&wire_record(&algorithm, &[], &duplicate_field)),
        Err(EvidenceError::Encoding(_))
    ));

    let mut empty_content_info = implicit_tree;
    empty_content_info.extend([0x30, 0x00]);
    assert!(matches!(
        record::renewal_leaf(&wire_record(&algorithm, &[], &empty_content_info)),
        Err(EvidenceError::Encoding(_))
    ));
}

#[test]
fn accepts_implicit_optional_fields_without_changing_token_bytes() {
    let (leaf, token, _) = singleton_record();
    let algorithm_der = hex::decode("300b0609608648016503040201").unwrap();
    let attr = hex::decode("300906032a030431020500").unwrap(); // { 1.2.3.4, SET { NULL } }
    let crypto_infos = tlv(0xa0, &attr);
    let mut stamp = tlv(0xa0, &algorithm_der[2..]);
    stamp.extend(tlv(0xa1, &attr));
    stamp.extend(tlv(0xa2, &tlv(0x30, &tlv(0x04, &leaf))));
    stamp.extend(&token);
    let wire = wire_record(&algorithm_der, &crypto_infos, &stamp);

    let decoded = EvidenceRecord::from_der(&wire).unwrap();
    assert_eq!(decoded.to_der().unwrap(), wire);
    assert_eq!(decoded.crypto_infos.unwrap().len(), 1);
    let stamp = &decoded.archive_time_stamp_sequence[0][0];
    assert_eq!(stamp.attributes.as_ref().unwrap().len(), 1);
    assert_eq!(stamp.digest_algorithm, Some(algorithm(ID_SHA_256)));
    assert_eq!(record::renewal_leaf(&wire).unwrap(), sha256(&token));
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    let length = u8::try_from(value.len()).unwrap(); // these fixtures are small
    if length >= 128 {
        der.push(0x81);
    }
    der.push(length);
    der.extend(value);
    der
}

fn wire_record(algorithm: &[u8], optional_fields: &[u8], stamp_body: &[u8]) -> Vec<u8> {
    let mut record_body = vec![0x02, 0x01, 0x01]; // INTEGER 1
    record_body.extend(tlv(0x30, algorithm));
    record_body.extend(optional_fields);
    let stamp = tlv(0x30, stamp_body);
    record_body.extend(tlv(0x30, &tlv(0x30, &stamp)));
    tlv(0x30, &record_body)
}

#[test]
fn unsupported_or_empty_wire_fields_are_rejected() {
    let (_, token, valid) = singleton_record();
    let original = EvidenceRecord::from_der(&valid).unwrap();
    let mut record = original.clone();
    let chain = record.archive_time_stamp_sequence[0].clone();
    record.archive_time_stamp_sequence.push(chain);
    let multi_chain = record.to_der().unwrap();
    for actual in [
        record::renewal_leaf(&multi_chain).unwrap_err(),
        record::append_renewal(&multi_chain, &token).unwrap_err(),
    ] {
        assert!(matches!(
            actual,
            EvidenceError::InvalidRecord(message) if message.contains("multiple")
        ));
    }

    let mut record = original.clone();
    record.encryption_info = Some(EncryptionInfo {
        encryption_info_type: ObjectIdentifier::new_unwrap("1.2.3.4"),
        encryption_info_value: Any::null(),
    });
    assert!(matches!(
        record::renewal_leaf(&record.to_der().unwrap()),
        Err(EvidenceError::InvalidRecord(message)) if message.contains("encrypted")
    ));

    let mut record = original.clone();
    record.version = 2;
    assert!(matches!(
        record::renewal_leaf(&record.to_der().unwrap()),
        Err(EvidenceError::InvalidRecord(message)) if message.contains("version")
    ));

    let mut record = original;
    record.archive_time_stamp_sequence[0].clear();
    assert!(matches!(
        record::renewal_leaf(&record.to_der().unwrap()),
        Err(EvidenceError::InvalidRecord(message)) if message.contains("empty")
    ));
}

#[test]
fn non_sha256_in_record_or_archive_timestamp_is_rejected() {
    let (_, _, valid) = singleton_record();
    let original = EvidenceRecord::from_der(&valid).unwrap();
    let mut wrong_record_algorithm = original.clone();
    wrong_record_algorithm
        .digest_algorithms
        .push(algorithm(WRONG_ALG));
    let mut wrong_stamp_algorithm = original;
    wrong_stamp_algorithm.archive_time_stamp_sequence[0][0].digest_algorithm =
        Some(algorithm(WRONG_ALG));
    for invalid in [wrong_record_algorithm, wrong_stamp_algorithm] {
        assert!(matches!(
            record::renewal_leaf(&invalid.to_der().unwrap()),
            Err(EvidenceError::InvalidRecord(message)) if message.contains("SHA-256")
        ));
    }
}

#[test]
fn construction_rejects_bad_imprint_and_proof_shapes() {
    let (leaf, token, valid) = singleton_record();
    let wrong_algorithm = unsigned_token(WRONG_ALG, &leaf, 200);
    let short_imprint = unsigned_token(ID_SHA_256, &leaf[..31], 200);
    assert!(record::create(&[vec![leaf]], &wrong_algorithm).is_err());
    assert!(record::create(&[vec![leaf]], &short_imprint).is_err());
    assert!(record::create(&[vec![leaf, leaf]], &token).is_err());
    assert!(record::append_renewal(&valid, &token).is_err());

    let mut trailing = token;
    trailing.extend([5, 0]);
    assert!(record::create(&[vec![leaf]], &trailing).is_err());
}
