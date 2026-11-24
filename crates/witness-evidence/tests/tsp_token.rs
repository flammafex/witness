#![cfg(feature = "test-tsa")]

use cms::{
    content_info::ContentInfo,
    signed_data::{SignedData, SignerInfos},
};
use const_oid::db::{
    rfc5911::{ID_CONTENT_TYPE, ID_MESSAGE_DIGEST},
    rfc5912::{ID_MGF_1, ID_RSASSA_PSS, ID_SHA_256, ID_SHA_384},
};
use der::{
    asn1::{AnyRef, Int, OctetString},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use spki::AlgorithmIdentifierOwned;
use witness_evidence::{
    sha256,
    testing::{TestPki, TestPkiOptions},
    token::{request, token_from_response, verify},
    EvidenceError, TrustPolicy, VerifyOptions,
};
use x509_cert::attr::Attribute;
use x509_tsp::{TimeStampReq, TimeStampResp, TspVersion};

const GEN_TIME: u64 = 1_770_000_000;
const EXPIRES: u64 = GEN_TIME + 60;

fn options() -> TestPkiOptions {
    TestPkiOptions {
        not_before: GEN_TIME - 60,
        not_after: EXPIRES,
        ..TestPkiOptions::default()
    }
}

fn verify_at(time: u64) -> VerifyOptions {
    VerifyOptions {
        valid_at: time,
        require_revocation: false,
        live_at: None,
    }
}

fn issue(pki: &TestPki) -> (Vec<u8>, [u8; 32], TrustPolicy) {
    let imprint = sha256(b"test TSP");
    let (query, nonce) = request(&imprint).unwrap();
    let response = pki.issue(&query, GEN_TIME).unwrap();
    let token = token_from_response(&response, &imprint, nonce).unwrap();
    let trust = TrustPolicy::from_pem_or_der(&[pki.root_der().to_vec()]).unwrap();
    (token, imprint, trust)
}

fn transform(token: &[u8], change: impl FnOnce(&mut SignedData)) -> Vec<u8> {
    let mut content = ContentInfo::from_der(token).unwrap();
    let mut signed = content.content.decode_as::<SignedData>().unwrap();
    change(&mut signed);
    content.content = Any::encode_from(&signed).unwrap();
    content.to_der().unwrap()
}

fn transform_signer(
    token: &[u8],
    change: impl FnOnce(&mut cms::signed_data::SignerInfo),
) -> Vec<u8> {
    transform(token, |signed| {
        let mut signer = signed.signer_infos.0.get(0).unwrap().clone();
        change(&mut signer);
        signed.signer_infos = SignerInfos::try_from(vec![signer]).unwrap();
    })
}

#[test]
fn request_and_response_round_trip_preserve_issued_der() {
    let pki = TestPki::new(options()).unwrap();
    let imprint = sha256(b"RFC 3161");
    let (query, nonce) = request(&imprint).unwrap();
    let mut parsed = TimeStampReq::from_der(&query).unwrap();
    assert_eq!(parsed.version, TspVersion::V1);
    assert_eq!(parsed.message_imprint.hash_algorithm.oid, ID_SHA_256);
    assert_eq!(parsed.message_imprint.hashed_message.as_bytes(), imprint);
    assert!(parsed.cert_req);
    assert_eq!(
        parsed.nonce.take().unwrap().to_der().unwrap(),
        nonce.to_der().unwrap()
    );

    for nonce in [nonce, u64::MAX, 0] {
        parsed.nonce = Some(Int::from_der(&nonce.to_der().unwrap()).unwrap());
        let response = pki.issue(&parsed.to_der().unwrap(), GEN_TIME).unwrap();
        let token = token_from_response(&response, &imprint, nonce).unwrap();
        let sequence = AnyRef::from_der(&response).unwrap();
        let mut reader = SliceReader::new(sequence.value()).unwrap();
        reader.decode::<AnyRef<'_>>().unwrap(); // status
        let exact_token = reader.read_slice(reader.remaining_len()).unwrap();
        assert_eq!(token, exact_token);

        let trust = TrustPolicy::from_pem_or_der(&[pki.root_pem().as_bytes().to_vec()]).unwrap();
        let verified = verify(&token, &imprint, &trust, verify_at(EXPIRES)).unwrap();
        assert_eq!(verified.gen_time, GEN_TIME);
        assert_eq!(verified.imprint, imprint);
        assert_eq!(verified.earliest_not_after, EXPIRES);
        assert!(verified
            .tsa_subject
            .contains("Witness TEST Time-stamp Authority"));
        assert_eq!(verified.path, [pki.tsa_der(), pki.root_der()]);
    }
}

#[derive(Sequence)]
struct Response {
    status: Status,
    token: Option<ContentInfo>,
}

#[derive(Sequence)]
struct Status {
    code: u8,
}

#[test]
fn response_requires_granted_matching_nonce_imprint_and_der() {
    let pki = TestPki::new(options()).unwrap();
    let imprint = sha256(b"query");
    let (query, nonce) = request(&imprint).unwrap();
    let response = pki.issue(&query, GEN_TIME).unwrap();
    let mut parsed = Response::from_der(&response).unwrap();
    for code in [1, 2] {
        parsed.status.code = code;
        assert!(matches!(
            token_from_response(&parsed.to_der().unwrap(), &imprint, nonce),
            Err(EvidenceError::Refused(_))
        ));
    }
    parsed.status.code = 0;
    parsed.token = None;
    assert!(token_from_response(&parsed.to_der().unwrap(), &imprint, nonce).is_err());
    assert!(token_from_response(&response, &imprint, nonce ^ 1).is_err());
    assert!(token_from_response(&response, &sha256(b"other"), nonce).is_err());

    let mut malformed = response.clone();
    malformed.push(0);
    assert!(matches!(
        token_from_response(&malformed, &imprint, nonce),
        Err(EvidenceError::Encoding(_))
    ));
    let mut ber = vec![0x30, 0x80]; // BER's indefinite-length SEQUENCE is not DER.
    ber.extend_from_slice(AnyRef::from_der(&response).unwrap().value());
    ber.extend_from_slice(&[0, 0]); // end-of-contents
    assert!(matches!(
        token_from_response(&ber, &imprint, nonce),
        Err(EvidenceError::Encoding(_))
    ));
    let mut query = TimeStampReq::from_der(&query).unwrap();
    query.nonce = None;
    let missing = pki.issue(&query.to_der().unwrap(), GEN_TIME).unwrap();
    assert!(token_from_response(&missing, &imprint, nonce).is_err());
}

#[test]
fn rejects_fractional_gen_time_with_clear_error() {
    let pki = TestPki::new(options()).unwrap();
    let (token, imprint, trust) = issue(&pki);
    let fractional = transform(&token, |signed| {
        let info =
            Any::from_der(signed.encap_content_info.econtent.as_ref().unwrap().value()).unwrap();
        let mut reader = SliceReader::new(info.value()).unwrap();
        let mut fields = Vec::new();
        for _ in 0..4 {
            reader
                .decode::<AnyRef<'_>>()
                .unwrap()
                .encode_to_vec(&mut fields)
                .unwrap();
        }
        let time: AnyRef<'_> = reader.decode().unwrap();
        assert_eq!(time.tag(), Tag::GeneralizedTime);
        let mut bytes = time.value().strip_suffix(b"Z").unwrap().to_vec();
        bytes.extend_from_slice(b".1Z");
        Any::new(Tag::GeneralizedTime, bytes)
            .unwrap()
            .encode_to_vec(&mut fields)
            .unwrap();
        fields.extend_from_slice(reader.read_slice(reader.remaining_len()).unwrap());
        let encoded = Any::new(Tag::Sequence, fields).unwrap().to_der().unwrap();
        signed.encap_content_info.econtent =
            Some(Any::encode_from(&OctetString::new(encoded).unwrap()).unwrap());
    });
    let error = verify(&fractional, &imprint, &trust, verify_at(GEN_TIME)).unwrap_err();
    assert!(error.to_string().contains("fractional seconds in genTime"));

    let response = Response {
        status: Status { code: 0 },
        token: Some(ContentInfo::from_der(&fractional).unwrap()),
    }
    .to_der()
    .unwrap();
    assert!(token_from_response(&response, &imprint, 0)
        .unwrap_err()
        .to_string()
        .contains("fractional seconds in genTime"));
}

#[test]
fn rejects_bad_tsa_certificate_and_cms_profiles() {
    for (fault, diagnostic) in [
        (
            TestPkiOptions {
                noncritical_eku: true,
                ..options()
            },
            "critical EKU",
        ),
        (
            TestPkiOptions {
                extra_eku: true,
                ..options()
            },
            "critical EKU",
        ),
        (
            TestPkiOptions {
                bad_key_usage: true,
                ..options()
            },
            "keyUsage",
        ),
        (
            TestPkiOptions {
                wrong_message_digest: true,
                ..options()
            },
            "messageDigest",
        ),
        (
            TestPkiOptions {
                mismatched_ess: true,
                ..options()
            },
            "ESSCertIDv2",
        ),
        (
            TestPkiOptions {
                two_signers: true,
                ..options()
            },
            "exactly one SignerInfo",
        ),
    ] {
        let pki = TestPki::new(fault).unwrap();
        let (token, imprint, trust) = issue(&pki);
        let error = verify(&token, &imprint, &trust, verify_at(GEN_TIME)).unwrap_err();
        assert!(
            error.to_string().contains(diagnostic),
            "{diagnostic}: {error}"
        );
    }
}

#[test]
fn rejects_duplicate_signed_attributes_wrong_content_type_and_bad_signature() {
    let pki = TestPki::new(options()).unwrap();
    let (token, imprint, trust) = issue(&pki);
    for oid in [ID_CONTENT_TYPE, ID_MESSAGE_DIGEST] {
        let duplicate = transform_signer(&token, |signer| {
            let invalid_value = Any::encode_from(&7u8).unwrap();
            signer
                .signed_attrs
                .as_mut()
                .unwrap()
                .insert(Attribute {
                    oid,
                    values: vec![invalid_value].try_into().unwrap(),
                })
                .unwrap();
        });
        assert!(verify(&duplicate, &imprint, &trust, verify_at(GEN_TIME))
            .unwrap_err()
            .to_string()
            .contains("must occur once"));
    }
    let bad = transform(&token, |signed| {
        signed.encap_content_info.econtent_type = ID_CONTENT_TYPE
    });
    assert!(verify(&bad, &imprint, &trust, verify_at(GEN_TIME))
        .unwrap_err()
        .to_string()
        .contains("encapsulated content type"));
    let bad = transform_signer(&token, |signer| {
        let mut signature = signer.signature.as_bytes().to_vec();
        let last = signature.last_mut().unwrap();
        *last ^= 1;
        signer.signature = OctetString::new(signature).unwrap();
    });
    assert!(verify(&bad, &imprint, &trust, verify_at(GEN_TIME))
        .unwrap_err()
        .to_string()
        .contains("signature does not verify"));
}

#[derive(Sequence)]
struct PssParams {
    #[asn1(context_specific = "0")]
    hash: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1")]
    mgf: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "2")]
    salt_length: u16,
    #[asn1(context_specific = "3", optional = "true")]
    trailer: Option<u16>,
}

#[test]
fn pss_only_selects_the_fixed_variant_for_the_signer_digest() {
    let pki = TestPki::new(options()).unwrap();
    let (token, imprint, trust) = issue(&pki);
    for (salt, mgf_digest, trailer, diagnostic) in [
        (32, ID_SHA_256, None, "signature does not verify"), // parameters accepted, but the key is ECDSA
        (20, ID_SHA_256, None, "unsupported or inconsistent"),
        (31, ID_SHA_256, None, "unsupported or inconsistent"),
        (32, ID_SHA_384, None, "unsupported or inconsistent"),
        (32, ID_SHA_256, Some(2), "unsupported or inconsistent"),
    ] {
        let pss = transform_signer(&token, |signer| {
            let params = PssParams {
                hash: signer.digest_alg.clone(),
                mgf: AlgorithmIdentifierOwned {
                    oid: ID_MGF_1,
                    parameters: Some(
                        Any::encode_from(&AlgorithmIdentifierOwned {
                            oid: mgf_digest,
                            parameters: None,
                        })
                        .unwrap(),
                    ),
                },
                salt_length: salt,
                trailer,
            };
            signer.signature_algorithm = AlgorithmIdentifierOwned {
                oid: ID_RSASSA_PSS,
                parameters: Some(Any::encode_from(&params).unwrap()),
            };
        });
        let error = verify(&pss, &imprint, &trust, verify_at(GEN_TIME)).unwrap_err();
        assert!(
            error.to_string().contains(diagnostic),
            "{diagnostic}: {error}"
        );
    }
}

#[test]
fn rejects_expired_path_at_reliance_and_gen_time_and_untrusted_root() {
    let pki = TestPki::new(options()).unwrap();
    let (token, imprint, trust) = issue(&pki);
    assert!(matches!(
        verify(&token, &imprint, &trust, verify_at(EXPIRES + 1)),
        Err(EvidenceError::Untrusted(_))
    ));

    let (query, nonce) = request(&imprint).unwrap();
    let issued_late = pki.issue(&query, EXPIRES + 1).unwrap();
    let issued_late = token_from_response(&issued_late, &imprint, nonce).unwrap();
    assert!(matches!(
        verify(&issued_late, &imprint, &trust, verify_at(GEN_TIME)),
        Err(EvidenceError::Untrusted(_))
    ));

    let other = TestPki::new(options()).unwrap();
    let wrong_trust = TrustPolicy::from_pem_or_der(&[other.root_der().to_vec()])
        .unwrap()
        .with_intermediates(vec![pki.root_der().to_vec()]);
    assert!(matches!(
        verify(&token, &imprint, &wrong_trust, verify_at(GEN_TIME)),
        Err(EvidenceError::Untrusted(_))
    ));
}

#[test]
fn missing_intermediate_is_supplied_by_policy_but_does_not_confer_trust() {
    let pki = TestPki::new(TestPkiOptions {
        intermediate: true,
        omit_intermediate: true,
        ..options()
    })
    .unwrap();
    let (token, imprint, trust) = issue(&pki);
    assert!(matches!(
        verify(&token, &imprint, &trust, verify_at(GEN_TIME)),
        Err(EvidenceError::Untrusted(_))
    ));
    let trust = trust.with_intermediates(vec![pki.intermediate_der().unwrap().to_vec()]);
    let verified = verify(&token, &imprint, &trust, verify_at(GEN_TIME)).unwrap();
    assert_eq!(
        verified.path,
        [
            pki.tsa_der(),
            pki.intermediate_der().unwrap(),
            pki.root_der()
        ]
    );
}

#[test]
fn persisted_pki_keeps_the_same_certificates_and_signing_keys() {
    let dir = std::env::temp_dir().join(format!("witness-test-tsa-{:016x}", rand::random::<u64>()));
    let created = TestPki::load_or_create(
        &dir,
        TestPkiOptions {
            intermediate: true,
            ..options()
        },
    )
    .unwrap();
    let loaded = TestPki::load_or_create(&dir, options()).unwrap();
    let saved_pem = std::fs::read_to_string(dir.join("root.pem")).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(saved_pem, created.root_pem());
    assert_eq!(loaded.root_der(), created.root_der());
    assert_eq!(loaded.intermediate_der(), created.intermediate_der());
    assert_eq!(loaded.tsa_der(), created.tsa_der());
    let (token, imprint, trust) = issue(&loaded);
    verify(&token, &imprint, &trust, verify_at(GEN_TIME)).unwrap();
    assert_eq!(
        loaded.root_crl(GEN_TIME, GEN_TIME + 10, &[]).unwrap(),
        created.root_crl(GEN_TIME, GEN_TIME + 10, &[]).unwrap(),
    );
    assert_eq!(
        loaded.crl(GEN_TIME, GEN_TIME + 10, &[]).unwrap(),
        created.crl(GEN_TIME, GEN_TIME + 10, &[]).unwrap(),
    );
}

#[test]
fn openssl_style_pem_bundles_and_malformed_trust_inputs() {
    let first = TestPki::new(options()).unwrap();
    let second = TestPki::new(options()).unwrap();
    let bundle = format!("{}{}", first.root_pem(), second.root_pem());
    let trust = TrustPolicy::from_pem_or_der(&[bundle.into_bytes()]).unwrap();
    assert_eq!(trust.anchors, [first.root_der(), second.root_der()]);
    assert!(TrustPolicy::from_pem_or_der(&[]).is_err());
    assert!(TrustPolicy::from_pem_or_der(&[vec![]]).is_err());
    assert!(TrustPolicy::from_pem_or_der(&[b"-----BEGIN CERTIFICATE-----".to_vec()]).is_err());
    assert!(
        TrustPolicy::from_pem_or_der(&[format!("{}x", first.root_pem()).into_bytes()]).is_err()
    );
    let (query, _) = request(&sha256(b"request")).unwrap();
    let reply = first.issue(&query, GEN_TIME).unwrap();
    assert!(TimeStampResp::from_der(&reply)
        .unwrap()
        .time_stamp_token
        .is_some());
}
