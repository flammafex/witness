#![cfg(feature = "test-tsa")]

use std::collections::BTreeMap;

use cms::{
    content_info::ContentInfo,
    revocation::{RevocationInfoChoice, RevocationInfoChoices},
    signed_data::SignedData,
};
use const_oid::db::rfc5280::{ID_CE_DELTA_CRL_INDICATOR, ID_CE_ISSUING_DISTRIBUTION_POINT};
use der::{asn1::OctetString, Any, Decode, Encode};
use witness_evidence::{
    sha256,
    testing::{TestPki, TestPkiOptions},
    token::{request, token_from_response, verify},
    validation::complete,
    Digest, EvidenceError, EvidenceSources, Fetch, Result, TrustPolicy, VerifyOptions,
};
use x509_cert::{crl::CertificateList, ext::Extension};

const GEN_TIME: u64 = 1_770_000_000;
const NOW: u64 = GEN_TIME + 10;
const EXPIRES: u64 = GEN_TIME + 60;

#[derive(Default)]
struct MockFetch(BTreeMap<String, Vec<u8>>);

#[async_trait::async_trait]
impl Fetch for MockFetch {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        self.0
            .get(url)
            .cloned()
            .ok_or_else(|| EvidenceError::Fetch("CRL unavailable".into()))
    }

    async fn post_timestamp_query(&self, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        panic!("completion does not request a new timestamp")
    }
}

fn fixture(intermediate: bool) -> (TestPki, Vec<u8>, Digest, TrustPolicy) {
    let pki = TestPki::new(TestPkiOptions {
        not_before: GEN_TIME - 60,
        not_after: EXPIRES,
        intermediate,
        omit_intermediate: intermediate,
        ..TestPkiOptions::default()
    })
    .unwrap();
    let imprint = sha256(b"revocation test");
    let (query, nonce) = request(&imprint).unwrap();
    let reply = pki.issue(&query, GEN_TIME).unwrap();
    let token = token_from_response(&reply, &imprint, nonce).unwrap();
    let trust = TrustPolicy::from_pem_or_der(&[pki.root_der().to_vec()]).unwrap();
    (pki, token, imprint, trust)
}

fn options(live_at: Option<u64>) -> VerifyOptions {
    VerifyOptions {
        valid_at: NOW,
        require_revocation: true,
        live_at,
    }
}

fn with_crls(token: &[u8], crls: &[Vec<u8>]) -> Vec<u8> {
    let mut content = ContentInfo::from_der(token).unwrap();
    let mut signed = content.content.decode_as::<SignedData>().unwrap();
    signed.crls = (!crls.is_empty()).then(|| {
        RevocationInfoChoices::try_from(
            crls.iter()
                .map(|crl| RevocationInfoChoice::Crl(CertificateList::from_der(crl).unwrap()))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    });
    content.content = Any::encode_from(&signed).unwrap();
    content.to_der().unwrap()
}

fn signed_fields(token: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let signed = ContentInfo::from_der(token)
        .unwrap()
        .content
        .decode_as::<SignedData>()
        .unwrap();
    (
        signed.encap_content_info.to_der().unwrap(),
        signed.signer_infos.to_der().unwrap(),
    )
}

fn sources(crls: Vec<Vec<u8>>) -> (EvidenceSources, MockFetch) {
    let mut fetcher = MockFetch::default();
    let mut urls = Vec::new();
    for (index, crl) in crls.into_iter().enumerate() {
        let url = format!("https://test.invalid/{index}");
        fetcher.0.insert(url.clone(), crl);
        urls.push(url);
    }
    (
        EvidenceSources {
            intermediates: Vec::new(),
            crl_urls: urls,
        },
        fetcher,
    )
}

#[tokio::test]
async fn completion_embeds_full_path_preserving_signed_bytes() {
    let (pki, token, imprint, trust) = fixture(true);
    let tsa_crl = pki.crl(GEN_TIME, NOW + 600, &[]).unwrap();
    let ca_crl = pki.root_crl(GEN_TIME, NOW + 600, &[]).unwrap();
    let (mut source, fetcher) = sources(vec![tsa_crl.clone(), ca_crl.clone()]);
    source.intermediates = vec![pki.intermediate_der().unwrap().to_vec()];
    source
        .crl_urls
        .insert(0, "https://test.invalid/unavailable".into());
    let completed = complete(&token, &trust, &source, &fetcher, NOW)
        .await
        .unwrap();
    assert_ne!(completed, token);
    assert_eq!(signed_fields(&token), signed_fields(&completed));
    let verified = verify(&completed, &imprint, &trust, options(Some(NOW))).unwrap();
    assert_eq!(
        verified.path,
        [
            pki.tsa_der(),
            pki.intermediate_der().unwrap(),
            pki.root_der()
        ]
    );
    let without_ca = with_crls(&completed, &[tsa_crl]);
    assert!(matches!(
        verify(&without_ca, &imprint, &trust, options(None)),
        Err(EvidenceError::Revocation(_))
    ));
    let without_leaf = with_crls(&completed, &[ca_crl]);
    assert!(matches!(
        verify(&without_leaf, &imprint, &trust, options(None)),
        Err(EvidenceError::Revocation(_))
    ));
    let no_crls = with_crls(&completed, &[]);
    assert!(matches!(
        verify(&no_crls, &imprint, &trust, options(None)),
        Err(EvidenceError::Revocation(_))
    ));
    assert_eq!(signed_fields(&token), signed_fields(&no_crls));
    verify(
        &no_crls,
        &imprint,
        &trust,
        VerifyOptions {
            require_revocation: false,
            ..options(None)
        },
    )
    .unwrap();
}

#[tokio::test]
async fn completion_rejects_revoked_tsa_even_with_other_good_crl() {
    let (pki, token, imprint, trust) = fixture(false);
    let revoked = pki
        .crl(GEN_TIME + 1, NOW + 600, &[pki.tsa_serial()])
        .unwrap();
    let good = pki.crl(GEN_TIME, NOW + 600, &[]).unwrap();
    let embedded = with_crls(&token, &[good.clone(), revoked.clone()]);
    let error = verify(&embedded, &imprint, &trust, options(Some(NOW))).unwrap_err();
    assert!(
        matches!(error, EvidenceError::Revocation(ref reason) if reason.contains("is revoked"))
    );
    let (source, fetcher) = sources(vec![good, revoked]);
    let error = complete(&token, &trust, &source, &fetcher, NOW)
        .await
        .unwrap_err();
    assert!(
        matches!(error, EvidenceError::Revocation(ref reason) if reason.contains("is revoked"))
    );
}

#[tokio::test]
async fn crl_coverage_interval_boundaries_are_inclusive() {
    let (pki, token, imprint, trust) = fixture(false);
    for this_update in [GEN_TIME - 1, EXPIRES + 1] {
        let unusable = pki.crl(this_update, NOW + 600, &[]).unwrap();
        let embedded = with_crls(&token, std::slice::from_ref(&unusable));
        assert!(matches!(
            verify(&embedded, &imprint, &trust, options(None)),
            Err(EvidenceError::Revocation(_))
        ));
        let (source, fetcher) = sources(vec![unusable]);
        assert!(matches!(
            complete(&token, &trust, &source, &fetcher, NOW).await,
            Err(EvidenceError::Pending(_))
        ));
    }
    for this_update in [GEN_TIME, EXPIRES] {
        let crl = pki.crl(this_update, NOW + 600, &[]).unwrap();
        verify(&with_crls(&token, &[crl]), &imprint, &trust, options(None)).unwrap();
    }
}

#[tokio::test]
async fn live_use_requires_a_strictly_future_next_update() {
    let (pki, token, imprint, trust) = fixture(false);
    for next in [None, Some(NOW - 1), Some(NOW)] {
        let crl = pki
            .crl_with_extensions(GEN_TIME, next, &[], Vec::new())
            .unwrap();
        let embedded = with_crls(&token, std::slice::from_ref(&crl));
        verify(&embedded, &imprint, &trust, options(None)).unwrap();
        assert!(matches!(
            verify(&embedded, &imprint, &trust, options(Some(NOW))),
            Err(EvidenceError::Revocation(_))
        ));
        let (source, fetcher) = sources(vec![crl]);
        assert!(matches!(
            complete(&token, &trust, &source, &fetcher, NOW).await,
            Err(EvidenceError::Pending(_))
        ));
    }
    let fresh = pki.crl(GEN_TIME, NOW + 1, &[]).unwrap();
    verify(
        &with_crls(&token, &[fresh]),
        &imprint,
        &trust,
        options(Some(NOW)),
    )
    .unwrap();
}

#[tokio::test]
async fn foreign_or_incomplete_crls_do_not_supply_coverage() {
    let (pki, token, imprint, trust) = fixture(false);
    let (foreign, _, _, _) = fixture(false);
    // Both fixtures have the same issuer DN but different keys.
    let wrong_key = foreign.crl(GEN_TIME, NOW + 600, &[]).unwrap();
    let mut invalid = vec![wrong_key];
    for (oid, extn_value) in [
        // V2 delta CRL indicator.
        (ID_CE_DELTA_CRL_INDICATOR, 1u64.to_der().unwrap()),
        // IDP with onlyContainsUserCerts and with indirectCRL, respectively.
        (
            ID_CE_ISSUING_DISTRIBUTION_POINT,
            vec![0x30, 3, 0x81, 1, 0xff],
        ),
        (
            ID_CE_ISSUING_DISTRIBUTION_POINT,
            vec![0x30, 3, 0x84, 1, 0xff],
        ),
    ] {
        invalid.push(
            pki.crl_with_extensions(
                GEN_TIME,
                Some(NOW + 600),
                &[],
                vec![Extension {
                    extn_id: oid,
                    critical: false,
                    extn_value: OctetString::new(extn_value).unwrap(),
                }],
            )
            .unwrap(),
        );
    }
    for crl in invalid {
        assert!(matches!(
            verify(
                &with_crls(&token, std::slice::from_ref(&crl)),
                &imprint,
                &trust,
                options(None)
            ),
            Err(EvidenceError::Revocation(_))
        ));
        let (source, fetcher) = sources(vec![crl]);
        assert!(matches!(
            complete(&token, &trust, &source, &fetcher, NOW).await,
            Err(EvidenceError::Pending(_))
        ));
    }
}
