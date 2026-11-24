#![cfg(feature = "test-tsa")]

use std::collections::HashMap;

use der::{asn1::OctetString, Decode, Encode};
use witness_evidence::{
    asn1::{EvidenceRecord, TimeStamp},
    record, sha256,
    testing::{TestPki, TestPkiOptions},
    token, validation, Digest, EvidenceError, EvidenceSources, Fetch, HashTree, Result,
    TrustPolicy,
};

const START: u64 = 1_700_000_000;
const INITIAL_TIME: u64 = START + 120;
const RENEWAL_TIME: u64 = START + 480;
const FIRST_EXPIRY: u64 = START + 600;
const CHECK_TIME: u64 = START + 900;
const SECOND_EXPIRY: u64 = START + 1_200;
const LEAF_CRL: &str = "https://fixtures.invalid/leaf.crl";
const ROOT_CRL: &str = "https://fixtures.invalid/root.crl";

struct CrlFetch(HashMap<&'static str, Vec<u8>>);

#[async_trait::async_trait]
impl Fetch for CrlFetch {
    async fn get(&self, url: &str) -> Result<Vec<u8>> {
        self.0
            .get(url)
            .cloned()
            .ok_or_else(|| EvidenceError::Fetch("unexpected fixture URL".into()))
    }

    async fn post_timestamp_query(&self, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Err(EvidenceError::Fetch("unexpected fixture request".into()))
    }
}

fn test_pki(not_after: u64, intermediate: bool) -> TestPki {
    TestPki::new(TestPkiOptions {
        not_before: START,
        not_after,
        intermediate,
        ..Default::default()
    })
    .unwrap()
}

fn trust(pkis: &[&TestPki]) -> TrustPolicy {
    let anchors: Vec<_> = pkis.iter().map(|pki| pki.root_der().to_vec()).collect();
    let intermediates = pkis
        .iter()
        .filter_map(|pki| pki.intermediate_der().map(<[u8]>::to_vec))
        .collect();
    TrustPolicy::from_pem_or_der(&anchors)
        .unwrap()
        .with_intermediates(intermediates)
}

fn issue(pki: &TestPki, imprint: &Digest, gen_time: u64) -> Vec<u8> {
    let (request, nonce) = token::request(imprint).unwrap();
    let response = pki.issue(&request, gen_time).unwrap();
    token::token_from_response(&response, imprint, nonce).unwrap()
}

async fn complete(pki: &TestPki, policy: &TrustPolicy, issued: &[u8], gen_time: u64) -> Vec<u8> {
    let now = gen_time + 1;
    // These CRLs expire shortly after collection. Historical verification
    // must use them even when nextUpdate is in the past.
    let next_update = now + 60;
    let mut crl_urls = vec![LEAF_CRL.to_owned()];
    let mut crls = HashMap::from([(LEAF_CRL, pki.crl(now, next_update, &[]).unwrap())]);
    if pki.intermediate_der().is_some() {
        crl_urls.push(ROOT_CRL.to_owned());
        crls.insert(ROOT_CRL, pki.root_crl(now, next_update, &[]).unwrap());
    }
    let sources = EvidenceSources {
        crl_urls,
        ..Default::default()
    };
    validation::complete(issued, policy, &sources, &CrlFetch(crls), now)
        .await
        .unwrap()
}

#[tokio::test]
async fn batch_renewed_by_second_tsa_verifies_after_first_tsa_expires() {
    let tsa1 = test_pki(FIRST_EXPIRY, true);
    let tsa2 = test_pki(SECOND_EXPIRY, false);
    let policy = trust(&[&tsa1, &tsa2]);
    let leaves = [
        sha256(b"object a"),
        sha256(b"object b"),
        sha256(b"object c"),
    ];
    let batch = HashTree::build(&leaves).unwrap();
    let issued = issue(&tsa1, &batch.root(), INITIAL_TIME);
    let original = complete(&tsa1, &policy, &issued, INITIAL_TIME).await;
    let renewal_leaf = sha256(&original);
    let issued = issue(&tsa2, &renewal_leaf, RENEWAL_TIME);
    let renewal = complete(&tsa2, &policy, &issued, RENEWAL_TIME).await;

    for (index, leaf) in leaves.iter().enumerate() {
        let initial = record::create(&batch.reduced(index).unwrap(), &original).unwrap();
        assert_eq!(record::renewal_leaf(&initial).unwrap(), renewal_leaf);

        let before_expiry = record::verify(&initial, leaf, &policy, RENEWAL_TIME).unwrap();
        assert_eq!(before_expiry.timestamps[0].token.imprint, batch.root());
        assert_eq!(before_expiry.expires_at, FIRST_EXPIRY);
        assert!(matches!(
            record::verify(&initial, leaf, &policy, CHECK_TIME),
            Err(EvidenceError::Untrusted(_))
        ));

        let renewed = record::append_renewal(&initial, &renewal).unwrap();
        let verified = record::verify(&renewed, leaf, &policy, CHECK_TIME).unwrap();
        assert_eq!(verified.timestamps.len(), 2);
        assert_eq!(verified.timestamps[0].token.gen_time, INITIAL_TIME);
        assert_eq!(verified.timestamps[0].token.imprint, batch.root());
        assert_eq!(verified.timestamps[1].token.gen_time, RENEWAL_TIME);
        assert_eq!(verified.timestamps[1].token.imprint, renewal_leaf);
        assert_eq!(verified.expires_at, SECOND_EXPIRY);

        let other = &leaves[(index + 1) % leaves.len()];
        assert!(matches!(
            record::verify(&renewed, other, &policy, CHECK_TIME),
            Err(EvidenceError::InvalidTree(_))
        ));
    }

    // An independently issued, otherwise valid original token over the
    // same root and genTime is not the token that was renewed.
    let issued = issue(&tsa1, &batch.root(), INITIAL_TIME);
    let other_original = complete(&tsa1, &policy, &issued, INITIAL_TIME).await;
    let initial = record::create(&batch.reduced(0).unwrap(), &original).unwrap();
    let renewed = record::append_renewal(&initial, &renewal).unwrap();
    let mut tampered = EvidenceRecord::from_der(&renewed).unwrap();
    tampered.archive_time_stamp_sequence[0][0].time_stamp =
        TimeStamp::from_der(&other_original).unwrap();
    assert!(matches!(
        record::verify(&tampered.to_der().unwrap(), &leaves[0], &policy, CHECK_TIME),
        Err(EvidenceError::InvalidTree(_))
    ));
}

#[tokio::test]
async fn signed_singleton_requires_exact_leaf_imprint_trust_and_crl() {
    let tsa = test_pki(FIRST_EXPIRY, false);
    let other_tsa = test_pki(SECOND_EXPIRY, false);
    let policy = trust(&[&tsa]);
    let leaf = sha256(b"singleton");
    let issued = issue(&tsa, &leaf, INITIAL_TIME);
    let frozen = complete(&tsa, &policy, &issued, INITIAL_TIME).await;
    let proof = [vec![leaf]];
    let record_der = record::create(&proof, &frozen).unwrap();
    let verified = record::verify(&record_der, &leaf, &policy, RENEWAL_TIME).unwrap();
    assert_eq!(verified.timestamps.len(), 1);
    assert_eq!(verified.timestamps[0].token.imprint, leaf);

    let mut record = EvidenceRecord::from_der(&record_der).unwrap();
    record.archive_time_stamp_sequence[0][0]
        .reduced_hashtree
        .as_mut()
        .unwrap()[0]
        .push(OctetString::new(leaf).unwrap());
    assert!(matches!(
        record::verify(&record.to_der().unwrap(), &leaf, &policy, RENEWAL_TIME),
        Err(EvidenceError::InvalidTree(_))
    ));

    let without_crl = record::create(&proof, &issued).unwrap();
    assert!(matches!(
        record::verify(&without_crl, &leaf, &policy, RENEWAL_TIME),
        Err(EvidenceError::Revocation(_))
    ));
    assert!(matches!(
        record::verify(&record_der, &leaf, &trust(&[&other_tsa]), RENEWAL_TIME),
        Err(EvidenceError::Untrusted(_))
    ));

    let wrong_proof = [vec![sha256(b"wrong object")]];
    let wrong_imprint = record::create(&wrong_proof, &frozen).unwrap();
    assert!(matches!(
        record::verify(&wrong_imprint, &wrong_proof[0][0], &policy, RENEWAL_TIME),
        Err(EvidenceError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn rejects_renewals_at_or_before_original_time_or_after_its_cert_expires() {
    let tsa1 = test_pki(FIRST_EXPIRY, false);
    let tsa2 = test_pki(SECOND_EXPIRY, false);
    let policy = trust(&[&tsa1, &tsa2]);
    let leaf = sha256(b"renewed object");
    let issued = issue(&tsa1, &leaf, INITIAL_TIME);
    let frozen = complete(&tsa1, &policy, &issued, INITIAL_TIME).await;
    let initial = record::create(&[vec![leaf]], &frozen).unwrap();
    let renewal_leaf = record::renewal_leaf(&initial).unwrap();

    for gen_time in [INITIAL_TIME - 1, INITIAL_TIME, FIRST_EXPIRY + 1] {
        let issued = issue(&tsa2, &renewal_leaf, gen_time);
        let frozen = complete(&tsa2, &policy, &issued, gen_time).await;
        let renewed = record::append_renewal(&initial, &frozen).unwrap();
        let error = record::verify(&renewed, &leaf, &policy, CHECK_TIME).unwrap_err();
        if gen_time > FIRST_EXPIRY {
            assert!(matches!(error, EvidenceError::Untrusted(_)), "{error}");
        } else {
            assert!(
                matches!(&error, EvidenceError::InvalidRecord(message) if message.contains("strictly increasing")),
                "{error}",
            );
        }
    }
}
