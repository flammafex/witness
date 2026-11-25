use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use ed25519_dalek::SigningKey;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use witness_core::{
    cosign, encode_public_key, log_signature, receipt_leaf, sign_receipt, signed_checkpoint_note,
    Attestation, Checkpoint, DocumentEvidence, EvidencePackage, KeyHistory, LogInclusionProof,
    LogInfo, NetworkVerificationConfig, ProofBundle, ReceiptEvidence, SignatureScheme,
    SignedAttestation, TimePolicy, VerificationWitnessInfo, EVIDENCE_PACKAGE_FORMAT,
};
use witness_custodian::{
    Custodian, ImportOutcome, RecordState, RenewOptions, RenewalStatus, DEFAULT_MARGIN_DAYS,
    OVERDUE_AFTER_SECONDS,
};
use witness_evidence::{
    record, sha256,
    testing::{TestPki, TestPkiOptions},
    token, validation, Digest, EvidenceError, EvidenceSources, Fetch, HashTree, TrustPolicy,
};

const ISSUED: u64 = 1_800_000_000;
const IMPORT_AT: u64 = ISSUED + 10;
const RENEW_AT: u64 = ISSUED + 600;
const TSA1_EXPIRY: u64 = ISSUED + 1_200;
const TSA2_EXPIRY: u64 = ISSUED + 365 * 86_400;
const TSA: &str = "https://tsa.example/timestamp";
const CRL: &str = "https://tsa.example/issuer.crl";
const ROOT_CRL: &str = "https://tsa.example/root.crl";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent = std::env::temp_dir();
        loop {
            let path = parent.join(format!(
                "witness-custody-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create test directory: {error}"),
            }
        }
    }

    fn join(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FakeFetch<'a> {
    pki: &'a TestPki,
    gen_time: u64,
    crls: Vec<(&'static str, Vec<u8>)>,
    posts: AtomicUsize,
    gets: AtomicUsize,
}

impl<'a> FakeFetch<'a> {
    fn new(pki: &'a TestPki, gen_time: u64, complete: bool) -> Self {
        let mut crls = vec![(CRL, pki.crl(gen_time, gen_time + 3_600, &[]).unwrap())];
        if pki.intermediate_der().is_some() && complete {
            crls.push((
                ROOT_CRL,
                pki.root_crl(gen_time, gen_time + 3_600, &[]).unwrap(),
            ));
        }
        Self {
            pki,
            gen_time,
            crls,
            posts: AtomicUsize::new(0),
            gets: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl Fetch for FakeFetch<'_> {
    async fn get(&self, url: &str) -> witness_evidence::Result<Vec<u8>> {
        self.gets.fetch_add(1, Relaxed);
        self.crls
            .iter()
            .find(|(expected, _)| url == *expected)
            .map(|(_, body)| body.clone())
            .ok_or_else(|| EvidenceError::Fetch("test CRL is unavailable".into()))
    }

    async fn post_timestamp_query(
        &self,
        url: &str,
        request_der: &[u8],
    ) -> witness_evidence::Result<Vec<u8>> {
        assert_eq!(url, TSA);
        self.posts.fetch_add(1, Relaxed);
        self.pki.issue(request_der, self.gen_time)
    }
}

struct Fixture {
    pin: NetworkVerificationConfig,
    tsa2: TestPki,
    import_policy: TrustPolicy,
    renewal_policy: TrustPolicy,
    sources: EvidenceSources,
    packages: [EvidencePackage; 2],
    unstapled_doc: Vec<u8>,
}

impl Fixture {
    async fn new() -> Self {
        let tsa1 = TestPki::new(TestPkiOptions {
            not_before: ISSUED - 86_400,
            not_after: TSA1_EXPIRY,
            ..Default::default()
        })
        .unwrap();
        let tsa2 = TestPki::new(TestPkiOptions {
            not_before: ISSUED - 86_400,
            not_after: TSA2_EXPIRY,
            intermediate: true,
            omit_intermediate: true,
            ..Default::default()
        })
        .unwrap();
        let import_policy = TrustPolicy::from_pem_or_der(&[tsa1.root_der().to_vec()]).unwrap();
        let sources = EvidenceSources {
            intermediates: vec![tsa2.intermediate_der().unwrap().to_vec()],
            crl_urls: vec![CRL.into(), ROOT_CRL.into()],
        };
        let renewal_policy = TrustPolicy::from_pem_or_der(&[
            tsa1.root_der().to_vec(),
            tsa2.root_pem().as_bytes().to_vec(),
        ])
        .unwrap()
        .with_intermediates(sources.intermediates.clone());
        let witness_key = SigningKey::from_bytes(&[11; 32]);
        let log_key = SigningKey::from_bytes(&[12; 32]);
        let pin = NetworkVerificationConfig {
            id: "custody-test".into(),
            key_epoch: 1,
            log: LogInfo {
                origin: "witness.example/custody".into(),
                public_key: encode_public_key(&log_key.verifying_key()),
            },
            witnesses: vec![VerificationWitnessInfo {
                id: "witness.example/signer".into(),
                pubkey: encode_public_key(&witness_key.verifying_key()),
            }],
            threshold: 1,
            signature_scheme: SignatureScheme::Ed25519,
            time_policy: TimePolicy::default(),
        };
        let mut packages = std::array::from_fn(|index| {
            let doc_hash = sha256(&[index as u8]);
            let attestation = Attestation {
                hash: doc_hash,
                timestamp: ISSUED - 60,
                network_id: pin.id.clone(),
                sequence: index as u64 + 1,
                key_epoch: pin.key_epoch,
            };
            let mut signed = SignedAttestation::new(attestation);
            signed.add_signature(
                pin.witnesses[0].id.clone(),
                ISSUED - 60,
                sign_receipt(&signed.attestation, ISSUED - 60, &witness_key),
            );
            let proof_bundle = (index == 0).then(|| {
                let root_hash =
                    witness_core::merkle::merkle_tree_hash(&[receipt_leaf(&signed.attestation)]);
                let checkpoint = Checkpoint {
                    origin: pin.log.origin.clone(),
                    tree_size: 1,
                    root_hash,
                };
                let note = signed_checkpoint_note(
                    &checkpoint,
                    log_signature(&checkpoint, &log_key),
                    vec![cosign(
                        &checkpoint,
                        &pin.witnesses[0].id,
                        ISSUED - 30,
                        &witness_key,
                    )],
                );
                ProofBundle {
                    signed_attestation: signed.clone(),
                    log_inclusion: Some(LogInclusionProof {
                        leaf_index: 0,
                        tree_size: 1,
                        audit_path: Vec::new(),
                        checkpoint: note,
                    }),
                }
            });
            // Preserve the original formatting: re-serializing would change
            // the bytes to which the archive timestamp commits.
            let mut content = serde_json::to_vec_pretty(&signed).unwrap();
            content.push(b'\n');
            EvidencePackage {
                format: EVIDENCE_PACKAGE_FORMAT.into(),
                document: DocumentEvidence {
                    sha256: doc_hash,
                    evidence_record: Vec::new(),
                },
                receipt: ReceiptEvidence {
                    sha256: sha256(&content),
                    content,
                    evidence_record: Vec::new(),
                },
                proof_bundle,
                key_history: KeyHistory::single(pin.clone()),
            }
        });
        let leaves: Vec<Digest> = packages
            .iter()
            .flat_map(|p| [p.document.sha256, p.receipt.sha256])
            .collect();
        let tree = HashTree::build(&leaves).unwrap();
        let fetch = FakeFetch::new(&tsa1, ISSUED, true);
        let (request, nonce) = token::request(&tree.root()).unwrap();
        let response = fetch.post_timestamp_query(TSA, &request).await.unwrap();
        let issued = token::token_from_response(&response, &tree.root(), nonce).unwrap();
        let unstapled_doc = record::create(&tree.reduced(0).unwrap(), &issued).unwrap();
        let frozen = validation::complete(
            &issued,
            &import_policy,
            &EvidenceSources {
                intermediates: Vec::new(),
                crl_urls: vec![CRL.into()],
            },
            &fetch,
            IMPORT_AT,
        )
        .await
        .unwrap();
        for (index, package) in packages.iter_mut().enumerate() {
            package.document.evidence_record =
                record::create(&tree.reduced(index * 2).unwrap(), &frozen).unwrap();
            package.receipt.evidence_record =
                record::create(&tree.reduced(index * 2 + 1).unwrap(), &frozen).unwrap();
        }
        Self {
            pin,
            tsa2,
            import_policy,
            renewal_policy,
            sources,
            packages,
            unstapled_doc,
        }
    }

    async fn import(&self, custodian: &Custodian, index: usize, now: u64) -> ImportOutcome {
        custodian
            .import(
                self.packages[index].clone(),
                &self.import_policy,
                &self.pin,
                None,
                now,
            )
            .await
            .unwrap()
    }

    fn options(&self, all: bool) -> RenewOptions<'_> {
        RenewOptions {
            tsa_url: TSA,
            policy: &self.renewal_policy,
            sources: &self.sources,
            margin_days: DEFAULT_MARGIN_DAYS,
            all,
        }
    }
}

async fn open_sqlite(path: &Path) -> SqlitePool {
    SqlitePool::connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .unwrap()
}

#[tokio::test]
async fn imports_and_exports_exact_receipt_bytes_and_proof_under_a_pin() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    let package = &fixture.packages[0];
    let hash = package.document.sha256;
    let mut bad_embedded_history = package.clone();
    bad_embedded_history.key_history.genesis.id = "not the pinned network".into();
    assert_eq!(
        custodian
            .import(
                bad_embedded_history,
                &fixture.import_policy,
                &fixture.pin,
                Some(package.key_history.clone()),
                IMPORT_AT,
            )
            .await
            .unwrap(),
        ImportOutcome::Imported
    );
    assert_eq!(
        fixture.import(&custodian, 0, IMPORT_AT).await,
        ImportOutcome::AlreadyPresent
    );
    let statuses = custodian.status().await.unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].hash, hex::encode(hash));
    assert_eq!(statuses[0].tip_gen_time, ISSUED);
    assert_eq!(statuses[0].receipt_tip_gen_time, ISSUED);
    assert_eq!(statuses[0].expires_at, TSA1_EXPIRY);
    assert_eq!(statuses[0].due_at, TSA1_EXPIRY - 90 * 86_400);

    let out = dir.join("export");
    custodian.export(hash, &out).await.unwrap();
    assert_eq!(
        fs::read(out.join("document.ers")).unwrap(),
        package.document.evidence_record
    );
    assert_eq!(
        fs::read(out.join("receipt.ers")).unwrap(),
        package.receipt.evidence_record
    );
    assert_eq!(
        fs::read(out.join("receipt.json")).unwrap(),
        package.receipt.content
    );
    for (name, expected) in [
        (
            "proof.json",
            serde_json::to_value(package.proof_bundle.as_ref().unwrap()).unwrap(),
        ),
        (
            "key-history.json",
            serde_json::to_value(&package.key_history).unwrap(),
        ),
        ("package.json", serde_json::to_value(package).unwrap()),
    ] {
        let stored: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join(name)).unwrap()).unwrap();
        assert_eq!(stored, expected);
    }
}

#[tokio::test]
async fn rejects_untrusted_or_mismatched_package_parts() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    let package = &fixture.packages[0];
    let mut wrong_pin = fixture.pin.clone();
    wrong_pin.id.push_str("-wrong");
    let untrusted = TrustPolicy::from_pem_or_der(&[fixture.tsa2.root_der().to_vec()]).unwrap();
    let mut missing_crl = package.clone();
    missing_crl.document.evidence_record = fixture.unstapled_doc.clone();
    let mut tampered = package.clone();
    let length = tampered.document.evidence_record.len();
    tampered.document.evidence_record[length - 1] ^= 1;
    let mut mismatched_receipt_bytes = package.clone();
    mismatched_receipt_bytes.receipt.content.push(b' ');
    let mut receipt_for_another_hash = package.clone();
    receipt_for_another_hash.document.sha256 = fixture.packages[1].document.sha256;
    let mut invalid_signature = fixture.packages[1].clone();
    let mut signed: SignedAttestation =
        serde_json::from_slice(&invalid_signature.receipt.content).unwrap();
    signed.signatures[0].signature[0] ^= 1;
    invalid_signature.receipt.content = serde_json::to_vec(&signed).unwrap();
    invalid_signature.receipt.sha256 = sha256(&invalid_signature.receipt.content);
    let mut mismatched_proof = package.clone();
    mismatched_proof
        .proof_bundle
        .as_mut()
        .unwrap()
        .signed_attestation
        .attestation
        .sequence += 1;
    let mut wrong_format = package.clone();
    wrong_format.format = "other/v1".into();

    for (package, pin, policy, expected) in [
        (
            package.clone(),
            &wrong_pin,
            &fixture.import_policy,
            "pinned network config",
        ),
        (
            package.clone(),
            &fixture.pin,
            &untrusted,
            "untrusted time-stamp authority",
        ),
        (
            missing_crl,
            &fixture.pin,
            &fixture.import_policy,
            "revocation",
        ),
        (
            tampered,
            &fixture.pin,
            &fixture.import_policy,
            "verify document evidence record",
        ),
        (
            mismatched_receipt_bytes,
            &fixture.pin,
            &fixture.import_policy,
            "receipt bytes do not match",
        ),
        (
            receipt_for_another_hash,
            &fixture.pin,
            &fixture.import_policy,
            "different document hash",
        ),
        (
            invalid_signature,
            &fixture.pin,
            &fixture.import_policy,
            "verify receipt with key history",
        ),
        (
            mismatched_proof,
            &fixture.pin,
            &fixture.import_policy,
            "proof bundle signed attestation does not match",
        ),
        (
            wrong_format,
            &fixture.pin,
            &fixture.import_policy,
            "unsupported evidence package format",
        ),
    ] {
        let error = custodian
            .import(package, policy, pin, None, IMPORT_AT)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "expected {expected:?}, got {error:#}"
        );
    }
    assert!(custodian.status().await.unwrap().is_empty());
}

#[tokio::test]
async fn shares_one_renewal_across_the_batch_and_verifies_after_the_original_expiry() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    for index in 0..2 {
        assert_eq!(
            fixture.import(&custodian, index, IMPORT_AT).await,
            ImportOutcome::Imported
        );
    }
    let fetch = FakeFetch::new(&fixture.tsa2, RENEW_AT, true);
    let not_due = RenewOptions {
        margin_days: 0,
        ..fixture.options(false)
    };
    assert!(custodian
        .renew(&not_due, &fetch, || Ok(RENEW_AT))
        .await
        .unwrap()
        .is_empty());
    let outcomes = custodian
        .renew(&fixture.options(false), &fetch, || Ok(RENEW_AT))
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, RenewalStatus::Renewed { records: 4 });
    assert_eq!(fetch.posts.load(Relaxed), 1);
    let later = TSA1_EXPIRY + 10_000;
    // Verify offline with roots only: the intermediate and both sets of CRLs
    // must be in the records themselves.
    let offline_policy = TrustPolicy::from_pem_or_der(&fixture.renewal_policy.anchors).unwrap();
    let importing_custodian = Custodian::open(&dir.join("importing-db")).await.unwrap();
    let mut tip = None;
    for (index, original) in fixture.packages.iter().enumerate() {
        assert_eq!(
            fixture.import(&custodian, index, RENEW_AT).await,
            ImportOutcome::KeptExisting
        );
        let renewed = custodian.package(original.document.sha256).await.unwrap();
        assert_eq!(renewed.receipt.content, original.receipt.content);
        assert_eq!(
            fixture.import(&importing_custodian, index, IMPORT_AT).await,
            ImportOutcome::Imported
        );
        assert_eq!(
            importing_custodian
                .import(renewed.clone(), &offline_policy, &fixture.pin, None, later)
                .await
                .unwrap(),
            ImportOutcome::Extended,
        );
        for (old, current, digest) in [
            (
                &original.document.evidence_record,
                &renewed.document.evidence_record,
                original.document.sha256,
            ),
            (
                &original.receipt.evidence_record,
                &renewed.receipt.evidence_record,
                original.receipt.sha256,
            ),
        ] {
            assert!(record::verify(old, &digest, &offline_policy, later).is_err());
            let verified = record::verify(current, &digest, &offline_policy, later).unwrap();
            assert_eq!(
                verified
                    .timestamps
                    .iter()
                    .map(|stamp| stamp.token.gen_time)
                    .collect::<Vec<_>>(),
                [ISSUED, RENEW_AT]
            );
            assert_eq!(verified.expires_at, TSA2_EXPIRY);
            let new_tip = record::renewal_leaf(current).unwrap();
            assert_eq!(*tip.get_or_insert(new_tip), new_tip);
        }
    }
}

#[tokio::test]
async fn refuses_expired_tip_without_contacting_tsa() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    fixture.import(&custodian, 0, IMPORT_AT).await;
    let fetch = FakeFetch::new(&fixture.tsa2, TSA1_EXPIRY + 1, true);
    let outcomes = custodian
        .renew(&fixture.options(true), &fetch, || Ok(TSA1_EXPIRY + 1))
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    match &outcomes[0].status {
        RenewalStatus::Failed { reason } => assert!(reason.contains("too late"), "{reason}"),
        status => panic!("renewal should have failed, got {status:?}"),
    }
    assert_eq!(fetch.posts.load(Relaxed), 0);
    assert_eq!(custodian.status().await.unwrap()[0].tip_gen_time, ISSUED);
}

#[tokio::test]
async fn pending_crl_and_excessive_clock_skew_leave_records_unchanged() {
    let dir = TestDir::new();
    let path = dir.join("db");
    let custodian = Custodian::open(&path).await.unwrap();
    let fixture = Fixture::new().await;
    fixture.import(&custodian, 0, IMPORT_AT).await;
    let incomplete = FakeFetch::new(&fixture.tsa2, RENEW_AT, false);
    let pending = custodian
        .renew(&fixture.options(true), &incomplete, || Ok(RENEW_AT))
        .await
        .unwrap();
    assert!(
        matches!(pending[0].status, RenewalStatus::Pending { .. }),
        "{pending:?}"
    );
    let skewed = FakeFetch::new(&fixture.tsa2, RENEW_AT + 301, true);
    let rejected = custodian
        .renew(&fixture.options(true), &skewed, || Ok(RENEW_AT))
        .await
        .unwrap();
    match &rejected[0].status {
        RenewalStatus::Failed { reason } => assert!(reason.contains("300 seconds"), "{reason}"),
        status => panic!("renewal should have failed, got {status:?}"),
    }
    assert_eq!(skewed.gets.load(Relaxed), 0);
    assert_eq!(custodian.status().await.unwrap()[0].tip_gen_time, ISSUED);
    let pool = open_sqlite(&path).await;
    let frozen_count: i64 = sqlx::query_scalar("SELECT count(*) FROM renewals")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(frozen_count, 0);
}

#[tokio::test]
async fn cas_conflict_rolls_back_both_records_and_retry_reuses_frozen_token() {
    let dir = TestDir::new();
    let path = dir.join("db");
    let custodian = Custodian::open(&path).await.unwrap();
    let fixture = Fixture::new().await;
    fixture.import(&custodian, 0, IMPORT_AT).await;
    let pool = open_sqlite(&path).await;
    // Simulate one losing CAS after the document UPDATE has succeeded. The
    // later receipt UPDATE affects zero rows and must roll back the first.
    sqlx::query(
        "CREATE TRIGGER lose_receipt_cas BEFORE UPDATE ON records
         WHEN OLD.kind = 'receipt' BEGIN SELECT RAISE(IGNORE); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let fetch = FakeFetch::new(&fixture.tsa2, RENEW_AT, true);
    let outcomes = custodian
        .renew(&fixture.options(true), &fetch, || Ok(RENEW_AT))
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].status, RenewalStatus::Conflict);
    let original = &fixture.packages[0];
    let unchanged = custodian.package(original.document.sha256).await.unwrap();
    assert_eq!(unchanged.document, original.document);
    assert_eq!(unchanged.receipt, original.receipt);
    let frozen: Vec<u8> = sqlx::query_scalar("SELECT token_der FROM renewals")
        .fetch_one(&pool)
        .await
        .unwrap();

    sqlx::query("DROP TRIGGER lose_receipt_cas")
        .execute(&pool)
        .await
        .unwrap();
    drop(custodian);
    let reopened = Custodian::open(&path).await.unwrap();
    let retried = reopened
        .renew(&fixture.options(true), &fetch, || Ok(RENEW_AT))
        .await
        .unwrap();
    assert_eq!(retried[0].status, RenewalStatus::Renewed { records: 2 });
    assert_eq!(fetch.posts.load(Relaxed), 1);
    let renewed = reopened.package(original.document.sha256).await.unwrap();
    assert_eq!(
        record::renewal_leaf(&renewed.document.evidence_record).unwrap(),
        sha256(&frozen)
    );
    assert_eq!(
        record::renewal_leaf(&renewed.receipt.evidence_record).unwrap(),
        sha256(&frozen)
    );
}

/// A TSA that is down.
struct DownFetch;

#[async_trait::async_trait]
impl Fetch for DownFetch {
    async fn get(&self, _url: &str) -> witness_evidence::Result<Vec<u8>> {
        Err(EvidenceError::Fetch("connection refused".into()))
    }

    async fn post_timestamp_query(
        &self,
        _url: &str,
        _request_der: &[u8],
    ) -> witness_evidence::Result<Vec<u8>> {
        Err(EvidenceError::Fetch("connection refused".into()))
    }
}

#[test]
fn record_states_change_at_due_overdue_and_expiry_times() {
    let (due, expires) = (1_000, 1_000 + 30 * 86_400);
    assert_eq!(RecordState::at(due - 1, due, expires), RecordState::Ok);
    assert_eq!(RecordState::at(due, due, expires), RecordState::Due);
    let overdue = due + OVERDUE_AFTER_SECONDS;
    assert_eq!(RecordState::at(overdue - 1, due, expires), RecordState::Due);
    assert_eq!(RecordState::at(overdue, due, expires), RecordState::Overdue);
    assert_eq!(
        RecordState::at(expires - 1, due, expires),
        RecordState::Overdue
    );
    assert_eq!(RecordState::at(expires, due, expires), RecordState::Expired);
    assert!(!RecordState::Due.needs_attention());
    assert!(RecordState::Overdue.needs_attention());
    assert!(RecordState::Expired.needs_attention());
}

#[tokio::test]
async fn renewal_pass_survives_an_outage_then_renews_and_reports_states() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    for index in 0..2 {
        fixture.import(&custodian, index, IMPORT_AT).await;
    }

    // TSA2 is down: the pass reports the failure and changes nothing. The
    // fixture's TSA1 certificate is short-lived, so both records are already
    // past the 90-day margin and overdue.
    let (outcomes, summary) = custodian
        .renewal_pass(&fixture.options(false), &DownFetch, || Ok(RENEW_AT))
        .await
        .unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(matches!(outcomes[0].status, RenewalStatus::Failed { .. }));
    assert_eq!(
        (summary.renewed, summary.failed, summary.overdue),
        (0, 1, 2)
    );
    assert!(summary.needs_attention());
    assert_eq!(custodian.status().await.unwrap()[0].tip_gen_time, ISSUED);

    // The next pass succeeds; afterwards nothing needs attention.
    let fetch = FakeFetch::new(&fixture.tsa2, RENEW_AT + 60, true);
    let (outcomes, summary) = custodian
        .renewal_pass(&fixture.options(false), &fetch, || Ok(RENEW_AT + 60))
        .await
        .unwrap();
    assert_eq!(outcomes[0].status, RenewalStatus::Renewed { records: 4 });
    assert_eq!(summary.renewed, 4);
    assert!(!summary.needs_attention(), "{summary:?}");
    assert_eq!(
        summary.next_due_at,
        Some(TSA2_EXPIRY - DEFAULT_MARGIN_DAYS * 86_400)
    );
    let statuses = custodian
        .status_at(RENEW_AT + 60, DEFAULT_MARGIN_DAYS)
        .await
        .unwrap();
    assert!(statuses
        .iter()
        .all(|status| status.state == RecordState::Ok));
}

#[tokio::test]
async fn expired_records_are_reported_but_not_retried() {
    let dir = TestDir::new();
    let custodian = Custodian::open(&dir.join("db")).await.unwrap();
    let fixture = Fixture::new().await;
    fixture.import(&custodian, 0, IMPORT_AT).await;
    let fetch = FakeFetch::new(&fixture.tsa2, TSA1_EXPIRY + 1, true);
    let (outcomes, summary) = custodian
        .renewal_pass(&fixture.options(false), &fetch, || Ok(TSA1_EXPIRY + 1))
        .await
        .unwrap();
    assert!(outcomes.is_empty());
    assert_eq!((summary.failed, summary.expired), (0, 1));
    assert!(summary.needs_attention());
    assert_eq!(fetch.posts.load(Relaxed), 0);
}
