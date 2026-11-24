//! Test-only CA and TSA. Never use these keys or fixtures in production.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cms::{
    builder::{SignedDataBuilder, SignerInfoBuilder},
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::ContentInfo,
    signed_data::{EncapsulatedContentInfo, SignerIdentifier},
};
use const_oid::{
    db::{
        rfc5280::{ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_CRL_NUMBER, ID_KP_TIME_STAMPING},
        rfc5911::ID_AA_SIGNING_CERTIFICATE_V_2,
        rfc5912::ECDSA_WITH_SHA_256,
    },
    ObjectIdentifier,
};
use der::{
    asn1::{BitString, GeneralizedTime, Int, OctetString, Uint, UtcTime},
    Any, Decode, Encode, EncodePem, Sequence,
};
use p256::{
    ecdsa::{signature::Signer, DerSignature, SigningKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{
    attr::Attribute,
    crl::{CertificateList, RevokedCert, TbsCertList},
    ext::{
        pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier},
        Extension,
    },
    serial_number::SerialNumber,
    time::Time,
    Certificate, Version,
};
use x509_tsp::{TimeStampReq, TstInfo};

use crate::{
    sha256,
    token::{
        decode_der, encoding, imprint_of, sha256_algorithm, EssCertIdV2, SigningCertificateV2,
        TST_INFO,
    },
    EvidenceError, Result,
};

const DAY: u64 = 86_400;
const POLICY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1.1");
const STATE_FILE: &str = "test-pki.der";
/// The root's public PEM file in a persisted test TSA state directory.
pub const ROOT_PEM_FILE: &str = "root.pem";

/// Test fixture validity and deliberate certificate/token faults.
#[derive(Clone, Copy)]
pub struct TestPkiOptions {
    pub not_before: u64,
    pub not_after: u64,
    pub intermediate: bool,
    pub noncritical_eku: bool,
    pub extra_eku: bool,
    pub bad_key_usage: bool,
    pub wrong_message_digest: bool,
    pub mismatched_ess: bool,
    pub two_signers: bool,
    pub omit_intermediate: bool,
}

impl Default for TestPkiOptions {
    fn default() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            not_before: now.saturating_sub(60),
            not_after: now.saturating_add(DAY * 365),
            intermediate: false,
            noncritical_eku: false,
            extra_eku: false,
            bad_key_usage: false,
            wrong_message_digest: false,
            mismatched_ess: false,
            two_signers: false,
            omit_intermediate: false,
        }
    }
}

struct TestCert {
    der: Vec<u8>,
    pem: String,
    cert: Certificate,
    key: SigningKey,
    serial: u64,
}

impl TestCert {
    fn from_parts(der: Vec<u8>, key_der: &[u8]) -> Result<Self> {
        let cert: Certificate = decode_der(&der)?;
        let key = SigningKey::from_pkcs8_der(key_der).map_err(encoding)?;
        let public = key.verifying_key().to_encoded_point(false);
        if cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_bytes()
            != Some(public.as_bytes())
        {
            return Err(encoding(
                "test certificate and stored private key do not match",
            ));
        }
        let pem = cert.to_pem(der::pem::LineEnding::LF).map_err(encoding)?;
        let serial = u64::from_der(
            &cert
                .tbs_certificate
                .serial_number
                .to_der()
                .map_err(encoding)?,
        )
        .map_err(encoding)?;
        Ok(Self {
            der,
            pem,
            cert,
            key,
            serial,
        })
    }
}

/// A TEST-ONLY root, optional issuing intermediate, and TSA signing key.
pub struct TestPki {
    root: TestCert,
    intermediate: Option<TestCert>,
    tsa: TestCert,
    faults: IssueFaults,
}

#[derive(Default)]
struct IssueFaults {
    wrong_message_digest: bool,
    mismatched_ess: bool,
    two_signers: bool,
    omit_intermediate: bool,
}

// These on-disk keys belong only to the dedicated test server.
#[derive(Sequence)]
struct StoredCert {
    cert: OctetString,
    key: OctetString,
}

#[derive(Sequence)]
struct StoredPki {
    root: StoredCert,
    tsa: StoredCert,
    #[asn1(context_specific = "0", optional = "true")]
    intermediate: Option<StoredCert>,
}

fn cert_params(name: &str, not_before: u64, not_after: u64) -> Result<CertificateParams> {
    if not_before >= not_after {
        return Err(encoding(
            "test certificate validity must have positive duration",
        ));
    }
    // Check the calendar bounds before adding seconds to rcgen's time values.
    generalized(not_before)?;
    generalized(not_after)?;
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let mut params = CertificateParams::default();
    params.not_before = epoch + Duration::from_secs(not_before);
    params.not_after = epoch + Duration::from_secs(not_after);
    params.distinguished_name.push(DnType::CommonName, name);
    params.serial_number = Some(rand::random::<u64>().max(1).into());
    Ok(params)
}

fn key() -> Result<KeyPair> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(encoding)
}

fn generalized(timestamp: u64) -> Result<GeneralizedTime> {
    GeneralizedTime::from_unix_duration(Duration::from_secs(timestamp)).map_err(encoding)
}

fn x509_time(timestamp: u64) -> Result<Time> {
    let duration = Duration::from_secs(timestamp);
    match UtcTime::from_unix_duration(duration) {
        Ok(time) => Ok(Time::UtcTime(time)),
        Err(_) => Ok(Time::GeneralTime(generalized(timestamp)?)),
    }
}

impl TestPki {
    /// Generate a fresh test PKI using ECDSA P-256.
    pub fn new(options: TestPkiOptions) -> Result<Self> {
        let ca_not_before = options.not_before.saturating_sub(DAY);
        let ca_not_after = options.not_after.saturating_add(3650 * DAY);
        let mut root_params = cert_params("Witness TEST Root CA", ca_not_before, ca_not_after)?;
        root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let root_key = key()?;
        let root = root_params.self_signed(&root_key).map_err(encoding)?;

        let intermediate = if options.intermediate {
            let mut params =
                cert_params("Witness TEST Intermediate CA", ca_not_before, ca_not_after)?;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            params.use_authority_key_identifier_extension = true;
            let key = key()?;
            let cert = params.signed_by(&key, &root, &root_key).map_err(encoding)?;
            Some((cert, key))
        } else {
            None
        };
        let (issuer, issuer_key) = intermediate
            .as_ref()
            .map_or((&root, &root_key), |(cert, key)| (cert, key));
        let mut params = cert_params(
            "Witness TEST Time-stamp Authority",
            options.not_before,
            options.not_after,
        )?;
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![if options.bad_key_usage {
            KeyUsagePurpose::KeyEncipherment
        } else {
            KeyUsagePurpose::DigitalSignature
        }];
        let mut purposes = vec![ID_KP_TIME_STAMPING];
        if options.extra_eku {
            purposes.push(ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1"));
        }
        // rcgen's built-in EKU is noncritical. The TSP leaf needs a critical one.
        let mut eku = CustomExtension::from_oid_content(
            &[2, 5, 29, 37],
            purposes.to_der().map_err(encoding)?,
        );
        eku.set_criticality(!options.noncritical_eku);
        params.custom_extensions.push(eku);
        let tsa_key = key()?;
        let tsa = params
            .signed_by(&tsa_key, issuer, issuer_key)
            .map_err(encoding)?;

        Ok(Self {
            root: TestCert::from_parts(root.der().as_ref().to_vec(), root_key.serialized_der())?,
            intermediate: intermediate
                .map(|(cert, key)| {
                    TestCert::from_parts(cert.der().as_ref().to_vec(), key.serialized_der())
                })
                .transpose()?,
            tsa: TestCert::from_parts(tsa.der().as_ref().to_vec(), tsa_key.serialized_der())?,
            faults: IssueFaults {
                wrong_message_digest: options.wrong_message_digest,
                mismatched_ess: options.mismatched_ess,
                two_signers: options.two_signers,
                omit_intermediate: options.omit_intermediate,
            },
        })
    }

    pub fn root_der(&self) -> &[u8] {
        &self.root.der
    }

    pub fn root_pem(&self) -> &str {
        &self.root.pem
    }

    pub fn intermediate_der(&self) -> Option<&[u8]> {
        self.intermediate.as_ref().map(|cert| cert.der.as_slice())
    }

    pub fn intermediate_pem(&self) -> Option<&str> {
        self.intermediate.as_ref().map(|cert| cert.pem.as_str())
    }

    pub fn tsa_der(&self) -> &[u8] {
        &self.tsa.der
    }

    pub fn tsa_serial(&self) -> u64 {
        self.tsa.serial
    }

    /// Create a response for a SHA-256 query at a supplied Unix-second time.
    pub fn issue(&self, request_der: &[u8], gen_time: u64) -> Result<Vec<u8>> {
        let request: TimeStampReq = decode_der(request_der)?;
        if request.req_policy.is_some_and(|oid| oid != POLICY_OID) || request.extensions.is_some() {
            return Err(EvidenceError::Refused(
                "unsupported test TSA request options".into(),
            ));
        }
        let serial = ((rand::random::<u128>() >> 1) as i128).max(1);
        let info = TstInfo {
            version: request.version,
            policy: POLICY_OID,
            message_imprint: request.message_imprint,
            serial_number: Int::from_der(&serial.to_der().map_err(encoding)?).map_err(encoding)?,
            gen_time: generalized(gen_time)?,
            accuracy: None,
            ordering: false,
            nonce: request.nonce,
            tsa: None,
            extensions: None,
        };
        imprint_of(&info)?;
        let content = EncapsulatedContentInfo {
            econtent_type: TST_INFO,
            econtent: Some(
                Any::encode_from(
                    &OctetString::new(info.to_der().map_err(encoding)?).map_err(encoding)?,
                )
                .map_err(encoding)?,
            ),
        };
        let mut builder = SignedDataBuilder::new(&content);
        builder
            .add_digest_algorithm(sha256_algorithm())
            .map_err(encoding)?;
        if request.cert_req {
            builder
                .add_certificate(CertificateChoices::Certificate(self.tsa.cert.clone()))
                .map_err(encoding)?;
            if let Some(intermediate) = self
                .intermediate
                .as_ref()
                .filter(|_| !self.faults.omit_intermediate)
            {
                builder
                    .add_certificate(CertificateChoices::Certificate(intermediate.cert.clone()))
                    .map_err(encoding)?;
            }
        }
        let detached = EncapsulatedContentInfo {
            econtent_type: TST_INFO,
            econtent: None,
        };
        let (signed_content, digest) = if self.faults.wrong_message_digest {
            (&detached, Some([0u8; 32].as_slice()))
        } else {
            (&content, None)
        };
        self.add_signer(
            &mut builder,
            signed_content,
            digest,
            self.faults.mismatched_ess,
        )?;
        if self.faults.two_signers {
            // Distinct signed attributes so the two SignerInfos are not identical.
            self.add_signer(
                &mut builder,
                signed_content,
                digest,
                !self.faults.mismatched_ess,
            )?;
        }
        let token = builder.build().map_err(encoding)?;
        GrantedResponse {
            status: Granted { code: 0 },
            token,
        }
        .to_der()
        .map_err(encoding)
    }

    fn add_signer(
        &self,
        builder: &mut SignedDataBuilder<'_>,
        content: &EncapsulatedContentInfo,
        digest: Option<&[u8]>,
        wrong_ess: bool,
    ) -> Result<()> {
        let signer_cert = &self.tsa.cert.tbs_certificate;
        let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: signer_cert.issuer.clone(),
            serial_number: signer_cert.serial_number.clone(),
        });
        let ess = SigningCertificateV2 {
            certs: vec![EssCertIdV2 {
                hash_algorithm: None,
                cert_hash: OctetString::new(
                    sha256(if wrong_ess {
                        &self.root.der
                    } else {
                        &self.tsa.der
                    })
                    .to_vec(),
                )
                .map_err(encoding)?,
                issuer_serial: None,
            }],
            policies: None,
        };
        let mut signer =
            SignerInfoBuilder::new(&self.tsa.key, sid, sha256_algorithm(), content, digest)
                .map_err(encoding)?;
        signer
            .add_signed_attribute(Attribute {
                oid: ID_AA_SIGNING_CERTIFICATE_V_2,
                values: vec![Any::encode_from(&ess).map_err(encoding)?]
                    .try_into()
                    .map_err(encoding)?,
            })
            .map_err(encoding)?;
        builder
            .add_signer_info::<_, DerSignature>(signer)
            .map_err(encoding)?;
        Ok(())
    }

    /// Sign a complete CRL with the TSA certificate's issuer.
    pub fn crl(&self, this_update: u64, next_update: u64, revoked: &[u64]) -> Result<Vec<u8>> {
        self.crl_with_extensions(this_update, Some(next_update), revoked, Vec::new())
    }

    /// Sign a test CRL with extra extensions or an omitted nextUpdate.
    pub fn crl_with_extensions(
        &self,
        this_update: u64,
        next_update: Option<u64>,
        revoked: &[u64],
        extensions: Vec<Extension>,
    ) -> Result<Vec<u8>> {
        issue_crl(
            self.intermediate.as_ref().unwrap_or(&self.root),
            this_update,
            next_update,
            revoked,
            extensions,
        )
    }

    /// Sign a root-issued CRL (e.g. covering the optional intermediate).
    pub fn root_crl(&self, this_update: u64, next_update: u64, revoked: &[u64]) -> Result<Vec<u8>> {
        issue_crl(
            &self.root,
            this_update,
            Some(next_update),
            revoked,
            Vec::new(),
        )
    }

    /// Save all test issuers and keys, without replacing an existing PKI.
    pub fn save(&self, state_dir: &Path) -> Result<()> {
        fs::create_dir_all(state_dir).map_err(encoding)?;
        let state = StoredPki {
            root: store_cert(&self.root)?,
            tsa: store_cert(&self.tsa)?,
            intermediate: self.intermediate.as_ref().map(store_cert).transpose()?,
        }
        .to_der()
        .map_err(encoding)?;
        let tmp = state_dir.join(format!("test-pki-{:016x}.tmp", rand::random::<u64>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(encoding)?;
        let result = file
            .write_all(&state)
            .and_then(|_| file.sync_all())
            .and_then(|_| fs::hard_link(&tmp, state_dir.join(STATE_FILE)));
        let cleanup = fs::remove_file(&tmp);
        result.and(cleanup).map_err(encoding)?;
        self.write_root_pem(state_dir)
    }

    /// Load an existing test PKI, or generate it if no state file exists.
    /// Existing validity and keys are kept; the options apply on creation.
    pub fn load_or_create(state_dir: &Path, options: TestPkiOptions) -> Result<Self> {
        let pki = match fs::read(state_dir.join(STATE_FILE)) {
            Ok(state) => {
                let stored: StoredPki = decode_der(&state)?;
                Self {
                    root: load_cert(stored.root)?,
                    tsa: load_cert(stored.tsa)?,
                    intermediate: stored.intermediate.map(load_cert).transpose()?,
                    faults: IssueFaults::default(),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let pki = Self::new(options)?;
                pki.save(state_dir)?;
                return Ok(pki);
            }
            Err(err) => return Err(encoding(err)),
        };
        pki.write_root_pem(state_dir)?;
        Ok(pki)
    }

    fn write_root_pem(&self, state_dir: &Path) -> Result<()> {
        fs::write(state_dir.join(ROOT_PEM_FILE), self.root_pem()).map_err(encoding)
    }
}

fn store_cert(cert: &TestCert) -> Result<StoredCert> {
    let key_der = cert.key.to_pkcs8_der().map_err(encoding)?;
    Ok(StoredCert {
        cert: OctetString::new(cert.der.clone()).map_err(encoding)?,
        key: OctetString::new(key_der.as_bytes().to_vec()).map_err(encoding)?,
    })
}

fn load_cert(stored: StoredCert) -> Result<TestCert> {
    TestCert::from_parts(stored.cert.into_bytes(), stored.key.as_bytes())
}

#[derive(Sequence)]
struct GrantedResponse {
    status: Granted,
    token: ContentInfo,
}

#[derive(Sequence)]
struct Granted {
    code: u8,
}

fn issue_crl(
    issuer: &TestCert,
    this_update: u64,
    next_update: Option<u64>,
    revoked: &[u64],
    mut extensions: Vec<Extension>,
) -> Result<Vec<u8>> {
    let this_time = x509_time(this_update)?;
    let next_time = next_update.map(x509_time).transpose()?;
    let entries = revoked
        .iter()
        .map(|serial| RevokedCert {
            serial_number: SerialNumber::from(*serial),
            revocation_date: this_time,
            crl_entry_extensions: None,
        })
        .collect::<Vec<_>>();
    let algorithm = AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_256,
        parameters: None,
    };
    let aki = issuer
        .cert
        .tbs_certificate
        .get::<SubjectKeyIdentifier>()
        .map_err(encoding)?
        .map(|(_, ski)| ski.0);
    extensions.push(Extension {
        extn_id: ID_CE_AUTHORITY_KEY_IDENTIFIER,
        critical: false,
        extn_value: OctetString::new(
            AuthorityKeyIdentifier {
                key_identifier: aki,
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            }
            .to_der()
            .map_err(encoding)?,
        )
        .map_err(encoding)?,
    });
    extensions.push(Extension {
        extn_id: ID_CE_CRL_NUMBER,
        critical: false,
        extn_value: OctetString::new(
            Uint::new(&this_update.to_be_bytes())
                .and_then(|num| num.to_der())
                .map_err(encoding)?,
        )
        .map_err(encoding)?,
    });
    let tbs_cert_list = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: issuer.cert.tbs_certificate.subject.clone(),
        this_update: this_time,
        next_update: next_time,
        revoked_certificates: (!entries.is_empty()).then_some(entries),
        crl_extensions: Some(extensions),
    };
    let signature: DerSignature = issuer
        .key
        .try_sign(&tbs_cert_list.to_der().map_err(encoding)?)
        .map_err(encoding)?;
    CertificateList {
        tbs_cert_list,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(signature.as_bytes()).map_err(encoding)?,
    }
    .to_der()
    .map_err(encoding)
}
