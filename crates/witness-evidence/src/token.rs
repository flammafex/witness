//! RFC 3161 requests, responses, and token verification.

use std::time::Duration;

use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{SignedAttributes, SignedData, SignerIdentifier},
};
use const_oid::{
    db::{
        rfc5280::ID_KP_TIME_STAMPING,
        rfc5911::{
            ID_AA_SIGNING_CERTIFICATE_V_2, ID_CONTENT_TYPE, ID_MESSAGE_DIGEST, ID_SIGNED_DATA,
        },
        rfc5912::{
            ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_MGF_1, ID_RSASSA_PSS, ID_SHA_256,
            ID_SHA_384, ID_SHA_512, RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION,
            SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
        },
    },
    ObjectIdentifier,
};
use der::{
    asn1::{AnyRef, Int, OctetString},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use webpki::{
    ring,
    types::{
        CertificateDer, SignatureVerificationAlgorithm, SubjectPublicKeyInfoDer, TrustAnchor,
        UnixTime,
    },
    EndEntityCert, KeyUsage as PathUsage, RawPublicKeyEntity, VerifiedPath,
};
use x509_cert::{
    ext::pkix::{
        name::GeneralNames, CertificatePolicies, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
    },
    serial_number::SerialNumber,
    Certificate,
};
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

use crate::{validation, Digest, EvidenceError, Result};

pub(crate) const TST_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

pub(crate) fn encoding(error: impl std::fmt::Display) -> EvidenceError {
    EvidenceError::Encoding(error.to_string())
}

fn invalid(message: impl Into<String>) -> EvidenceError {
    EvidenceError::InvalidToken(message.into())
}

pub(crate) fn decode_der<'a, T: Decode<'a> + Encode>(input: &'a [u8]) -> Result<T> {
    let value = T::from_der(input).map_err(encoding)?;
    if value.to_der().map_err(encoding)? != input {
        return Err(encoding("non-canonical DER"));
    }
    Ok(value)
}

/// Trust anchors chosen by the operator or verifier. Never derived from the
/// evidence being checked.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    /// DER-encoded root certificates.
    pub anchors: Vec<Vec<u8>>,
    /// Untrusted DER intermediate certificates used for path building only.
    pub intermediates: Vec<Vec<u8>>,
}

impl TrustPolicy {
    /// Load one or more PEM or DER certificates.
    pub fn from_pem_or_der(inputs: &[Vec<u8>]) -> Result<Self> {
        let mut anchors = Vec::new();
        for input in inputs {
            if input.trim_ascii_start().starts_with(b"-----BEGIN ") {
                let mut remaining = input.trim_ascii_start();
                let begin = b"-----BEGIN CERTIFICATE-----";
                let end = b"-----END CERTIFICATE-----";
                while !remaining.is_empty() {
                    if !remaining.starts_with(begin) {
                        return Err(encoding("expected a CERTIFICATE PEM block"));
                    }
                    let boundary = remaining
                        .windows(end.len())
                        .position(|window| window == end)
                        .ok_or_else(|| encoding("unterminated CERTIFICATE PEM block"))?
                        + end.len();
                    let (pem, rest) = remaining.split_at(boundary);
                    let (_, cert) = der::pem::decode_vec(pem).map_err(encoding)?;
                    decode_der::<Certificate>(&cert)?;
                    anchors.push(cert);
                    remaining = rest.trim_ascii_start();
                }
            } else {
                decode_der::<Certificate>(input)?;
                anchors.push(input.clone());
            }
        }
        if anchors.is_empty() {
            return Err(EvidenceError::Untrusted(
                "no configured trust anchor".into(),
            ));
        }
        for der in &anchors {
            webpki::anchor_from_trusted_cert(&CertificateDer::from(der.as_slice()))
                .map_err(untrusted)?;
        }
        Ok(Self {
            anchors,
            intermediates: Vec::new(),
        })
    }

    /// Add untrusted intermediate certificates. These do not confer trust.
    pub fn with_intermediates(mut self, intermediates: Vec<Vec<u8>>) -> Self {
        self.intermediates = intermediates;
        self
    }
}

/// A token that passed every check in `verify`.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    /// `genTime`, Unix seconds.
    pub gen_time: u64,
    /// The message imprint (SHA-256).
    pub imprint: Digest,
    /// TSA certificate subject, for reports.
    pub tsa_subject: String,
    /// DER certificates from the TSA certificate up to (not including) the
    /// anchor, then the anchor.
    pub path: Vec<Vec<u8>>,
    /// Earliest `notAfter` in `path`, Unix seconds.
    pub earliest_not_after: u64,
}

/// A fresh request: DER `TimeStampReq` and its nonce.
pub fn request(imprint: &Digest) -> Result<(Vec<u8>, u64)> {
    use rand::RngCore;

    let mut random = [0; 8];
    rand::rngs::OsRng
        .try_fill_bytes(&mut random)
        .map_err(encoding)?;
    let nonce = u64::from_be_bytes(random);
    let request = TimeStampReq {
        version: TspVersion::V1,
        message_imprint: MessageImprint {
            hash_algorithm: sha256_algorithm(),
            hashed_message: OctetString::new(imprint.to_vec()).map_err(encoding)?,
        },
        req_policy: None,
        // The arbitrary-precision signed INTEGER needs 9 octets if bit 63 is set.
        nonce: Some(Int::from_der(&nonce.to_der().map_err(encoding)?).map_err(encoding)?),
        cert_req: true,
        extensions: None,
    };
    Ok((request.to_der().map_err(encoding)?, nonce))
}

/// Check a `TimeStampResp` against the request and return the token's DER
/// ContentInfo (as issued). Does not check trust; call `verify` next.
pub fn token_from_response(response_der: &[u8], imprint: &Digest, nonce: u64) -> Result<Vec<u8>> {
    let response: TimeStampResp<'_> = decode_der(response_der)?;
    if response.status.status as u8 != 0 || response.status.fail_info.is_some() {
        return Err(EvidenceError::Refused(format!(
            "{:?}",
            response.status.status
        )));
    }
    let token = response
        .time_stamp_token
        .ok_or_else(|| invalid("granted response contains no token"))?;
    // The exact response round trip above proves this encoding is the same
    // ContentInfo TLV as received. Decode its typed, nested content as well.
    let token_der = token.to_der().map_err(encoding)?;
    let signed = signed_data(&token_der)?;
    let (_, info) = token_info(&signed)?;
    check_imprint(&info, imprint)?;
    let expected = nonce.to_der().map_err(encoding)?;
    if info
        .nonce
        .as_ref()
        .map(Encode::to_der)
        .transpose()
        .map_err(encoding)?
        .as_deref()
        != Some(expected.as_slice())
    {
        return Err(invalid("nonce does not match the request"));
    }
    Ok(token_der)
}

/// When a token is being relied on.
#[derive(Debug, Clone, Copy)]
pub struct VerifyOptions {
    /// The certificate path must also be valid at this time (the next
    /// token's `genTime`, or now for the newest token).
    pub valid_at: u64,
    /// Require complete embedded revocation evidence (spec: "Revocation
    /// evidence").
    pub require_revocation: bool,
    /// When obtaining or renewing (live status), every CRL's `nextUpdate`
    /// must be after this time. `None` for historical checks.
    pub live_at: Option<u64>,
}

/// Verify a token as in the spec's "Checking a token": one signer, signed
/// `contentType` and `messageDigest` over the exact eContent, allowed
/// algorithms, SID and first ESSCertIDv2 naming the same certificate,
/// critical sole timeStamping EKU and digitalSignature key usage on the
/// leaf (when key usage is present), imprint, and a path to `policy` valid
/// at `genTime` and at `options.valid_at`. ESS signingCertificate v1 alone
/// is not supported.
pub fn verify(
    token_der: &[u8],
    expected_imprint: &Digest,
    policy: &TrustPolicy,
    options: VerifyOptions,
) -> Result<VerifiedToken> {
    verify_with_intermediates(token_der, expected_imprint, policy, options, &[])
}

pub(crate) fn signed_data(token_der: &[u8]) -> Result<SignedData> {
    let token: ContentInfo = decode_der(token_der)?;
    if token.content_type != ID_SIGNED_DATA {
        return Err(invalid("ContentInfo is not SignedData"));
    }
    decode_der(&token.content.to_der().map_err(encoding)?)
}

pub(crate) fn token_info(signed: &SignedData) -> Result<(&[u8], TstInfo)> {
    let content = &signed.encap_content_info;
    if content.econtent_type != TST_INFO {
        return Err(invalid("encapsulated content type is not id-ct-TSTInfo"));
    }
    let octets = content
        .econtent
        .as_ref()
        .filter(|value| value.tag() == Tag::OctetString)
        .ok_or_else(|| invalid("missing TSTInfo OCTET STRING"))?
        .value();
    let info = decode_der(octets).map_err(|error| {
        if fractional_gen_time(octets).unwrap_or(false) {
            invalid("fractional seconds in genTime are not supported")
        } else {
            error
        }
    })?;
    Ok((octets, info))
}

fn fractional_gen_time(octets: &[u8]) -> der::Result<bool> {
    let sequence = AnyRef::from_der(octets)?;
    let mut fields = SliceReader::new(sequence.value())?;
    // The five mandatory fields end with genTime.
    for _ in 0..4 {
        fields.decode::<AnyRef<'_>>()?;
    }
    let time: AnyRef<'_> = fields.decode()?;
    Ok(time.tag() == Tag::GeneralizedTime && time.value().iter().any(|b| matches!(b, b'.' | b',')))
}

pub(crate) fn imprint_of(info: &TstInfo) -> Result<Digest> {
    if info.message_imprint.hash_algorithm.oid != ID_SHA_256
        || !absent_or_null(&info.message_imprint.hash_algorithm)
    {
        return Err(invalid("message imprint must use SHA-256"));
    }
    info.message_imprint
        .hashed_message
        .as_bytes()
        .try_into()
        .map_err(|_| invalid("message imprint is not 32 bytes"))
}

fn check_imprint(info: &TstInfo, expected: &Digest) -> Result<()> {
    if &imprint_of(info)? != expected {
        return Err(invalid("message imprint does not match"));
    }
    Ok(())
}

pub(crate) fn sha256_algorithm() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA_256,
        parameters: None,
    }
}

fn absent_or_null(algorithm: &AlgorithmIdentifierOwned) -> bool {
    algorithm
        .parameters
        .as_ref()
        .is_none_or(|params| params.tag() == Tag::Null && params.value().is_empty())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sha {
    S256,
    S384,
    S512,
}

impl Sha {
    fn from_algorithm(algorithm: &AlgorithmIdentifierOwned) -> Option<Self> {
        if !absent_or_null(algorithm) {
            return None;
        }
        match algorithm.oid {
            ID_SHA_256 => Some(Self::S256),
            ID_SHA_384 => Some(Self::S384),
            ID_SHA_512 => Some(Self::S512),
            _ => None,
        }
    }

    fn hash(self, bytes: &[u8]) -> Vec<u8> {
        use sha2::{Digest as _, Sha256, Sha384, Sha512};
        match self {
            Self::S256 => Sha256::digest(bytes).to_vec(),
            Self::S384 => Sha384::digest(bytes).to_vec(),
            Self::S512 => Sha512::digest(bytes).to_vec(),
        }
    }

    fn pkcs1(self) -> &'static dyn SignatureVerificationAlgorithm {
        match self {
            Self::S256 => ring::RSA_PKCS1_2048_8192_SHA256,
            Self::S384 => ring::RSA_PKCS1_2048_8192_SHA384,
            Self::S512 => ring::RSA_PKCS1_2048_8192_SHA512,
        }
    }

    fn pss(self) -> &'static dyn SignatureVerificationAlgorithm {
        match self {
            Self::S256 => ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            Self::S384 => ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            Self::S512 => ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        }
    }
}

// SHA-1 defaults for the first two fields and the 20-byte saltLength are
// outside our allowlist. The sole allowed trailer field is the DER default (1).
#[derive(Sequence)]
struct PssParameters {
    #[asn1(context_specific = "0")]
    hash: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "1")]
    mgf: AlgorithmIdentifierOwned,
    #[asn1(context_specific = "2")]
    salt_length: u16,
}

fn pss_digest(algorithm: &AlgorithmIdentifierOwned) -> Option<Sha> {
    let raw = algorithm.parameters.as_ref()?.to_der().ok()?;
    let params: PssParameters = decode_der(&raw).ok()?;
    let hash = Sha::from_algorithm(&params.hash)?;
    let salt_length = match hash {
        Sha::S256 => 32,
        Sha::S384 => 48,
        Sha::S512 => 64,
    };
    if params.salt_length != salt_length || params.mgf.oid != ID_MGF_1 {
        return None;
    }
    let mgf_hash = params
        .mgf
        .parameters
        .as_ref()?
        .decode_as::<AlgorithmIdentifierOwned>()
        .ok()?;
    (Sha::from_algorithm(&mgf_hash) == Some(hash)).then_some(hash)
}

fn signature_algorithms(
    signature: &AlgorithmIdentifierOwned,
    cms_digest: Option<Sha>,
) -> Option<[Option<&'static dyn SignatureVerificationAlgorithm>; 2]> {
    let (hash, algorithms) = match signature.oid {
        ECDSA_WITH_SHA_256 if signature.parameters.is_none() => (
            Sha::S256,
            [Some(ring::ECDSA_P256_SHA256), Some(ring::ECDSA_P384_SHA256)],
        ),
        ECDSA_WITH_SHA_384 if signature.parameters.is_none() => (
            Sha::S384,
            [Some(ring::ECDSA_P256_SHA384), Some(ring::ECDSA_P384_SHA384)],
        ),
        RSA_ENCRYPTION if absent_or_null(signature) => {
            let hash = cms_digest?;
            (hash, [Some(hash.pkcs1()), None])
        }
        SHA_256_WITH_RSA_ENCRYPTION if absent_or_null(signature) => {
            (Sha::S256, [Some(Sha::S256.pkcs1()), None])
        }
        SHA_384_WITH_RSA_ENCRYPTION if absent_or_null(signature) => {
            (Sha::S384, [Some(Sha::S384.pkcs1()), None])
        }
        SHA_512_WITH_RSA_ENCRYPTION if absent_or_null(signature) => {
            (Sha::S512, [Some(Sha::S512.pkcs1()), None])
        }
        ID_RSASSA_PSS => {
            let hash = pss_digest(signature)?;
            (hash, [Some(hash.pss()), None])
        }
        // Certificate issuers may use Ed25519, but the CMS signer may not.
        id if id == ObjectIdentifier::new_unwrap("1.3.101.112")
            && cms_digest.is_none()
            && signature.parameters.is_none() =>
        {
            return Some([Some(ring::ED25519), None])
        }
        _ => return None,
    };
    cms_digest
        .is_none_or(|digest| digest == hash)
        .then_some(algorithms)
}

fn verify_signature(
    cert: &EndEntityCert<'_>,
    algorithm: &AlgorithmIdentifierOwned,
    digest: Option<Sha>,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let algorithms = signature_algorithms(algorithm, digest)
        .ok_or_else(|| invalid("unsupported or inconsistent signature algorithm"))?;
    if !algorithms
        .into_iter()
        .flatten()
        .any(|alg| cert.verify_signature(alg, message, signature).is_ok())
    {
        return Err(invalid("signature does not verify"));
    }
    Ok(())
}

pub(crate) fn verify_crl_signature(
    issuer_key: &SubjectPublicKeyInfoOwned,
    algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let algorithms = signature_algorithms(algorithm, None)
        .ok_or_else(|| invalid("unsupported CRL signature algorithm"))?;
    let spki = SubjectPublicKeyInfoDer::from(issuer_key.to_der().map_err(encoding)?);
    let issuer = RawPublicKeyEntity::try_from(&spki).map_err(untrusted)?;
    if !algorithms
        .into_iter()
        .flatten()
        .any(|alg| issuer.verify_signature(alg, message, signature).is_ok())
    {
        return Err(invalid("CRL signature does not verify"));
    }
    Ok(())
}

fn single_attribute(attrs: &SignedAttributes, oid: ObjectIdentifier) -> Result<&Any> {
    let mut matches = attrs.iter().filter(|attr| attr.oid == oid);
    let attr = matches
        .next()
        .ok_or_else(|| invalid(format!("missing signed attribute {oid}")))?;
    if matches.next().is_some() || attr.values.len() != 1 {
        return Err(invalid(format!(
            "signed attribute {oid} must occur once with one value"
        )));
    }
    attr.values
        .get(0)
        .ok_or_else(|| invalid("missing signed attribute value"))
}

// RFC 5035 §3. We require v2; the v1-only SHA-1 attribute is not supported.
#[derive(Sequence)]
pub(crate) struct SigningCertificateV2 {
    pub(crate) certs: Vec<EssCertIdV2>,
    pub(crate) policies: Option<CertificatePolicies>,
}

#[derive(Sequence)]
pub(crate) struct EssCertIdV2 {
    pub(crate) hash_algorithm: Option<AlgorithmIdentifierOwned>,
    pub(crate) cert_hash: OctetString,
    pub(crate) issuer_serial: Option<EssIssuerSerial>,
}

#[derive(Sequence)]
pub(crate) struct EssIssuerSerial {
    pub(crate) issuer: GeneralNames,
    pub(crate) serial_number: SerialNumber,
}

fn sid_matches(sid: &SignerIdentifier, cert: &Certificate) -> Result<bool> {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            Ok(id.issuer == tbs.issuer && id.serial_number == tbs.serial_number)
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => Ok(tbs
            .get::<SubjectKeyIdentifier>()
            .map_err(encoding)?
            .is_some_and(|(_, ski)| ski == *id)),
    }
}

fn tsa_certificate(
    signed: &SignedData,
    sid: &SignerIdentifier,
    ess: &EssCertIdV2,
) -> Result<(Certificate, Vec<u8>)> {
    use x509_cert::ext::pkix::name::GeneralName;

    let ess_hash = match &ess.hash_algorithm {
        None => Sha::S256,
        Some(algorithm) => Sha::from_algorithm(algorithm)
            .ok_or_else(|| invalid("unsupported ESS certificate hash algorithm"))?,
    };
    if let Some(certs) = &signed.certificates {
        for choice in certs.0.iter() {
            let CertificateChoices::Certificate(cert) = choice else {
                continue;
            };
            if !sid_matches(sid, cert)? {
                continue;
            }
            let der = cert.to_der().map_err(encoding)?;
            if ess_hash.hash(&der) != ess.cert_hash.as_bytes() {
                continue;
            }
            if ess.issuer_serial.as_ref().is_some_and(|ess_id| {
                ess_id.serial_number != cert.tbs_certificate.serial_number
                    || !ess_id.issuer.iter().any(|name|
                        matches!(name, GeneralName::DirectoryName(issuer) if issuer == &cert.tbs_certificate.issuer))
            }) {
                continue;
            }
            return Ok((cert.clone(), der));
        }
    }
    Err(invalid(
        "SignerInfo SID and first ESSCertIDv2 do not identify the same embedded certificate",
    ))
}

fn validate_tsa_usage(cert: &Certificate) -> Result<()> {
    let tbs = &cert.tbs_certificate;
    if !tbs
        .get::<ExtendedKeyUsage>()
        .map_err(encoding)?
        .is_some_and(|(critical, eku)| critical && eku.0 == [ID_KP_TIME_STAMPING])
    {
        return Err(invalid(
            "TSA certificate needs a critical EKU containing only timeStamping",
        ));
    }
    if tbs
        .get::<KeyUsage>()
        .map_err(encoding)?
        .is_some_and(|(_, usage)| !usage.digital_signature() && !usage.non_repudiation())
    {
        return Err(invalid(
            "TSA certificate keyUsage does not permit digital signatures",
        ));
    }
    Ok(())
}

fn untrusted(error: impl std::fmt::Display) -> EvidenceError {
    EvidenceError::Untrusted(error.to_string())
}

fn unix_time(seconds: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(seconds))
}

fn valid_at(cert: &Certificate, at: u64) -> std::result::Result<(), webpki::Error> {
    let validity = cert.tbs_certificate.validity;
    if at < validity.not_before.to_unix_duration().as_secs() {
        return Err(webpki::Error::CertNotValidYet);
    }
    if at > validity.not_after.to_unix_duration().as_secs() {
        return Err(webpki::Error::CertExpired);
    }
    Ok(())
}

fn anchor_index(anchors: &[TrustAnchor<'_>], path: &VerifiedPath<'_>) -> usize {
    // webpki returns a reference to the matching entry from `anchors`.
    anchors
        .iter()
        .position(|a| std::ptr::eq(a, path.anchor()))
        .expect("verified anchor")
}

fn build_path(
    leaf: &EndEntityCert<'_>,
    candidates: &[CertificateDer<'_>],
    policy: &TrustPolicy,
    gen_time: u64,
    reliance_time: u64,
) -> Result<Vec<Vec<u8>>> {
    let anchor_der: Vec<_> = policy
        .anchors
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let anchors = anchor_der
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(untrusted)?;
    let anchor_certs = policy
        .anchors
        .iter()
        .map(|der| decode_der::<Certificate>(der))
        .collect::<Result<Vec<_>>>()?;
    let usage = PathUsage::required_if_present(ID_KP_TIME_STAMPING.as_bytes());
    let chain = leaf
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            candidates,
            unix_time(gen_time),
            usage,
            None,
            Some(&|path| {
                // webpki does not enforce trust-anchor expiration. The evidence
                // deadline explicitly includes it.
                let anchor = &anchor_certs[anchor_index(&anchors, path)];
                valid_at(anchor, gen_time)?;
                valid_at(anchor, reliance_time)?;
                for intermediate in path.intermediate_certificates() {
                    let cert = Certificate::from_der(intermediate.der().as_ref())
                        .map_err(|_| webpki::Error::BadDer)?;
                    valid_at(&cert, reliance_time)?;
                }
                Ok(())
            }),
        )
        .map_err(untrusted)?;
    let anchor = anchor_index(&anchors, &chain);
    let intermediates: Vec<_> = chain
        .intermediate_certificates()
        .map(|cert| cert.der())
        .collect();
    leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchors[anchor..=anchor],
        &intermediates,
        unix_time(reliance_time),
        usage,
        None,
        Some(&|path| {
            if path
                .intermediate_certificates()
                .map(|cert| cert.der())
                .eq(intermediates.iter().cloned())
            {
                Ok(())
            } else {
                Err(webpki::Error::UnknownIssuer)
            }
        }),
    )
    .map_err(untrusted)?;
    Ok(std::iter::once(leaf.der().as_ref().to_vec())
        .chain(intermediates.iter().map(|der| der.as_ref().to_vec()))
        .chain(std::iter::once(policy.anchors[anchor].clone()))
        .collect())
}

pub(crate) fn verify_with_intermediates(
    token_der: &[u8],
    expected_imprint: &Digest,
    policy: &TrustPolicy,
    options: VerifyOptions,
    extra_intermediates: &[Vec<u8>],
) -> Result<VerifiedToken> {
    let signed = signed_data(token_der)?;
    let (content, info) = token_info(&signed)?;
    check_imprint(&info, expected_imprint)?;
    if signed.signer_infos.0.len() != 1 {
        return Err(invalid("SignedData must contain exactly one SignerInfo"));
    }
    let signer = signed
        .signer_infos
        .0
        .get(0)
        .ok_or_else(|| invalid("missing SignerInfo"))?;
    if !matches!(
        (&signer.sid, signer.version),
        (SignerIdentifier::IssuerAndSerialNumber(_), CmsVersion::V1)
            | (SignerIdentifier::SubjectKeyIdentifier(_), CmsVersion::V3)
    ) {
        return Err(invalid("SignerInfo version does not match its SID"));
    }
    let digest = Sha::from_algorithm(&signer.digest_alg)
        .ok_or_else(|| invalid("unsupported SignerInfo digest algorithm"))?;
    if !signed
        .digest_algorithms
        .iter()
        .any(|algorithm| Sha::from_algorithm(algorithm) == Some(digest))
    {
        return Err(invalid(
            "SignerInfo digest algorithm missing from SignedData",
        ));
    }
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| invalid("missing signed attributes"))?;
    let content_type: ObjectIdentifier = single_attribute(attrs, ID_CONTENT_TYPE)?
        .decode_as()
        .map_err(encoding)?;
    if content_type != TST_INFO {
        return Err(invalid("signed contentType is not id-ct-TSTInfo"));
    }
    let expected_digest: OctetString = single_attribute(attrs, ID_MESSAGE_DIGEST)?
        .decode_as()
        .map_err(encoding)?;
    if digest.hash(content) != expected_digest.as_bytes() {
        return Err(invalid("signed messageDigest does not match eContent"));
    }
    let ess_der = single_attribute(attrs, ID_AA_SIGNING_CERTIFICATE_V_2)?
        .to_der()
        .map_err(encoding)?;
    let ess: SigningCertificateV2 = decode_der(&ess_der)?;
    if ess
        .certs
        .iter()
        .any(|id| id.hash_algorithm.as_ref() == Some(&sha256_algorithm()))
    {
        return Err(encoding(
            "ESSCertIDv2 explicitly encodes its DEFAULT hashAlgorithm",
        ));
    }
    let ess_id = ess
        .certs
        .first()
        .ok_or_else(|| invalid("empty ESS signingCertificateV2"))?;
    let (leaf_cert, leaf_der) = tsa_certificate(&signed, &signer.sid, ess_id)?;
    validate_tsa_usage(&leaf_cert)?;
    let leaf_der = CertificateDer::from(leaf_der);
    let leaf = EndEntityCert::try_from(&leaf_der).map_err(untrusted)?;
    // RFC 5652 §5.4 signs the universal SET OF, not the wire [0] tag.
    verify_signature(
        &leaf,
        &signer.signature_algorithm,
        Some(digest),
        &attrs.to_der().map_err(encoding)?,
        signer.signature.as_bytes(),
    )?;

    let mut intermediates = Vec::new();
    if let Some(certs) = &signed.certificates {
        for choice in certs.0.iter() {
            if let CertificateChoices::Certificate(cert) = choice {
                if cert != &leaf_cert {
                    intermediates.push(CertificateDer::from(cert.to_der().map_err(encoding)?));
                }
            }
        }
    }
    for der in policy.intermediates.iter().chain(extra_intermediates) {
        decode_der::<Certificate>(der)?;
        if !intermediates.iter().any(|known| known.as_ref() == der) {
            intermediates.push(CertificateDer::from(der.as_slice()));
        }
    }
    let gen_time = info.gen_time.to_unix_duration().as_secs();
    let path = build_path(&leaf, &intermediates, policy, gen_time, options.valid_at)?;
    let path_certs = path
        .iter()
        .map(|der| decode_der::<Certificate>(der))
        .collect::<Result<Vec<_>>>()?;
    if options.require_revocation {
        validation::check_embedded_crls(&signed, &path_certs, gen_time, options.live_at)?;
    }
    let earliest_not_after = path_certs
        .iter()
        .map(|cert| {
            cert.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs()
        })
        .min()
        .expect("verified path has leaf");
    Ok(VerifiedToken {
        gen_time,
        imprint: *expected_imprint,
        tsa_subject: leaf_cert.tbs_certificate.subject.to_string(),
        path,
        earliest_not_after,
    })
}
