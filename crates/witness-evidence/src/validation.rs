//! Collecting revocation evidence and embedding it in a token copy.

use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    revocation::{RevocationInfoChoice, RevocationInfoChoices},
    signed_data::{CertificateSet, SignedData},
};
use const_oid::db::{
    rfc5280::{
        ID_CE_CERTIFICATE_ISSUER, ID_CE_DELTA_CRL_INDICATOR, ID_CE_ISSUING_DISTRIBUTION_POINT,
    },
    rfc5911::ID_SIGNED_DATA,
};
use der::{Any, Encode};
use x509_cert::{crl::CertificateList, ext::pkix::KeyUsage, Certificate, Version};

use crate::{
    token::{self, decode_der, encoding, TrustPolicy, VerifyOptions},
    EvidenceError, Fetch, Result,
};

/// Operator-configured sources for a TSA's certificate path. URLs found in
/// certificates are never followed.
#[derive(Debug, Clone, Default)]
pub struct EvidenceSources {
    /// DER intermediate certificates between the TSA certificate and an
    /// anchor (the token may also carry some).
    pub intermediates: Vec<Vec<u8>>,
    /// CRL URLs covering every non-anchor certificate in the path.
    pub crl_urls: Vec<String>,
}

/// Fetch the configured CRLs for an accepted token and return a copy of the
/// token with the full certificate path and those CRLs in the CMS
/// `certificates` and `crls` fields. The signed content and signer
/// information stay byte-for-byte identical, and the copy must pass
/// `token::verify` with revocation required and live status at `now`.
/// Returns `EvidenceError::Pending` when no suitable CRL exists yet.
pub async fn complete(
    token_der: &[u8],
    policy: &TrustPolicy,
    sources: &EvidenceSources,
    fetch: &dyn Fetch,
    now: u64,
) -> Result<Vec<u8>> {
    let mut signed = token::signed_data(token_der)?;
    let (_, info) = token::token_info(&signed)?;
    let imprint = token::imprint_of(&info)?;
    let options = VerifyOptions {
        valid_at: now,
        require_revocation: false,
        live_at: None,
    };
    let verified = token::verify_with_intermediates(
        token_der,
        &imprint,
        policy,
        options,
        &sources.intermediates,
    )?;
    let certs: Vec<Certificate> = verified
        .path
        .iter()
        .map(|der| decode_der(der))
        .collect::<Result<_>>()?;

    let mut available = Vec::new();
    for url in &sources.crl_urls {
        // Unavailable, malformed, and unsupported CRLs do not cover any
        // certificate. Keep looking: another configured source may cover it.
        if let Ok(der) = fetch.get(url).await {
            if let Ok(crl) = decode_der::<CertificateList>(&der) {
                available.push(crl);
            }
        }
    }
    let crls = covering_crls(&certs, &available, verified.gen_time, Some(now))?
        .ok_or_else(|| EvidenceError::Pending("no suitable CRL for the full TSA path".into()))?;

    let before = signed_fields(&signed)?;
    let certificates = certs
        .into_iter()
        .map(CertificateChoices::Certificate)
        .collect::<Vec<_>>();
    signed.certificates = Some(CertificateSet::try_from(certificates).map_err(encoding)?);
    signed.crls = if crls.is_empty() {
        None
    } else {
        Some(
            RevocationInfoChoices::try_from(
                crls.into_iter()
                    .cloned()
                    .map(RevocationInfoChoice::Crl)
                    .collect::<Vec<_>>(),
            )
            .map_err(encoding)?,
        )
    };
    // TSTInfo is not id-data, and only ordinary X.509 certs and CRLs remain.
    signed.version = CmsVersion::V3;
    let copy = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed).map_err(encoding)?,
    }
    .to_der()
    .map_err(encoding)?;
    if signed_fields(&token::signed_data(&copy)?)? != before {
        return Err(EvidenceError::InvalidToken(
            "embedding changed the signed content or signer information".into(),
        ));
    }
    token::verify(
        &copy,
        &imprint,
        policy,
        VerifyOptions {
            require_revocation: true,
            live_at: Some(now),
            ..options
        },
    )?;
    Ok(copy)
}

fn signed_fields(signed: &SignedData) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        signed.encap_content_info.to_der().map_err(encoding)?,
        signed.signer_infos.to_der().map_err(encoding)?,
    ))
}

pub(crate) fn check_embedded_crls(
    signed: &SignedData,
    path: &[Certificate],
    gen_time: u64,
    live_at: Option<u64>,
) -> Result<()> {
    let crls = signed
        .crls
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            RevocationInfoChoice::Crl(crl) => Some(crl),
            RevocationInfoChoice::Other(_) => None, // OCSP etc. cannot supply coverage.
        });
    if covering_crls(path, crls, gen_time, live_at)?.is_none() {
        return Err(EvidenceError::Revocation(
            "no suitable embedded CRL for the full TSA path".into(),
        ));
    }
    Ok(())
}

fn covering_crls<'a>(
    path: &[Certificate],
    crls: impl IntoIterator<Item = &'a CertificateList> + Clone,
    gen_time: u64,
    live_at: Option<u64>,
) -> Result<Option<Vec<&'a CertificateList>>> {
    let mut selected = Vec::new();
    let mut missing = false;
    for pair in path.windows(2) {
        let cert = &pair[0].tbs_certificate;
        let issuer = &pair[1].tbs_certificate;
        let issuer_can_sign = issuer
            .get::<KeyUsage>()
            .map_err(encoding)?
            .is_none_or(|(_, usage)| usage.crl_sign());
        let not_after = cert.validity.not_after.to_unix_duration().as_secs();
        let mut best = None;
        for crl in crls.clone() {
            let tbs = &crl.tbs_cert_list;
            let this_update = tbs.this_update.to_unix_duration().as_secs();
            let next_update = tbs
                .next_update
                .map(|time| time.to_unix_duration().as_secs());
            if !issuer_can_sign
                || tbs.issuer != cert.issuer
                || tbs.issuer != issuer.subject
                || this_update < gen_time
                || this_update > not_after
                || next_update.is_some_and(|next| next <= this_update)
                || !is_complete(crl)
                || tbs.signature != crl.signature_algorithm
            {
                continue;
            }
            let Some(signature) = crl.signature.as_bytes() else {
                continue;
            };
            if token::verify_crl_signature(
                &issuer.subject_public_key_info,
                &crl.signature_algorithm,
                &tbs.to_der().map_err(encoding)?,
                signature,
            )
            .is_err()
            {
                continue;
            }
            if tbs
                .revoked_certificates
                .iter()
                .flatten()
                .any(|entry| entry.serial_number == cert.serial_number)
            {
                // Do not allow an older or conflicting good list to hide
                // authenticated revocation in the coverage interval.
                return Err(EvidenceError::Revocation(
                    "a TSA path certificate is revoked".into(),
                ));
            }
            if live_at.is_some_and(|now| next_update.is_none_or(|next| next <= now)) {
                continue;
            }
            if best.is_none_or(|(_, best_update)| this_update > best_update) {
                best = Some((crl, this_update));
            }
        }
        if let Some((crl, _)) = best {
            if !selected.contains(&crl) {
                selected.push(crl);
            }
        } else {
            missing = true;
        }
    }
    Ok((!missing).then_some(selected))
}

fn is_complete(crl: &CertificateList) -> bool {
    let tbs = &crl.tbs_cert_list;
    // RFC 5280 §5.2.5: every conforming issuingDistributionPoint limits
    // scope or marks an indirect CRL; an IDP with all fields empty is invalid.
    tbs.version == Version::V2
        && tbs.crl_extensions.iter().flatten().all(|ext| {
            !ext.critical
                && !matches!(
                    ext.extn_id,
                    ID_CE_DELTA_CRL_INDICATOR
                        | ID_CE_ISSUING_DISTRIBUTION_POINT
                        | ID_CE_CERTIFICATE_ISSUER
                )
        })
        && tbs.revoked_certificates.iter().flatten().all(|entry| {
            entry
                .crl_entry_extensions
                .iter()
                .flatten()
                .all(|ext| !ext.critical && ext.extn_id != ID_CE_CERTIFICATE_ISSUER)
        })
}
