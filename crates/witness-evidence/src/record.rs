//! RFC 4998 evidence records: creation, renewal, verification.

use cms::signed_data::SignedData;
use const_oid::db::{rfc5911::ID_SIGNED_DATA, rfc5912::ID_SHA_256};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Decode, Encode, Tag, Tagged,
};
use spki::AlgorithmIdentifierOwned;
use x509_tsp::TstInfo;

use crate::{
    asn1::{ArchiveTimeStamp, EvidenceRecord, TimeStamp},
    sha256,
    token::{self, TrustPolicy, VerifyOptions},
    tree::root_from_reduced,
    Digest, EvidenceError, Result, VerifiedToken,
};

/// One archive timestamp after verification.
#[derive(Debug, Clone)]
pub struct RecordTimestamp {
    pub token: VerifiedToken,
}

/// The result of checking a record for one data object.
#[derive(Debug, Clone)]
pub struct VerifiedRecord {
    /// Oldest first.
    pub timestamps: Vec<RecordTimestamp>,
    /// Earliest `not_after` in the newest token's certificate path (Unix
    /// seconds): the newest timestamp must be renewed before this.
    pub expires_at: u64,
}

/// DER of a new record with one archive timestamp (SHA-256 chain). The
/// caller must verify the supplied token for the tree's root under its trust
/// policy separately.
pub fn create(reduced: &[Vec<Digest>], token_der: &[u8]) -> Result<Vec<u8>> {
    let Some([_]) = reduced.first().map(Vec::as_slice) else {
        return Err(EvidenceError::InvalidTree(
            "first list must contain exactly one leaf".into(),
        ));
    };
    let stamp = new_archive_timestamp(reduced, token_der, None)?;
    let record = EvidenceRecord {
        version: 1,
        digest_algorithms: vec![AlgorithmIdentifierOwned {
            oid: ID_SHA_256,
            parameters: None,
        }],
        crypto_infos: None,
        encryption_info: None,
        archive_time_stamp_sequence: vec![vec![stamp]],
    };
    record.to_der().map_err(encoding)
}

/// SHA-256 of the newest timestamp token's exact DER: the leaf a renewal
/// tree must contain for this record (RFC 4998 §5.2).
pub fn renewal_leaf(record_der: &[u8]) -> Result<Digest> {
    let record = decode_record(record_der)?;
    newest_leaf(&record.archive_time_stamp_sequence[0])
}

/// Append an archive timestamp to the newest chain (same hash algorithm,
/// RFC 4998 §5.2). The new token's imprint must equal `renewal_leaf(record)`;
/// its reduced hash tree is `[[renewal_leaf]]`. The caller must verify the
/// supplied token under its trust policy separately.
pub fn append_renewal(record_der: &[u8], token_der: &[u8]) -> Result<Vec<u8>> {
    let mut record = decode_record(record_der)?;
    let chain = &mut record.archive_time_stamp_sequence[0];
    let leaf = newest_leaf(chain)?;
    chain.push(new_archive_timestamp(
        &[vec![leaf]],
        token_der,
        Some(&leaf),
    )?);
    record.to_der().map_err(encoding)
}

/// Check a record for a data object with SHA-256 `object_digest` as in the
/// spec's "Checking a record": every hash path (first list exactly
/// `[object_digest]` or `[previous token hash]`), increasing `genTime`s, and
/// every token under `policy` with revocation required. Each token's path
/// must be valid at the next token's `genTime`; the newest at `now`.
pub fn verify(
    record_der: &[u8],
    object_digest: &Digest,
    policy: &TrustPolicy,
    now: u64,
) -> Result<VerifiedRecord> {
    let record = decode_record(record_der)?;
    let chain = &record.archive_time_stamp_sequence[0];
    let mut imprints = Vec::with_capacity(chain.len());
    let mut leaf = *object_digest;
    for stamp in chain {
        let reduced = stamp
            .reduced_hashtree
            .as_ref()
            .ok_or_else(|| invalid_record("missing reduced hash tree"))?;
        let reduced: Vec<Vec<Digest>> = reduced
            .iter()
            .map(|list| {
                list.iter()
                    .map(|hash| {
                        hash.as_bytes().try_into().map_err(|_| {
                            invalid_record("a reduced hash tree digest is not 32 bytes")
                        })
                    })
                    .collect::<Result<_>>()
            })
            .collect::<Result<_>>()?;
        imprints.push(root_from_reduced(&leaf, &reduced)?);
        leaf = sha256(stamp.time_stamp.as_der());
    }

    // Work backwards so the next token's genTime has itself been verified
    // before it is used as the reliance time for an older token.
    let mut timestamps: Vec<RecordTimestamp> = Vec::with_capacity(chain.len());
    for (stamp, imprint) in chain.iter().zip(imprints.iter()).rev() {
        let successor_time = timestamps.last().map(|next| next.token.gen_time);
        let token = token::verify(
            stamp.time_stamp.as_der(),
            imprint,
            policy,
            VerifyOptions {
                valid_at: successor_time.unwrap_or(now),
                require_revocation: true,
                live_at: None,
            },
        )?;
        if token.imprint != *imprint {
            return Err(invalid_record(
                "timestamp imprint does not match hash tree root",
            ));
        }
        if successor_time.is_some_and(|next| token.gen_time >= next) {
            return Err(invalid_record(
                "archive timestamps are not strictly increasing",
            ));
        }
        timestamps.push(RecordTimestamp { token });
    }
    let expires_at = timestamps[0].token.earliest_not_after;
    timestamps.reverse();
    Ok(VerifiedRecord {
        timestamps,
        expires_at,
    })
}

fn new_archive_timestamp<'a>(
    reduced: &[Vec<Digest>],
    token_der: &'a [u8],
    expected_imprint: Option<&Digest>,
) -> Result<ArchiveTimeStamp<'a>> {
    let time_stamp = TimeStamp::from_der(token_der).map_err(encoding)?;
    let imprint = declared_token_imprint(&time_stamp)?;
    if expected_imprint.is_some_and(|expected| imprint != *expected) {
        return Err(invalid_record(
            "timestamp imprint does not match renewal leaf",
        ));
    }
    let reduced_hashtree = reduced
        .iter()
        .map(|list| {
            list.iter()
                .map(|hash| OctetString::new(hash.as_slice()))
                .collect::<der::Result<_>>()
        })
        .collect::<der::Result<_>>()
        .map_err(encoding)?;
    Ok(ArchiveTimeStamp {
        digest_algorithm: None,
        attributes: None,
        reduced_hashtree: Some(reduced_hashtree),
        time_stamp,
    })
}

// Construction has no trust policy. Check the declared imprint only; no
// authentication or trust decision is made from these unverified fields.
fn declared_token_imprint(stamp: &TimeStamp<'_>) -> Result<Digest> {
    const ID_CT_TST_INFO: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

    let token = &stamp.content_info;
    if token.content_type != ID_SIGNED_DATA {
        return Err(invalid_record("timestamp is not CMS SignedData"));
    }
    let signed_data: SignedData = token.content.decode_as().map_err(encoding)?;
    let content = signed_data.encap_content_info;
    if content.econtent_type != ID_CT_TST_INFO {
        return Err(invalid_record(
            "timestamp's signed content type is not TSTInfo",
        ));
    }
    let octets = content
        .econtent
        .as_ref()
        .filter(|value| value.tag() == Tag::OctetString)
        .ok_or_else(|| invalid_record("timestamp has no encapsulated TSTInfo OCTET STRING"))?;
    let tst_info = TstInfo::from_der(octets.value()).map_err(encoding)?;
    check_sha256(&tst_info.message_imprint.hash_algorithm)?;
    tst_info
        .message_imprint
        .hashed_message
        .as_bytes()
        .try_into()
        .map_err(|_| invalid_record("timestamp's SHA-256 imprint is not 32 bytes"))
}

fn decode_record(record_der: &[u8]) -> Result<EvidenceRecord<'_>> {
    let record = EvidenceRecord::from_der(record_der).map_err(encoding)?;
    // der's context-specific decoder can skip out-of-order or duplicate
    // fields while searching for optional fields. Reject such input instead
    // of silently accepting (and on renewal dropping) those fields.
    if record.to_der().map_err(encoding)? != record_der {
        return Err(EvidenceError::Encoding(
            "evidence record is not canonical DER".into(),
        ));
    }
    if record.version != 1 {
        return Err(invalid_record(
            "only evidence record version 1 is supported",
        ));
    }
    if record.encryption_info.is_some() {
        return Err(invalid_record("encrypted evidence records are unsupported"));
    }
    if record.crypto_infos.as_ref().is_some_and(Vec::is_empty) {
        return Err(invalid_record("cryptoInfos must not be empty"));
    }
    if record.digest_algorithms.is_empty() {
        return Err(invalid_record("digestAlgorithms must not be empty"));
    }
    for algorithm in &record.digest_algorithms {
        check_sha256(algorithm)?;
    }
    let chain = match record.archive_time_stamp_sequence.as_slice() {
        [] => return Err(invalid_record("missing archive timestamp chain")),
        [chain] if chain.is_empty() => return Err(invalid_record("empty archive timestamp chain")),
        [chain] => chain,
        _ => {
            return Err(invalid_record(
                "multiple archive timestamp chains are unsupported",
            ))
        }
    };
    for stamp in chain {
        if let Some(algorithm) = &stamp.digest_algorithm {
            check_sha256(algorithm)?;
        }
        if stamp
            .attributes
            .as_ref()
            .is_some_and(|attrs| attrs.is_empty())
        {
            return Err(invalid_record(
                "archive timestamp attributes must not be empty",
            ));
        }
    }
    Ok(record)
}

fn newest_leaf(chain: &[ArchiveTimeStamp<'_>]) -> Result<Digest> {
    let newest = chain
        .last()
        .ok_or_else(|| invalid_record("empty archive timestamp chain"))?;
    Ok(sha256(newest.time_stamp.as_der()))
}

fn check_sha256(algorithm: &AlgorithmIdentifierOwned) -> Result<()> {
    if algorithm.oid != ID_SHA_256
        || algorithm
            .parameters
            .as_ref()
            .is_some_and(|parameters| !parameters.is_null())
    {
        return Err(invalid_record(
            "only SHA-256 digest algorithms with absent or NULL parameters are supported",
        ));
    }
    Ok(())
}

fn invalid_record(message: &str) -> EvidenceError {
    EvidenceError::InvalidRecord(message.into())
}

fn encoding(error: der::Error) -> EvidenceError {
    EvidenceError::Encoding(error.to_string())
}
