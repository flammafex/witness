//! RFC 4998 wire types. The ERS modules in Appendices B and C both use
//! `DEFINITIONS IMPLICIT TAGS`.
//!
//! These types represent the wire format, not a verified evidence record.

use der::{
    asn1::{Any, AnyRef, ObjectIdentifier, OctetString},
    Decode, Encode, Length, Reader, Sequence, Writer,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::attr::{Attribute, Attributes};

/// RFC 4998 §3.1.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EvidenceRecord<'a> {
    pub version: u8,
    pub digest_algorithms: Vec<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub crypto_infos: Option<Vec<Attribute>>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub encryption_info: Option<EncryptionInfo>,
    pub archive_time_stamp_sequence: ArchiveTimeStampSequence<'a>,
}

/// RFC 4998 §6.1. Encrypted evidence is unsupported by the record API.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct EncryptionInfo {
    pub encryption_info_type: ObjectIdentifier,
    pub encryption_info_value: Any,
}

/// RFC 4998 §5.1.
pub type ArchiveTimeStampSequence<'a> = Vec<ArchiveTimeStampChain<'a>>;
pub type ArchiveTimeStampChain<'a> = Vec<ArchiveTimeStamp<'a>>;

/// RFC 4998 §4.1.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct ArchiveTimeStamp<'a> {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub digest_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub attributes: Option<Attributes>,
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    pub reduced_hashtree: Option<Vec<PartialHashtree>>,
    pub time_stamp: TimeStamp<'a>,
}

pub type PartialHashtree = Vec<OctetString>;

/// Opaque ContentInfo TLV. Renewal hashes the original DER bytes, including
/// the tag and length, without reserializing anything inside the token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeStamp<'a> {
    der: &'a [u8],
    pub(crate) content_info: ContentInfoRef<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct ContentInfoRef<'a> {
    pub(crate) content_type: ObjectIdentifier,
    // This tag belongs to CMS ContentInfo, not to the ERS ASN.1 module.
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    pub(crate) content: AnyRef<'a>,
}

impl<'a> TimeStamp<'a> {
    pub fn as_der(&self) -> &'a [u8] {
        self.der
    }
}

impl<'a> Decode<'a> for TimeStamp<'a> {
    fn decode<R: Reader<'a>>(reader: &mut R) -> der::Result<Self> {
        let der = reader.tlv_bytes()?;
        let content_info = ContentInfoRef::from_der(der)?;
        Ok(Self { der, content_info })
    }
}

impl Encode for TimeStamp<'_> {
    fn encoded_len(&self) -> der::Result<Length> {
        self.der.len().try_into()
    }

    fn encode(&self, writer: &mut impl Writer) -> der::Result<()> {
        writer.write(self.der)
    }
}
