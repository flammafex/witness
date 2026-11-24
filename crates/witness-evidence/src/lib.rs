//! Long-term evidence for Witness receipts.
//!
//! - [`tree`] and [`record`]: RFC 4998 hash trees and evidence records.
//! - [`token`]: RFC 3161 time-stamp requests, responses, and token checks.
//! - [`validation`]: collecting and embedding revocation evidence.
//!
//! The design is in `docs/architecture/evidence-records.md`.

pub mod asn1;
pub mod error;
pub mod fetch;
pub mod record;
pub mod token;
pub mod tree;
pub mod validation;

#[cfg(feature = "test-tsa")]
pub mod testing;

pub use error::{EvidenceError, Result};
pub use fetch::Fetch;
pub use record::{RecordTimestamp, VerifiedRecord};
pub use token::{TrustPolicy, VerifiedToken, VerifyOptions};
pub use tree::HashTree;
pub use validation::EvidenceSources;

/// A SHA-256 hash.
pub type Digest = [u8; 32];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Digest {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(data).into()
}
