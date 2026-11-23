//! Wire format of the C2SP `tlog-witness@v1.1.0` `add-checkpoint` call.
//!
//! This module only frames and parses messages. Checking consistency,
//! signatures, and witness state is the caller's job.

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

use crate::note::decode_base64;
use crate::{Result, WitnessError};

/// Maximum number of consistency proof lines a client may send.
pub const MAX_PROOF_LINES: usize = 63;

/// `Content-Type` of a `409 Conflict` response body.
pub const CONFLICT_CONTENT_TYPE: &str = "text/x.tlog.size";

/// A parsed `add-checkpoint` request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddCheckpointRequest {
    pub old_size: u64,
    pub consistency_proof: Vec<[u8; 32]>,
    /// The signed checkpoint note, exactly as submitted.
    pub checkpoint: String,
}

fn parse_decimal(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

impl AddCheckpointRequest {
    /// Render the request body: `old <size>`, proof lines, a blank line, then
    /// the checkpoint note.
    pub fn format(&self) -> String {
        let mut body = format!("old {}\n", self.old_size);
        for hash in &self.consistency_proof {
            body.push_str(&STANDARD.encode(hash));
            body.push('\n');
        }
        body.push('\n');
        body.push_str(&self.checkpoint);
        body
    }

    /// Parse a request body. The checkpoint note is returned unparsed.
    pub fn parse(body: &str) -> Result<Self> {
        let invalid = |reason: &str| WitnessError::InvalidNote(reason.into());
        let (old_line, mut rest) = body
            .split_once('\n')
            .ok_or_else(|| invalid("missing old size line"))?;
        let old_size = old_line
            .strip_prefix("old ")
            .and_then(parse_decimal)
            .ok_or_else(|| invalid("malformed old size line"))?;
        let mut consistency_proof = Vec::new();
        loop {
            let (line, tail) = rest
                .split_once('\n')
                .ok_or_else(|| invalid("missing blank line before checkpoint"))?;
            rest = tail;
            if line.is_empty() {
                break;
            }
            if consistency_proof.len() == MAX_PROOF_LINES {
                return Err(invalid("too many consistency proof lines"));
            }
            let hash = decode_base64(line)?
                .try_into()
                .map_err(|_| invalid("proof hash must be 32 bytes"))?;
            consistency_proof.push(hash);
        }
        if rest.is_empty() {
            return Err(invalid("missing checkpoint"));
        }
        Ok(Self {
            old_size,
            consistency_proof,
            checkpoint: rest.to_owned(),
        })
    }
}

/// Parse the body of a `409 Conflict` response: the witness's latest cosigned
/// tree size in decimal, followed by a newline.
pub fn parse_conflict_size(body: &str) -> Result<u64> {
    body.strip_suffix('\n')
        .and_then(parse_decimal)
        .ok_or_else(|| WitnessError::InvalidNote("malformed conflict size".into()))
}

/// Lowercase hex SHA-256 of a log origin, as used in the monitoring path
/// `GET <monitoring prefix>/<origin hash>/checkpoint`.
pub fn origin_hash(origin: &str) -> String {
    hex::encode(Sha256::digest(origin.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_and_matches_spec_layout() {
        let request = AddCheckpointRequest {
            old_size: 20852014,
            consistency_proof: vec![[1; 32], [2; 32]],
            checkpoint: "example.com/log\n3\nAAAA\n\n— example.com/log AAAA\n".into(),
        };
        let body = request.format();
        assert!(body.starts_with("old 20852014\n"));
        assert!(body.contains(&format!(
            "\n{}\n\nexample.com/log\n",
            STANDARD.encode([2; 32])
        )));
        assert_eq!(AddCheckpointRequest::parse(&body).unwrap(), request);

        let empty = AddCheckpointRequest {
            old_size: 0,
            consistency_proof: vec![],
            checkpoint: "x\n".into(),
        };
        assert_eq!(empty.format(), "old 0\n\nx\n");
        assert_eq!(AddCheckpointRequest::parse("old 0\n\nx\n").unwrap(), empty);
    }

    #[test]
    fn malformed_requests_are_rejected() {
        let hash = STANDARD.encode([1; 32]);
        let too_many = format!("old 1\n{}\nx\n", format!("{hash}\n").repeat(64));
        for body in [
            "",
            "old 1",
            "old 01\n\nx\n",
            "old -1\n\nx\n",
            "old  1\n\nx\n",
            "new 1\n\nx\n",
            "old 1\nnot-base64\n\nx\n",
            "old 1\nAAAA\n\nx\n",
            "old 1\n",
            "old 1\n\n",
            too_many.as_str(),
        ] {
            assert!(AddCheckpointRequest::parse(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn conflict_size_and_origin_hash() {
        assert_eq!(parse_conflict_size("0\n").unwrap(), 0);
        assert_eq!(parse_conflict_size("42\n").unwrap(), 42);
        for body in ["42", "042\n", "x\n", "\n"] {
            assert!(parse_conflict_size(body).is_err());
        }
        assert_eq!(
            origin_hash("example.com/log"),
            hex::encode(Sha256::digest(b"example.com/log"))
        );
    }
}
