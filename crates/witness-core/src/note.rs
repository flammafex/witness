//! C2SP signed-note framing and verifier keys.
//!
//! Parsing a note does not authenticate it. Callers must verify signatures
//! against their configured trust anchors before using the text.

use std::collections::HashSet;
use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::{crypto::decode_public_key_bytes, Result, WitnessError};

pub const SIG_TYPE_ED25519: u8 = 0x01;
pub const SIG_TYPE_COSIGNATURE_V1: u8 = 0x04;

const SIGNATURE_PREFIX: &str = "— ";
/// Maximum signature lines accepted in a Witness checkpoint note.
pub const MAX_SIGNATURES: usize = 64;

pub fn key_id(name: &str, sig_type: u8, public_key: &[u8]) -> u32 {
    let mut hash = Sha256::new();
    hash.update(name.as_bytes());
    hash.update([b'\n', sig_type]);
    hash.update(public_key);
    u32::from_be_bytes(hash.finalize()[..4].try_into().expect("four hash bytes"))
}

/// Check the name rules shared by log origins and cosigners.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name
            .chars()
            .any(|c| c == '+' || c.is_whitespace() || c.is_control())
    {
        return Err(WitnessError::InvalidNote("invalid key name".into()));
    }
    Ok(())
}

pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let decoded = STANDARD
        .decode(input)
        .map_err(|_| WitnessError::InvalidNote("invalid base64".into()))?;
    if STANDARD.encode(&decoded) != input {
        return Err(WitnessError::InvalidNote("non-canonical base64".into()));
    }
    Ok(decoded)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature {
    pub name: String,
    pub key_id: u32,
    /// Algorithm-specific bytes, after the key ID.
    pub signature: Vec<u8>,
}

impl NoteSignature {
    /// Render one signed-note signature line, including its final LF.
    pub fn to_line(&self) -> String {
        let mut data = self.key_id.to_be_bytes().to_vec();
        data.extend_from_slice(&self.signature);
        format!(
            "{SIGNATURE_PREFIX}{} {}\n",
            self.name,
            STANDARD.encode(data)
        )
    }

    /// Parse one signed-note signature line, including its required final LF.
    pub fn parse_line(line: &str) -> Result<Self> {
        let invalid = || WitnessError::InvalidNote("malformed signature line".into());
        let (name, data) = line
            .strip_suffix('\n')
            .and_then(|line| line.strip_prefix(SIGNATURE_PREFIX))
            .and_then(|line| line.split_once(' '))
            .ok_or_else(invalid)?;
        validate_name(name)?;
        let data = decode_base64(data)?;
        let id = data.get(..4).ok_or_else(invalid)?;
        Ok(Self {
            name: name.to_owned(),
            key_id: u32::from_be_bytes(id.try_into().expect("four key ID bytes")),
            signature: data[4..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    pub signatures: Vec<NoteSignature>,
}

impl Note {
    /// Parse a UTF-8 note. Its text includes its final LF, but not the
    /// separating blank line. Duplicate (name, key ID) tuples are prohibited
    /// by the checkpoint profile.
    pub fn parse(input: &str) -> Result<Self> {
        let invalid = WitnessError::InvalidNote;
        if input.chars().any(|c| c != '\n' && c.is_control()) {
            return Err(invalid("control character".into()));
        }
        let separator = input
            .rfind("\n\n")
            .ok_or_else(|| invalid("missing blank line before signatures".into()))?;
        let (text, tail) = (&input[..=separator], &input[separator + 2..]);
        if tail.is_empty() {
            return Err(invalid("missing signature lines".into()));
        }
        let mut signatures = Vec::new();
        let mut identities = HashSet::new();
        for line in tail.split_inclusive('\n') {
            if signatures.len() == MAX_SIGNATURES {
                return Err(invalid("too many signature lines".into()));
            }
            let signature = NoteSignature::parse_line(line)?;
            if !identities.insert((signature.name.clone(), signature.key_id)) {
                return Err(invalid("duplicate signature key".into()));
            }
            signatures.push(signature);
        }
        Ok(Self {
            text: text.to_owned(),
            signatures,
        })
    }

    pub fn format(&self) -> String {
        let mut formatted = self.text.clone();
        formatted.push('\n');
        for signature in &self.signatures {
            formatted.push_str(&signature.to_line());
        }
        formatted
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vkey {
    pub name: String,
    pub key_id: u32,
    pub sig_type: u8,
    pub public_key: Vec<u8>,
}

impl Vkey {
    pub fn parse(input: &str) -> Result<Self> {
        let invalid = || WitnessError::InvalidPublicKey("malformed vkey".into());
        let mut fields = input.splitn(3, '+');
        let name = fields.next().ok_or_else(invalid)?;
        validate_name(name)?;
        let id = fields.next().ok_or_else(invalid)?;
        if id.len() != 8
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        let id = u32::from_str_radix(id, 16).map_err(|_| invalid())?;
        let data = decode_base64(fields.next().ok_or_else(invalid)?)?;
        let (&sig_type, public_key) = data.split_first().ok_or_else(invalid)?;
        if public_key.is_empty() || key_id(name, sig_type, public_key) != id {
            return Err(invalid());
        }
        let vkey = Self {
            name: name.to_owned(),
            key_id: id,
            sig_type,
            public_key: public_key.to_vec(),
        };
        if matches!(sig_type, SIG_TYPE_ED25519 | SIG_TYPE_COSIGNATURE_V1) {
            vkey.verifying_key()?;
        }
        Ok(vkey)
    }

    /// Decode a supported Ed25519 vkey, rechecking its identity and key type.
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        validate_name(&self.name)?;
        if !matches!(self.sig_type, SIG_TYPE_ED25519 | SIG_TYPE_COSIGNATURE_V1) {
            return Err(WitnessError::InvalidPublicKey(
                "unsupported vkey signature type".into(),
            ));
        }
        if self.key_id != key_id(&self.name, self.sig_type, &self.public_key) {
            return Err(WitnessError::InvalidPublicKey("vkey ID mismatch".into()));
        }
        decode_public_key_bytes(self.public_key.as_slice().try_into().map_err(|_| {
            WitnessError::InvalidPublicKey("expected a 32-byte Ed25519 public key".into())
        })?)
    }
}

impl fmt::Display for Vkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut data = vec![self.sig_type];
        data.extend_from_slice(&self.public_key);
        write!(
            f,
            "{}+{:08x}+{}",
            self.name,
            self.key_id,
            STANDARD.encode(data)
        )
    }
}
