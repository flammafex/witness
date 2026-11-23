use thiserror::Error;

#[derive(Error, Debug)]
pub enum WitnessError {
    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Invalid signed note: {0}")]
    InvalidNote(String),

    #[error("Invalid checkpoint: {0}")]
    InvalidCheckpoint(String),

    #[error("Invalid witness policy: {0}")]
    InvalidWitnessPolicy(String),

    #[error("Insufficient signatures: got {got}, required {required}")]
    InsufficientSignatures { got: usize, required: usize },

    #[error("Invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("Invalid verification configuration: {0}")]
    InvalidVerificationConfig(String),

    #[error("Network ID mismatch: expected {expected}, got {actual}")]
    NetworkIdMismatch { expected: String, actual: String },

    #[error("Key epoch mismatch: expected {expected}, got {actual}")]
    KeyEpochMismatch { expected: u64, actual: u64 },

    #[error("Key epoch {epoch} was retired due to compromise")]
    EpochCompromised { epoch: u64 },

    #[error("Unknown key epoch {0}")]
    UnknownKeyEpoch(u64),

    #[error("Invalid key history: {0}")]
    InvalidKeyHistory(String),

    #[error("Invalid proof: {0}")]
    InvalidProof(String),

    #[error("Invalid hash format: {0}")]
    InvalidHash(String),

    #[error("Witness not found: {0}")]
    WitnessNotFound(String),

    #[error("Duplicate signer: {0}")]
    DuplicateSigner(String),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Network error: {0}")]
    NetworkError(String),

    #[error("Timestamp too old or in future")]
    InvalidTimestamp,
}

pub type Result<T> = std::result::Result<T, WitnessError>;
