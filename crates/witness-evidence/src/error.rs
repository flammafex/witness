/// Errors from building or checking evidence. Messages never include secrets.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    #[error("malformed encoding: {0}")]
    Encoding(String),
    #[error("invalid hash tree: {0}")]
    InvalidTree(String),
    #[error("invalid evidence record: {0}")]
    InvalidRecord(String),
    #[error("time-stamp authority refused the request: {0}")]
    Refused(String),
    #[error("invalid time-stamp token: {0}")]
    InvalidToken(String),
    #[error("untrusted time-stamp authority: {0}")]
    Untrusted(String),
    #[error("revocation evidence: {0}")]
    Revocation(String),
    /// Evidence that is not available yet (for example, no CRL issued after
    /// the token's time). Retry later.
    #[error("evidence not complete yet: {0}")]
    Pending(String),
    #[error("fetch failed: {0}")]
    Fetch(String),
}

pub type Result<T> = std::result::Result<T, EvidenceError>;
