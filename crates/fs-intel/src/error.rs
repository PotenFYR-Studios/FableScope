use thiserror::Error;

pub type Result<T> = std::result::Result<T, IntelError>;

#[derive(Debug, Error)]
pub enum IntelError {
    #[error("invalid update source: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("invalid state transition: {0}")]
    Transition(String),
    #[error("update rejected: {0}")]
    Rejected(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
