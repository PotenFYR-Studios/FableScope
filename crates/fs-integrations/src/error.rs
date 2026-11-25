use thiserror::Error;

pub type Result<T> = std::result::Result<T, IntegrationError>;

#[derive(Debug, Error)]
pub enum IntegrationError {
    #[error("invalid integration input: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("core error: {0}")]
    Core(#[from] fs_core::FsError),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
}
