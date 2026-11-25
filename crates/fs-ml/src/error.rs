use thiserror::Error;

pub type Result<T> = std::result::Result<T, MlError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MlError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
}
