use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    #[error("invalid port range: {0}-{1}")]
    InvalidPortRange(u16, u16),
    #[error("invalid scan options: {0}")]
    InvalidOptions(String),
    #[error("core error: {0}")]
    Core(#[from] fs_core::FsError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error: {0}")]
    Parse(String),
}

pub type Result<T> = std::result::Result<T, ScanError>;
