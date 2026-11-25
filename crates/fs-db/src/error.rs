//! Errors for DSN validation, schema rendering and connection gating.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbError {
    InvalidScheme {
        expected: &'static str,
        found: String,
    },
    InvalidDsn(String),
    MissingHost,
    MissingDatabase,
    InvalidPort(String),
    InvalidCredentials(String),
    TlsRequired,
    InvalidIdentifier(String),
    ApprovalRequired(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScheme { expected, found } => {
                write!(f, "expected {expected} DSN scheme, found {found}")
            }
            Self::InvalidDsn(message) => write!(f, "invalid DSN: {message}"),
            Self::MissingHost => write!(f, "DSN has no host"),
            Self::MissingDatabase => write!(f, "DSN has no database name"),
            Self::InvalidPort(port) => write!(f, "invalid DSN port: {port}"),
            Self::InvalidCredentials(message) => write!(f, "invalid DSN credentials: {message}"),
            Self::TlsRequired => write!(f, "TLS is required for external database connections"),
            Self::InvalidIdentifier(name) => write!(f, "invalid SQL identifier: {name}"),
            Self::ApprovalRequired(reason) => {
                write!(f, "external database approval required: {reason}")
            }
        }
    }
}

impl std::error::Error for DbError {}

pub type Result<T> = std::result::Result<T, DbError>;
