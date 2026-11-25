//! Secure secret storage for FableScope.
//!
//! The crate keeps a reference/label view of a secret separate from its value.
//! [`SecretValue`] never prints or formats its contents, and [`SecretRef`]
//! redacts metadata in `Debug` output. [`FileSecretStore`] encrypts the whole
//! store at rest with AES-256-GCM, using a random salt, nonce and PBKDF2 key
//! derivation. Authentication covers every persisted byte, so a modified store
//! fails to open instead of silently returning bad data.

mod store;
#[cfg(test)]
mod tests;

pub use store::FileSecretStore;

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, SecretError>;

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("secret store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid secret input: {0}")]
    InvalidInput(String),
    #[error("secret store serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("encryption error: {0}")]
    Encryption(String),
    #[error("decryption failed: wrong passphrase, unsupported format, or tampered store")]
    Decryption,
    #[error("unsupported secret store format version: {0}")]
    UnsupportedVersion(u32),
    #[error("secret not found: {0}")]
    NotFound(Uuid),
}

/// Marker used whenever a secret or its metadata is rendered for humans.
pub const REDACTED: &str = "[REDACTED]";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    ApiKey,
    Password,
    Token,
    Certificate,
    Note,
    Other(String),
}

impl SecretKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::ApiKey => "api_key",
            Self::Password => "password",
            Self::Token => "token",
            Self::Certificate => "certificate",
            Self::Note => "note",
            Self::Other(name) => name,
        }
    }
}

/// Non-sensitive descriptor for a stored secret.
///
/// `Debug` deliberately hides every metadata value; call [`SecretRef::redacted`]
/// when an explicit safe snapshot is needed for logs or UI previews. `label` and
/// `kind` are treated as operator-facing descriptors, not secret material: do
/// not place credentials in them. For the same reason, `AuditEvent::label` is
/// not redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    pub id: Uuid,
    pub label: String,
    pub kind: SecretKind,
    pub created_at: DateTime<Utc>,
    pub metadata: BTreeMap<String, String>,
}

impl SecretRef {
    pub fn new(
        label: impl Into<String>,
        kind: SecretKind,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            label: label.into(),
            kind,
            created_at: Utc::now(),
            metadata,
        }
    }

    /// Returns a copy whose metadata values are all replaced with [`REDACTED`].
    pub fn redacted(&self) -> Self {
        let mut safe = self.clone();
        for value in safe.metadata.values_mut() {
            *value = REDACTED.to_string();
        }
        safe
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRef")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("kind", &self.kind)
            .field("created_at", &self.created_at)
            .field("metadata", &self.redacted().metadata)
            .finish()
    }
}

/// A secret value whose `Debug` and `Display` implementations never reveal it.
///
/// Use [`SecretValue::expose`] only at the point where the secret is actually
/// needed (for example when constructing an outbound request).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretValue {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(")?;
        f.write_str(REDACTED)?;
        f.write_str(")")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Set,
    Get,
    Delete,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Missing,
}

/// A non-sensitive record of a secret-store operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub action: AuditAction,
    pub secret_id: Option<Uuid>,
    pub label: Option<String>,
    pub outcome: AuditOutcome,
}

/// Common interface implemented by secret storage backends.
pub trait SecretStore {
    fn set(&mut self, reference: SecretRef, value: &SecretValue) -> Result<()>;
    fn get(&mut self, id: Uuid) -> Result<Option<SecretValue>>;
    fn delete(&mut self, id: Uuid) -> Result<bool>;
    fn list(&mut self) -> Result<Vec<SecretRef>>;
    fn audit_trail(&self) -> &[AuditEvent];
}
