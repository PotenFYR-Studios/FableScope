use thiserror::Error;

pub type Result<T> = std::result::Result<T, PluginError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PluginError {
    #[error("invalid plugin manifest: {0}")]
    InvalidManifest(String),
    #[error("invalid version string: {0}")]
    InvalidVersion(String),
    #[error("invalid signature for plugin: {0}")]
    InvalidSignature(String),
    #[error("plugin not found: {0}")]
    NotFound(String),
    #[error("duplicate plugin id: {0}")]
    Duplicate(String),
    #[error("plugin is disabled: {0}")]
    Disabled(String),
    #[error("plugin is not compatible with this host: {0}")]
    Incompatible(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}
