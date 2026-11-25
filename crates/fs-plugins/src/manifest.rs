//! Signed plugin manifests, capability catalog, and host compatibility checks.
//!
//! Signatures are HMAC-SHA256 over a canonical JSON encoding of the manifest
//! fields *excluding* the signature itself. The key is always supplied by the
//! caller; this crate never generates, stores, or fetches keys.

use crate::error::{PluginError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// HMAC-SHA256 over `payload` using a caller-supplied key.
fn hmac_sha256(key: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = [0x36_u8; 64];
    let mut outer = [0x5c_u8; 64];
    for i in 0..64 {
        inner[i] ^= key_block[i];
        outer[i] ^= key_block[i];
    }

    let mut inner_hasher = Sha256::new();
    inner_hasher.update(inner);
    inner_hasher.update(payload);
    let inner_hash = inner_hasher.finalize();

    let mut outer_hasher = Sha256::new();
    outer_hasher.update(outer);
    outer_hasher.update(inner_hash);
    let digest = outer_hasher.finalize();

    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Hex-encoded HMAC-SHA256 digest for a payload and caller-supplied key.
pub fn sign_bytes(key: &[u8], payload: &[u8]) -> String {
    hex::encode(hmac_sha256(key, payload))
}

/// An HMAC-SHA256 signature attached to a plugin manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// Signature scheme identifier. Only `hmac-sha256` is accepted.
    pub algorithm: String,
    /// Lowercase hex-encoded HMAC-SHA256 digest.
    pub digest: String,
}

impl Default for Signature {
    fn default() -> Self {
        Self {
            algorithm: Signature::ALGORITHM.to_string(),
            digest: String::new(),
        }
    }
}

impl Signature {
    pub const ALGORITHM: &'static str = "hmac-sha256";

    /// Produce a signature over `payload` with a caller-supplied key.
    pub fn sign(key: &[u8], payload: &[u8]) -> Self {
        Self {
            algorithm: Self::ALGORITHM.to_string(),
            digest: sign_bytes(key, payload),
        }
    }

    /// Constant-shape verification of this signature against `payload`.
    pub fn verify(&self, key: &[u8], payload: &[u8]) -> bool {
        if !self.algorithm.eq_ignore_ascii_case(Self::ALGORITHM) || self.digest.len() != 64 {
            return false;
        }
        let expected = sign_bytes(key, payload);
        // Compare all bytes to avoid short-circuiting on a prefix mismatch.
        let mut diff = 0_u8;
        for (a, b) in self.digest.as_bytes().iter().zip(expected.as_bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

/// A capability a plugin may request and a host may grant.
///
/// [`Capability::Custom`] values are not implicitly known: a host must list
/// the exact custom capability in [`HostContext::supported_capabilities`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ReadFiles,
    WriteFiles,
    Network,
    Http,
    ProcessExecution,
    Browser,
    Database,
    Reporting,
    UiExtension,
    Custom(String),
}

impl Capability {
    pub fn as_str(&self) -> String {
        match self {
            Self::ReadFiles => "read_files".into(),
            Self::WriteFiles => "write_files".into(),
            Self::Network => "network".into(),
            Self::Http => "http".into(),
            Self::ProcessExecution => "process_execution".into(),
            Self::Browser => "browser".into(),
            Self::Database => "database".into(),
            Self::Reporting => "reporting".into(),
            Self::UiExtension => "ui_extension".into(),
            Self::Custom(name) => format!("custom:{name}"),
        }
    }
}

/// A simple `major.minor.patch` version, compared numerically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub fn parse(input: &str) -> Result<Self> {
        let mut parts = input.trim().split('.');
        let mut parse_part = |name: &str| -> Result<u64> {
            let value = parts
                .next()
                .ok_or_else(|| PluginError::InvalidVersion(input.to_string()))?;
            value
                .parse::<u64>()
                .map_err(|_| PluginError::InvalidVersion(format!("{input} ({name})")))
        };
        let major = parse_part("major")?;
        let minor = parse_part("minor")?;
        let patch = parse_part("patch")?;
        if parts.next().is_some() {
            return Err(PluginError::InvalidVersion(input.to_string()));
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Host-side facts used for signature and compatibility verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostContext {
    pub version: String,
    pub supported_capabilities: BTreeSet<Capability>,
}

impl HostContext {
    pub fn new(
        version: impl Into<String>,
        supported_capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            version: version.into(),
            supported_capabilities: supported_capabilities.into_iter().collect(),
        }
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn supports(&self, capability: &Capability) -> bool {
        self.supported_capabilities.contains(capability)
    }
}

/// A signed, declarative plugin manifest. No executable path is loaded or run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    /// Minimum host version this manifest is compatible with (inclusive).
    pub min_host_version: String,
    /// Maximum host version this manifest is compatible with (inclusive).
    pub max_host_version: Option<String>,
    pub capabilities: Vec<Capability>,
    pub signature: Signature,
}

#[derive(Serialize)]
struct ManifestPayload<'a> {
    id: &'a str,
    name: &'a str,
    version: &'a str,
    min_host_version: &'a str,
    max_host_version: Option<&'a str>,
    capabilities: Vec<&'a Capability>,
}

impl PluginManifest {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        min_host_version: impl Into<String>,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            min_host_version: min_host_version.into(),
            max_host_version: None,
            capabilities: capabilities.into_iter().collect(),
            signature: Signature::default(),
        }
    }

    pub fn with_max_host_version(mut self, version: impl Into<String>) -> Self {
        self.max_host_version = Some(version.into());
        self
    }

    /// Deterministic bytes covered by the signature; excludes the signature.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut capabilities: Vec<&Capability> = self.capabilities.iter().collect();
        capabilities.sort();
        capabilities.dedup();
        let payload = ManifestPayload {
            id: &self.id,
            name: &self.name,
            version: &self.version,
            min_host_version: &self.min_host_version,
            max_host_version: self.max_host_version.as_deref(),
            capabilities,
        };
        serde_json::to_vec(&payload).map_err(|e| PluginError::Serialization(e.to_string()))
    }

    /// SHA-256 hash of the canonical signed payload.
    pub fn payload_hash(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(self.canonical_bytes()?)))
    }

    /// Sign (or re-sign) this manifest with a caller-supplied key.
    pub fn sign(&mut self, key: &[u8]) -> Result<()> {
        let bytes = self.canonical_bytes()?;
        self.signature = Signature::sign(key, &bytes);
        Ok(())
    }

    /// Builder-style signing helper.
    pub fn signed(mut self, key: &[u8]) -> Result<Self> {
        self.sign(key)?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return Err(PluginError::InvalidManifest(
                "id and name must not be empty".into(),
            ));
        }
        Version::parse(&self.version)?;
        Version::parse(&self.min_host_version)?;
        if let Some(max) = &self.max_host_version {
            Version::parse(max)?;
        }
        Ok(())
    }
}

/// Result of checking a manifest's signature, host range, and capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub plugin_id: String,
    pub plugin_version: String,
    pub host_version: String,
    pub signature_valid: bool,
    pub signature_algorithm: String,
    pub payload_hash: String,
    pub version_compatible: bool,
    /// Capabilities the host does not know about or does not support.
    pub unknown_capabilities: Vec<Capability>,
    /// Intersection of requested and host-supported capabilities.
    pub granted_capabilities: Vec<Capability>,
    pub compatible: bool,
    pub reasons: Vec<String>,
}

impl CompatibilityReport {
    pub fn is_compatible(&self) -> bool {
        self.compatible
    }

    pub fn to_audit_line(&self) -> String {
        format!(
            "{} v{} host={} signature={} ({}) version_ok={} compatible={} granted=[{}] reasons=[{}]",
            self.plugin_id,
            self.plugin_version,
            self.host_version,
            if self.signature_valid {
                "valid"
            } else {
                "invalid"
            },
            self.signature_algorithm,
            self.version_compatible,
            self.compatible,
            self.granted_capabilities
                .iter()
                .map(Capability::as_str)
                .collect::<Vec<_>>()
                .join(", "),
            self.reasons.join("; "),
        )
    }
}

/// Verify signature and negotiate compatibility against a host.
///
/// A bad signature is a hard error. Host-version and capability mismatches
/// are returned as an [`CompatibilityReport`] with `compatible = false` so the
/// reasons can be audited.
pub fn verify_manifest(
    manifest: &PluginManifest,
    host: &HostContext,
    key: &[u8],
) -> Result<CompatibilityReport> {
    manifest.validate()?;

    let payload = manifest.canonical_bytes()?;
    let payload_hash = hex::encode(Sha256::digest(&payload));
    if !manifest.signature.verify(key, &payload) {
        return Err(PluginError::InvalidSignature(manifest.id.clone()));
    }

    let host_version = Version::parse(&host.version)?;
    let min = Version::parse(&manifest.min_host_version)?;
    let max = manifest
        .max_host_version
        .as_deref()
        .map(Version::parse)
        .transpose()?;
    let version_compatible = host_version >= min && max.map_or(true, |upper| host_version <= upper);

    let mut unknown_capabilities = Vec::new();
    let mut granted_capabilities = Vec::new();
    let mut reasons = Vec::new();

    for capability in &manifest.capabilities {
        if host.supports(capability) {
            granted_capabilities.push(capability.clone());
        } else {
            unknown_capabilities.push(capability.clone());
            reasons.push(format!(
                "unknown or unsupported capability: {}",
                capability.as_str()
            ));
        }
    }
    granted_capabilities.sort();
    granted_capabilities.dedup();
    unknown_capabilities.sort();
    unknown_capabilities.dedup();

    if !version_compatible {
        reasons.push(format!(
            "host version {} outside manifest range [{}, {}]",
            host_version,
            min,
            max.map(|v| v.to_string())
                .unwrap_or_else(|| "unbounded".into())
        ));
    }

    let compatible = version_compatible && unknown_capabilities.is_empty();
    Ok(CompatibilityReport {
        plugin_id: manifest.id.clone(),
        plugin_version: manifest.version.clone(),
        host_version: host.version.clone(),
        signature_valid: true,
        signature_algorithm: manifest.signature.algorithm.clone(),
        payload_hash,
        version_compatible,
        unknown_capabilities,
        granted_capabilities,
        compatible,
        reasons,
    })
}
