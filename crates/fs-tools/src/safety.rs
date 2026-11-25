//! Execution-safety helpers: sanitized environments, explicit risk-tier gates,
//! auditable authorization decisions, resource limits, manifest schema checks,
//! version parsing and checksum-target selection.
//!
//! These helpers are deliberately additive: existing `ToolManager::run` and
//! manifest structs keep their shapes; `run_guarded` layers the gate on top.

use crate::{ToolBundleSource, ToolError, ToolManifest};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Environment variables that may be passed to an external tool. Everything
/// else (tokens, keys, proxy credentials, …) is dropped by default.
pub const DEFAULT_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "TERM",
    "NO_COLOR",
    "FS_PROJECT_ID",
    "FS_CORRELATION_ID",
];

pub fn default_env_allowlist() -> BTreeSet<String> {
    DEFAULT_ENV_ALLOWLIST
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "API_KEY",
        "PRIVATE_KEY",
        "AUTH",
        "PROXY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

/// Keep only explicitly allowlisted, non-sensitive variables. Explicit deny
/// wins even if a caller accidentally adds a sensitive key to the allowlist.
pub fn sanitize_env(
    input: &BTreeMap<String, String>,
    allowlist: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    input
        .iter()
        .filter(|(key, _)| allowlist.contains(*key) && !is_sensitive_env_key(key))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Risk tier of an operation/profile. Higher tiers need stronger authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
}

impl Default for RiskTier {
    fn default() -> Self {
        Self::Low
    }
}

impl RiskTier {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" | "safe" => Some(Self::Low),
            "medium" | "moderate" => Some(Self::Medium),
            "high" | "intrusive" => Some(Self::High),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Operator authorization for a guarded run. `reason` is mandatory for
/// medium/high operations and `actor` for high operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAuthorization {
    pub tier: RiskTier,
    pub authorized: bool,
    pub reason: String,
    pub actor: String,
}

impl RunAuthorization {
    pub fn new(
        tier: RiskTier,
        authorized: bool,
        reason: impl Into<String>,
        actor: impl Into<String>,
    ) -> Self {
        Self {
            tier,
            authorized,
            reason: reason.into(),
            actor: actor.into(),
        }
    }

    /// Implicit low-risk authorization retained for the legacy `run` entry
    /// point. It never authorizes medium/high operations.
    pub fn implicit_low() -> Self {
        Self::new(RiskTier::Low, true, "legacy low-risk call", "system")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub allowed: bool,
    pub required_tier: RiskTier,
    pub reason: String,
}

/// Evaluate a risk gate. Low-risk operations are allowed by default; medium
/// requires `{ authorized, reason }` and high additionally requires an actor.
pub fn evaluate_risk_gate(required: RiskTier, auth: Option<&RunAuthorization>) -> GateResult {
    if required == RiskTier::Low {
        // Legacy callers may omit authorization entirely. An explicitly
        // supplied but unauthorized decision must still deny the run.
        if let Some(auth) = auth {
            if !auth.authorized {
                return GateResult {
                    allowed: false,
                    required_tier: required,
                    reason: "authorization flag not set".into(),
                };
            }
        }
        return GateResult {
            allowed: true,
            required_tier: required,
            reason: "low risk: no extra authorization required".into(),
        };
    }
    let Some(auth) = auth else {
        return GateResult {
            allowed: false,
            required_tier: required,
            reason: format!("{required:?} risk requires explicit authorization"),
        };
    };
    if !auth.authorized {
        return GateResult {
            allowed: false,
            required_tier: required,
            reason: "authorization flag not set".into(),
        };
    }
    if auth.tier < required {
        return GateResult {
            allowed: false,
            required_tier: required,
            reason: format!(
                "authorization tier {} is below required {}",
                auth.tier.as_str(),
                required.as_str()
            ),
        };
    }
    if auth.reason.trim().is_empty() {
        return GateResult {
            allowed: false,
            required_tier: required,
            reason: "authorization reason is required".into(),
        };
    }
    if required == RiskTier::High && auth.actor.trim().is_empty() {
        return GateResult {
            allowed: false,
            required_tier: required,
            reason: "high-risk runs require an actor".into(),
        };
    }
    GateResult {
        allowed: true,
        required_tier: required,
        reason: "explicit authorization recorded".into(),
    }
}

/// Immutable audit record written for every guarded run attempt (allowed or
/// denied) so refusals are visible too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAuditRecord {
    pub run_id: Uuid,
    pub at: DateTime<Utc>,
    pub tool_id: String,
    pub profile: Option<String>,
    pub required_tier: RiskTier,
    pub authorization: Option<RunAuthorization>,
    pub allowed: bool,
    pub reason: String,
    pub project_id: Option<Uuid>,
    pub check_id: Option<String>,
    pub correlation_id: Option<String>,
}

/// Bounds applied to a run. CPU time is enforced through the effective
/// timeout; memory is recorded as a hint (cross-platform hard limits require
/// OS-specific sandboxes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_output_bytes: usize,
    pub max_cpu_seconds: Option<u64>,
    pub max_memory_mb: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: 200_000,
            max_cpu_seconds: None,
            max_memory_mb: None,
        }
    }
}

impl ResourceLimits {
    pub fn effective_timeout_ms(&self, requested_ms: u64) -> u64 {
        match self.max_cpu_seconds {
            Some(secs) => requested_ms.min(secs.saturating_mul(1000)),
            None => requested_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolRunPolicy {
    pub limits: ResourceLimits,
    pub env_allowlist: BTreeSet<String>,
}

impl Default for ToolRunPolicy {
    fn default() -> Self {
        Self {
            limits: ResourceLimits::default(),
            env_allowlist: default_env_allowlist(),
        }
    }
}

/// Truncate text without splitting a UTF-8 code point.
pub fn truncate_output(bytes: &[u8], max_bytes: usize) -> String {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if text.len() > max_bytes {
        let mut end = max_bytes.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n...[truncated]...");
    }
    text
}

/// Parsed semantic-ish version (`1`, `1.2`, `v1.2.3`, `6.2.6-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub pre: Option<String>,
}

impl ToolVersion {
    pub fn parse(input: &str) -> Option<Self> {
        let value = input.trim().trim_start_matches(['v', 'V']);
        let value = value.split_whitespace().next().unwrap_or("");
        let (core, pre) = match value.split_once('-') {
            Some((core, pre)) => (core, Some(pre.to_string())),
            None => (value, None),
        };
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next().map(|s| s.parse().ok()).unwrap_or(Some(0))?;
        let patch = parts.next().map(|s| s.parse().ok()).unwrap_or(Some(0))?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn to_string(&self) -> String {
        let base = format!("{}.{}.{}", self.major, self.minor, self.patch);
        match &self.pre {
            Some(pre) => format!("{base}-{pre}"),
            None => base,
        }
    }
}

/// Extract the first parseable version from `--version` output.
pub fn parse_version_output(output: &str) -> Option<ToolVersion> {
    output.lines().find_map(|line| {
        let tokens = line.split(|c: char| c.is_whitespace() || c == ':' || c == ',');
        tokens.filter_map(ToolVersion::parse).next()
    })
}

/// True when a tool's reported version differs from its manifest version.
pub fn version_drift(manifest: &ToolManifest, version_output: &str) -> Option<bool> {
    let expected = ToolVersion::parse(&manifest.version)?;
    let actual = parse_version_output(version_output)?;
    Some(
        actual.major != expected.major
            || actual.minor != expected.minor
            || actual.patch != expected.patch
            || actual.pre != expected.pre,
    )
}

/// Which bytes a manifest's SHA-256 applies to: the downloaded archive, or
/// the extracted executable. This distinction fixes zip-vs-raw validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumTarget {
    Archive,
    Executable,
}

impl ToolBundleSource {
    pub fn checksum_target(&self) -> ChecksumTarget {
        let is_zip = match self.format.as_deref() {
            Some(fmt) => fmt.eq_ignore_ascii_case("zip"),
            None => self
                .url
                .as_deref()
                .map(|u| u.to_ascii_lowercase().ends_with(".zip"))
                .unwrap_or(false),
        };
        if is_zip {
            ChecksumTarget::Archive
        } else {
            ChecksumTarget::Executable
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Verify bytes against a bundle hash, checking that the caller supplied the
/// bytes for the correct target (archive for zip bundles, executable otherwise).
pub fn verify_bundle_bytes(
    bundle: &ToolBundleSource,
    bytes: &[u8],
    target: ChecksumTarget,
) -> std::result::Result<(), ToolError> {
    let actual_target = bundle.checksum_target();
    if actual_target != target {
        return Err(ToolError::Validation(format!(
            "checksum target mismatch: manifest expects {actual_target:?}, got {target:?}"
        )));
    }
    if let Some(expected) = &bundle.sha256 {
        let actual = sha256_hex(bytes);
        if &actual != expected {
            return Err(ToolError::Validation(format!(
                "{actual_target:?} sha256 mismatch: expected {expected}, got {actual}"
            )));
        }
    }
    Ok(())
}

/// Result of a strict manifest schema/platform check (non-destructive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestValidation {
    pub valid: bool,
    pub platform_key: String,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
    pub selected_bundle: Option<ToolBundleSource>,
    pub parsed_version: Option<ToolVersion>,
}

/// Validate a manifest for a specific platform key (`windows-x86_64`, …).
/// `None` uses the current host platform.
pub fn validate_manifest(
    manifest: &ToolManifest,
    platform_key: Option<&str>,
) -> ManifestValidation {
    use crate::current_platform_key;

    let key = platform_key
        .map(str::to_string)
        .unwrap_or_else(current_platform_key);
    let os = key.split('-').next().unwrap_or("").to_ascii_lowercase();
    let mut issues = Vec::new();
    let mut warnings = Vec::new();

    if manifest.id.trim().is_empty() {
        issues.push("id is required".into());
    }
    if manifest.name.trim().is_empty() {
        issues.push("name is required".into());
    }
    if manifest.executable.trim().is_empty() {
        issues.push("executable is required".into());
    }

    let parsed_version = ToolVersion::parse(&manifest.version);
    if parsed_version.is_none() {
        if ["managed", "portable", "builtin", "system"]
            .contains(&manifest.version.trim().to_ascii_lowercase().as_str())
        {
            warnings.push(format!(
                "managed version label '{}' is not semver",
                manifest.version
            ));
        } else {
            issues.push(format!("unparseable version: '{}'", manifest.version));
        }
    }

    if manifest.supported_os.is_empty() {
        warnings.push("supported_os is empty; no platform gating".into());
    } else if !manifest
        .supported_os
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&os))
    {
        issues.push(format!("platform OS '{os}' is not in supported_os"));
    }

    let selected_bundle = manifest
        .platform_bundles
        .get(&key)
        .cloned()
        .or_else(|| Some(manifest.bundle.clone()));
    if let Some(bundle) = &selected_bundle {
        if let Some(fmt) = &bundle.format {
            if !fmt.eq_ignore_ascii_case("zip") && !fmt.eq_ignore_ascii_case("raw") {
                issues.push(format!("unsupported bundle format: {fmt}"));
            }
        }
        if let Some(sha) = &bundle.sha256 {
            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                issues.push("bundle sha256 must be 64 hex characters".into());
            }
        }
        if bundle.size_bytes == Some(0) {
            issues.push("bundle size_bytes must be positive when present".into());
        }
        if bundle.url.is_none() && manifest.kind == crate::ToolKind::PortableBundle {
            warnings.push("selected bundle has no download URL".into());
        }
    }

    let mut ids = BTreeSet::new();
    for (key, profile) in &manifest.profiles {
        if key.trim().is_empty() || profile.id.trim().is_empty() {
            issues.push("profile id required".into());
        }
        if !ids.insert(profile.id.clone()) {
            issues.push(format!("duplicate profile id: {}", profile.id));
        }
        if RiskTier::parse(&profile.risk_tier).is_none() {
            issues.push(format!(
                "invalid risk tier '{}' for profile {}",
                profile.risk_tier, profile.id
            ));
        }
        if profile.checklist_ids.is_empty() {
            warnings.push(format!("profile {} has no checklist mapping", profile.id));
        }
    }

    ManifestValidation {
        valid: issues.is_empty(),
        platform_key: key,
        issues,
        warnings,
        selected_bundle,
        parsed_version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("PATH".into(), "/usr/bin".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "sensitive".into()),
            ("GITHUB_TOKEN".into(), "sensitive".into()),
            ("FS_PROJECT_ID".into(), "p1".into()),
            ("RANDOM".into(), "drop".into()),
        ])
    }

    #[test]
    fn sanitized_env_drops_sensitive_and_unknown_keys() {
        let allowlist = default_env_allowlist();
        let clean = sanitize_env(&env(), &allowlist);
        assert_eq!(clean.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(clean.get("FS_PROJECT_ID").map(String::as_str), Some("p1"));
        assert!(!clean.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!clean.contains_key("GITHUB_TOKEN"));
        assert!(!clean.contains_key("RANDOM"));
    }

    #[test]
    fn allowlist_cannot_enable_sensitive_keys() {
        let mut allowlist = default_env_allowlist();
        allowlist.insert("MY_API_KEY".into());
        let clean = sanitize_env(
            &BTreeMap::from([("MY_API_KEY".into(), "x".into())]),
            &allowlist,
        );
        assert!(clean.is_empty());
    }

    #[test]
    fn risk_gate_requires_authorization_and_reason() {
        assert!(evaluate_risk_gate(RiskTier::Low, None).allowed);
        let low_denied = RunAuthorization::new(RiskTier::Low, false, "", "");
        assert!(!evaluate_risk_gate(RiskTier::Low, Some(&low_denied)).allowed);
        assert!(!evaluate_risk_gate(RiskTier::Medium, None).allowed);
        let weak = RunAuthorization::new(RiskTier::Medium, false, "", "");
        assert!(!evaluate_risk_gate(RiskTier::Medium, Some(&weak)).allowed);
        let medium = RunAuthorization::new(RiskTier::Medium, true, "scoped engagement", "alice");
        assert!(evaluate_risk_gate(RiskTier::Medium, Some(&medium)).allowed);
        assert!(!evaluate_risk_gate(RiskTier::High, Some(&medium)).allowed);
        let high = RunAuthorization::new(RiskTier::High, true, "approved red team", "alice");
        assert!(evaluate_risk_gate(RiskTier::High, Some(&high)).allowed);
        let no_actor = RunAuthorization::new(RiskTier::High, true, "approved", "");
        assert!(!evaluate_risk_gate(RiskTier::High, Some(&no_actor)).allowed);
    }

    #[test]
    fn resource_limits_cap_timeout_and_output() {
        let limits = ResourceLimits {
            max_output_bytes: 8,
            max_cpu_seconds: Some(2),
            max_memory_mb: Some(512),
        };
        assert_eq!(limits.effective_timeout_ms(10_000), 2000);
        assert!(truncate_output("héllo world".as_bytes(), 8).ends_with("[truncated]..."));
        assert!(
            truncate_output("héllo world".as_bytes(), 8).is_char_boundary(
                truncate_output("héllo world".as_bytes(), 8).len() - "[truncated]...".len() - 1
            )
        );
    }

    #[test]
    fn version_parsing_handles_common_output() {
        assert_eq!(
            ToolVersion::parse("v1.2.3"),
            Some(ToolVersion {
                major: 1,
                minor: 2,
                patch: 3,
                pre: None
            })
        );
        assert_eq!(ToolVersion::parse("1").unwrap().to_string(), "1.0.0");
        assert_eq!(
            ToolVersion::parse("6.2.6-1").unwrap().pre.as_deref(),
            Some("1")
        );
        assert!(ToolVersion::parse("not-a-version").is_none());
        assert_eq!(
            parse_version_output("Hashcat v6.2.6 (x64)\n")
                .unwrap()
                .to_string(),
            "6.2.6"
        );
    }

    #[test]
    fn checksum_target_distinguishes_zip_from_raw() {
        let zip = ToolBundleSource {
            format: Some("zip".into()),
            ..Default::default()
        };
        assert_eq!(zip.checksum_target(), ChecksumTarget::Archive);
        let inferred_zip = ToolBundleSource {
            url: Some("https://x/bundle.zip".into()),
            ..Default::default()
        };
        assert_eq!(inferred_zip.checksum_target(), ChecksumTarget::Archive);
        let raw = ToolBundleSource {
            url: Some("https://x/tool.exe".into()),
            ..Default::default()
        };
        assert_eq!(raw.checksum_target(), ChecksumTarget::Executable);
    }

    #[test]
    fn checksum_verification_uses_declared_target() {
        let zip_bytes = b"PK\x03\x04fake-archive";
        let exe_bytes = b"fake executable";
        let raw = ToolBundleSource {
            sha256: Some(sha256_hex(exe_bytes)),
            format: Some("raw".into()),
            ..Default::default()
        };
        let zip = ToolBundleSource {
            sha256: Some(sha256_hex(zip_bytes)),
            format: Some("zip".into()),
            ..Default::default()
        };
        assert!(verify_bundle_bytes(&zip, zip_bytes, ChecksumTarget::Archive).is_ok());
        // The classic bug: validating the extracted executable against the
        // archive hash must fail, and a wrong target declaration is rejected.
        assert!(verify_bundle_bytes(&zip, exe_bytes, ChecksumTarget::Executable).is_err());
        assert!(verify_bundle_bytes(&zip, zip_bytes, ChecksumTarget::Executable).is_err());
        assert!(verify_bundle_bytes(&raw, exe_bytes, ChecksumTarget::Executable).is_ok());
    }
}
