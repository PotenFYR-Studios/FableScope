//! Operator-controlled execution gates for adapters.
//!
//! Everything in this module is deliberately inert. Catalogs are offline
//! checksum records, approvals are explicit operator grants, and command
//! plans are descriptions only. No function here downloads bytes, spawns a
//! process, or mutates the host environment.
//!
//! The helpers are additive: existing `ToolManager::run` / `run_guarded`
//! behaviour is unchanged. Adapters that perform high-risk actions should call
//! [`ApprovalGate::authorize_and_consume`] before doing any work and honour a
//! denial.

use crate::safety::{ToolVersion, is_sensitive_env_key, sanitize_env};
use crate::{
    RiskTier, RunAuthorization, ToolError, default_env_allowlist, evaluate_risk_gate, sha256_hex,
    truncate_output,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Placeholder written in place of a redacted evidence value.
pub const REDACTED_VALUE: &str = "[REDACTED]";

const REDACTION_KEY_MARKERS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "AUTH",
    "PROXY",
    "COOKIE",
    "SESSION",
    "LICENSE_KEY",
];

const SECRET_VALUE_PREFIXES: &[&str] = &[
    "ghp_",
    "github_pat_",
    "sk-",
    "akia",
    "aiza",
    "xox",
    "bearer ",
    "-----begin",
];

// ---------------------------------------------------------------------------
// Vetted bundles / catalog
// ---------------------------------------------------------------------------

/// An offline, operator-vetted checksum record for one tool/platform/version.
///
/// There is deliberately no URL field: a vetted bundle describes bytes the
/// operator already has, it never claims a live download or performs one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VettedBundle {
    pub tool_id: String,
    #[serde(alias = "platform")]
    pub os: String,
    pub arch: String,
    pub version: String,
    /// Hex SHA-256 of the operator-pinned bytes (also available as
    /// [`VettedBundle::checksum`]).
    #[serde(alias = "checksum")]
    pub sha256: String,
    /// Human-readable record of where/when the digest was reviewed. Must be
    /// an offline statement; no fetch is implied.
    pub provenance: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

impl VettedBundle {
    pub fn new(
        tool_id: impl Into<String>,
        os: impl Into<String>,
        arch: impl Into<String>,
        version: impl Into<String>,
        sha256: impl Into<String>,
        provenance: impl Into<String>,
    ) -> Self {
        Self {
            tool_id: tool_id.into(),
            os: os.into(),
            arch: arch.into(),
            version: version.into(),
            sha256: sha256.into(),
            provenance: provenance.into(),
            size_bytes: None,
        }
    }

    /// Alias for the SHA-256 field, for callers that speak in terms of a
    /// generic checksum.
    pub fn checksum(&self) -> &str {
        &self.sha256
    }

    pub fn validation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        for (label, value) in [
            ("tool_id", self.tool_id.as_str()),
            ("os", self.os.as_str()),
            ("arch", self.arch.as_str()),
            ("version", self.version.as_str()),
            ("provenance", self.provenance.as_str()),
        ] {
            if value.trim().is_empty() {
                issues.push(format!("{label} is required"));
            }
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            issues.push("sha256 must be 64 hex characters".into());
        }
        if self.size_bytes == Some(0) {
            issues.push("size_bytes must be positive when present".into());
        }
        let version = self.version.trim().to_ascii_lowercase();
        if ToolVersion::parse(&self.version).is_none()
            && !["managed", "portable", "builtin", "system"].contains(&version.as_str())
        {
            issues.push(format!("unparseable version: '{}'", self.version));
        }
        for (label, value) in [("os", self.os.as_str()), ("arch", self.arch.as_str())] {
            if value.chars().any(char::is_whitespace) {
                issues.push(format!("{label} must not contain whitespace"));
            }
        }
        issues
    }

    pub fn validate(&self) -> std::result::Result<(), ToolError> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ToolError::Validation(format!(
                "invalid vetted bundle {}: {}",
                self.tool_id,
                issues.join("; ")
            )))
        }
    }

    /// `*` in `os` or `arch` is a wildcard. `None` version matches any.
    pub fn matches(&self, os: &str, arch: &str, version: Option<&str>) -> bool {
        let platform =
            |pattern: &str, actual: &str| pattern == "*" || pattern.eq_ignore_ascii_case(actual);
        platform(&self.os, os)
            && platform(&self.arch, arch)
            && version
                .map(|v| v.eq_ignore_ascii_case(&self.version))
                .unwrap_or(true)
    }

    /// Verify bytes the caller already holds. This is a pure comparison; it
    /// never retrieves the bytes from anywhere.
    pub fn verify_bytes(&self, bytes: &[u8]) -> std::result::Result<(), ToolError> {
        self.validate()?;
        if let Some(expected) = self.size_bytes {
            if bytes.len() as u64 != expected {
                return Err(ToolError::Validation(format!(
                    "vetted size mismatch for {} {}-{} {}: expected {expected} bytes, got {}",
                    self.tool_id,
                    self.os,
                    self.arch,
                    self.version,
                    bytes.len()
                )));
            }
        }
        let actual = sha256_hex(bytes);
        if actual.eq_ignore_ascii_case(&self.sha256) {
            Ok(())
        } else {
            Err(ToolError::Validation(format!(
                "vetted checksum mismatch for {} {}-{} {}: expected {}, got {actual}",
                self.tool_id, self.os, self.arch, self.version, self.sha256
            )))
        }
    }
}

/// An offline catalog of vetted bundles. `Default` / [`VettedCatalog::builtin`]
/// contain reference stanzas for already-known tools: their digests cover a
/// literal descriptor string, not a downloaded binary, so an operator must
/// re-pin real local bytes before using them for verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VettedCatalog {
    #[serde(default)]
    pub bundles: Vec<VettedBundle>,
}

impl Default for VettedCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl VettedCatalog {
    pub fn new(bundles: Vec<VettedBundle>) -> Self {
        Self { bundles }
    }

    pub fn empty() -> Self {
        Self {
            bundles: Vec::new(),
        }
    }

    /// Built-in offline reference stanzas. No URL, network client, or fetch is
    /// involved; the digest is of the descriptor literal below, which is why
    /// the provenance explicitly tells the operator to pin real bytes.
    pub fn builtin() -> Self {
        let stanza = |tool_id: &str, version: &str| {
            let descriptor = format!("FableScope offline vetted reference: {tool_id} {version}");
            let mut bundle = VettedBundle::new(
                tool_id,
                "*",
                "*",
                version,
                sha256_hex(descriptor.as_bytes()),
                format!(
                    "built-in offline reference stanza for {tool_id} {version}; digest covers the descriptor literal, not a binary; no download is performed; operator must pin the actual local digest"
                ),
            );
            bundle.size_bytes = None;
            bundle
        };
        Self {
            bundles: vec![
                stanza("hashcat", "6.2.6"),
                stanza("john", "1.9.0"),
                stanza("ffuf", "2.1.0"),
            ],
        }
    }

    pub fn validation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let mut seen = BTreeSet::new();
        for bundle in &self.bundles {
            for issue in bundle.validation_issues() {
                issues.push(format!(
                    "{} {}-{} {}: {issue}",
                    bundle.tool_id, bundle.os, bundle.arch, bundle.version
                ));
            }
            let key = (
                bundle.tool_id.to_ascii_lowercase(),
                bundle.os.to_ascii_lowercase(),
                bundle.arch.to_ascii_lowercase(),
                bundle.version.to_ascii_lowercase(),
            );
            if !seen.insert(key) {
                issues.push(format!(
                    "duplicate vetted entry: {} {}-{} {}",
                    bundle.tool_id, bundle.os, bundle.arch, bundle.version
                ));
            }
        }
        issues
    }

    pub fn validate(&self) -> std::result::Result<(), ToolError> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ToolError::Validation(format!(
                "invalid vetted catalog: {}",
                issues.join("; ")
            )))
        }
    }

    pub fn insert(&mut self, bundle: VettedBundle) -> std::result::Result<(), ToolError> {
        bundle.validate()?;
        let mut candidate = Self::new(self.bundles.clone());
        candidate.bundles.push(bundle);
        candidate.validate()?;
        self.bundles = candidate.bundles;
        Ok(())
    }

    pub fn select(
        &self,
        tool_id: &str,
        os: &str,
        arch: &str,
        version: Option<&str>,
    ) -> std::result::Result<&VettedBundle, ToolError> {
        self.bundles
            .iter()
            .find(|b| b.tool_id.eq_ignore_ascii_case(tool_id) && b.matches(os, arch, version))
            .ok_or_else(|| {
                ToolError::NotFound(format!(
                    "no vetted bundle for {tool_id} on {os}-{arch} (version {})",
                    version.unwrap_or("any")
                ))
            })
    }

    /// Select and verify caller-supplied bytes in one step.
    pub fn verify(
        &self,
        tool_id: &str,
        os: &str,
        arch: &str,
        version: Option<&str>,
        bytes: &[u8],
    ) -> std::result::Result<(), ToolError> {
        self.select(tool_id, os, arch, version)?.verify_bytes(bytes)
    }
}

// ---------------------------------------------------------------------------
// Operator approvals and the gate
// ---------------------------------------------------------------------------

/// Granularity of an operator approval. A project approval covers any job or
/// check inside that project; narrower scopes must match exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    Project(Uuid),
    Job {
        project_id: Uuid,
        job_id: String,
    },
    Check {
        project_id: Uuid,
        job_id: String,
        check_id: String,
    },
}

impl ApprovalScope {
    pub fn project_id(&self) -> Option<Uuid> {
        match self {
            Self::Project(id) => Some(*id),
            Self::Job { project_id, .. } | Self::Check { project_id, .. } => Some(*project_id),
        }
    }

    pub fn job_id(&self) -> Option<&str> {
        match self {
            Self::Job { job_id, .. } | Self::Check { job_id, .. } => Some(job_id),
            Self::Project(_) => None,
        }
    }

    pub fn check_id(&self) -> Option<&str> {
        match self {
            Self::Check { check_id, .. } => Some(check_id),
            _ => None,
        }
    }

    pub fn covers(&self, target: &ApprovalTarget) -> bool {
        self.covers_parts(
            target.project_id,
            target.job_id.as_deref(),
            target.check_id.as_deref(),
        )
    }

    pub fn covers_parts(
        &self,
        project_id: Option<Uuid>,
        job_id: Option<&str>,
        check_id: Option<&str>,
    ) -> bool {
        match self {
            Self::Project(id) => project_id == Some(*id),
            Self::Job {
                project_id: pid,
                job_id: job,
            } => project_id == Some(*pid) && job_id == Some(job.as_str()),
            Self::Check {
                project_id: pid,
                job_id: job,
                check_id: check,
            } => {
                project_id == Some(*pid)
                    && job_id == Some(job.as_str())
                    && check_id == Some(check.as_str())
            }
        }
    }
}

/// What a caller wants to do. All identifiers are optional so that a broad
/// project approval can be used before a job/check exists, but a narrow
/// approval will only match when the caller supplies the exact identifiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTarget {
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub tool_id: Option<String>,
}

impl ApprovalTarget {
    pub fn new(project_id: Uuid) -> Self {
        Self {
            project_id: Some(project_id),
            ..Default::default()
        }
    }

    pub fn with_job(mut self, job_id: impl Into<String>) -> Self {
        self.job_id = Some(job_id.into());
        self
    }

    pub fn with_check(mut self, check_id: impl Into<String>) -> Self {
        self.check_id = Some(check_id.into());
        self
    }

    pub fn with_tool(mut self, tool_id: impl Into<String>) -> Self {
        self.tool_id = Some(tool_id.into());
        self
    }
}

/// Generate a fresh opaque one-time token.
pub fn generate_approval_token() -> String {
    Uuid::new_v4().to_string()
}

/// A single operator grant. `risk_acknowledged`, `reason`, `operator` and a
/// future `expires_at` are mandatory; the token may be consumed exactly once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorApproval {
    pub id: Uuid,
    pub scope: ApprovalScope,
    pub risk_tier: RiskTier,
    pub risk_acknowledged: bool,
    pub reason: String,
    pub operator: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub one_time_token: String,
    #[serde(default)]
    pub consumed: bool,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub tool_id: Option<String>,
}

impl OperatorApproval {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scope: ApprovalScope,
        risk_tier: RiskTier,
        risk_acknowledged: bool,
        reason: impl Into<String>,
        operator: impl Into<String>,
        one_time_token: impl Into<String>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            scope,
            risk_tier,
            risk_acknowledged,
            reason: reason.into(),
            operator: operator.into(),
            issued_at: Utc::now(),
            expires_at,
            one_time_token: one_time_token.into(),
            consumed: false,
            revoked: false,
            tool_id: None,
        }
    }

    /// Restrict the grant to one adapter/tool. `None` (the default) is a
    /// wildcard.
    pub fn for_tool(mut self, tool_id: impl Into<String>) -> Self {
        self.tool_id = Some(tool_id.into());
        self
    }

    pub fn validation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if !self.risk_acknowledged {
            issues.push("risk acknowledgement is required".into());
        }
        if self.reason.trim().is_empty() {
            issues.push("approval reason is required".into());
        }
        if self.operator.trim().is_empty() {
            issues.push("operator is required".into());
        }
        if self.one_time_token.trim().is_empty() {
            issues.push("one-time token is required".into());
        }
        if self.expires_at <= self.issued_at {
            issues.push("expires_at must be after issued_at".into());
        }
        if self
            .tool_id
            .as_deref()
            .is_some_and(|id| id.trim().is_empty())
        {
            issues.push("tool_id must not be blank when present".into());
        }
        issues
    }

    pub fn validate(&self) -> std::result::Result<(), ToolError> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ToolError::Validation(format!(
                "invalid operator approval {}: {}",
                self.id,
                issues.join("; ")
            )))
        }
    }

    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now())
    }

    pub fn is_usable_at(&self, now: DateTime<Utc>) -> bool {
        self.validation_issues().is_empty()
            && !self.consumed
            && !self.revoked
            && !self.is_expired_at(now)
    }

    pub fn covers(&self, target: &ApprovalTarget) -> bool {
        self.scope.covers(target)
            && self
                .tool_id
                .as_deref()
                .is_none_or(|id| target.tool_id.as_deref() == Some(id))
    }

    /// Consume the token once. Subsequent calls (and gate-level consumption)
    /// fail even if the clock is still inside the validity window.
    pub fn consume(&mut self, now: DateTime<Utc>) -> std::result::Result<(), ToolError> {
        self.validate()?;
        if self.consumed {
            return Err(ToolError::Execution(
                "approval token already consumed".into(),
            ));
        }
        if self.revoked {
            return Err(ToolError::Execution("approval token was revoked".into()));
        }
        if self.is_expired_at(now) {
            return Err(ToolError::Execution("approval token expired".into()));
        }
        self.consumed = true;
        Ok(())
    }

    /// Revoke an unconsumed grant. Revocation is idempotent.
    pub fn revoke(&mut self) -> std::result::Result<(), ToolError> {
        if self.consumed {
            return Err(ToolError::Execution(
                "cannot revoke an already consumed approval".into(),
            ));
        }
        self.revoked = true;
        Ok(())
    }
}

/// Outcome of a gate decision. `allowed: false` is a normal, auditable result
/// rather than an error so callers can log the reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub allowed: bool,
    pub required_tier: RiskTier,
    pub authorization: Option<RunAuthorization>,
    pub approval_id: Option<Uuid>,
    pub reason: String,
}

impl ApprovalDecision {
    fn denied(
        required: RiskTier,
        auth: Option<&RunAuthorization>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            allowed: false,
            required_tier: required,
            authorization: auth.cloned(),
            approval_id: None,
            reason: reason.into(),
        }
    }

    fn allowed(
        required: RiskTier,
        auth: Option<&RunAuthorization>,
        approval_id: Option<Uuid>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            allowed: true,
            required_tier: required,
            authorization: auth.cloned(),
            approval_id,
            reason: reason.into(),
        }
    }
}

/// Collects operator approvals and enforces the rule that a high-risk adapter
/// action needs *both* an explicit `RunAuthorization` and a matching, live,
/// unconsumed operator approval.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalGate {
    #[serde(default)]
    approvals: Vec<OperatorApproval>,
}

impl ApprovalGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_approvals(
        approvals: Vec<OperatorApproval>,
    ) -> std::result::Result<Self, ToolError> {
        let mut gate = Self::new();
        for approval in approvals {
            gate.grant(approval)?;
        }
        Ok(gate)
    }

    pub fn approvals(&self) -> &[OperatorApproval] {
        &self.approvals
    }

    /// Add a validated grant. Duplicate ids or tokens are rejected.
    pub fn grant(&mut self, approval: OperatorApproval) -> std::result::Result<(), ToolError> {
        approval.validate()?;
        if self
            .approvals
            .iter()
            .any(|a| a.id == approval.id || a.one_time_token == approval.one_time_token)
        {
            return Err(ToolError::Validation(
                "duplicate approval id or one-time token".into(),
            ));
        }
        self.approvals.push(approval);
        Ok(())
    }

    pub fn find_by_token(&self, token: &str) -> Option<&OperatorApproval> {
        self.approvals.iter().find(|a| a.one_time_token == token)
    }

    /// Evaluate a high-risk action. Medium risk keeps the existing explicit
    /// authorization rule; low risk needs neither authorization nor approval.
    pub fn authorize(
        &self,
        required: RiskTier,
        auth: Option<&RunAuthorization>,
        target: &ApprovalTarget,
        now: DateTime<Utc>,
    ) -> ApprovalDecision {
        if required == RiskTier::Low {
            return ApprovalDecision::allowed(
                required,
                auth,
                None,
                "low risk: no approval required",
            );
        }

        let explicit = evaluate_risk_gate(required, auth);
        if !explicit.allowed {
            return ApprovalDecision::denied(
                required,
                auth,
                format!("explicit authorization required: {}", explicit.reason),
            );
        }

        if required != RiskTier::High {
            return ApprovalDecision::allowed(
                required,
                auth,
                None,
                "explicit authorization recorded",
            );
        }

        let matching = self.approvals.iter().find(|approval| {
            approval.risk_tier >= required && approval.is_usable_at(now) && approval.covers(target)
        });
        match matching {
            Some(approval) => ApprovalDecision::allowed(
                required,
                auth,
                Some(approval.id),
                "explicit authorization and operator approval recorded",
            ),
            None => ApprovalDecision::denied(
                required,
                auth,
                "high risk requires a matching, unexpired, unconsumed operator approval",
            ),
        }
    }

    /// Authorize and, for high-risk actions, consume the matched one-time
    /// token in the same call. This is the recommended entry point for
    /// adapters about to perform an intrusive action.
    pub fn authorize_and_consume(
        &mut self,
        required: RiskTier,
        auth: Option<&RunAuthorization>,
        target: &ApprovalTarget,
        now: DateTime<Utc>,
    ) -> ApprovalDecision {
        let decision = self.authorize(required, auth, target, now);
        if decision.allowed {
            if let Some(id) = decision.approval_id {
                if let Some(approval) = self.approvals.iter_mut().find(|a| a.id == id) {
                    if let Err(err) = approval.consume(now) {
                        return ApprovalDecision::denied(
                            required,
                            auth,
                            format!("approval could not be consumed: {err}"),
                        );
                    }
                }
            }
        }
        decision
    }

    /// Consume a token directly, without re-evaluating an action.
    pub fn consume(
        &mut self,
        token: &str,
        now: DateTime<Utc>,
    ) -> std::result::Result<(), ToolError> {
        let approval = self
            .approvals
            .iter_mut()
            .find(|a| a.one_time_token == token)
            .ok_or_else(|| ToolError::NotFound(format!("approval token {token} not found")))?;
        approval.consume(now)
    }

    pub fn revoke(&mut self, token: &str) -> std::result::Result<(), ToolError> {
        let approval = self
            .approvals
            .iter_mut()
            .find(|a| a.one_time_token == token)
            .ok_or_else(|| ToolError::NotFound(format!("approval token {token} not found")))?;
        approval.revoke()
    }
}

// ---------------------------------------------------------------------------
// Sandbox plans
// ---------------------------------------------------------------------------

/// A non-executing description of how an adapter command *would* be run.
/// Working directory isolation means `cwd` must live under `isolation_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    pub isolation_root: PathBuf,
    pub cwd: PathBuf,
    #[serde(default = "default_env_allowlist")]
    pub env_allowlist: BTreeSet<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub risk_tier: RiskTier,
}

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_max_output_bytes() -> usize {
    200_000
}

impl SandboxProfile {
    pub fn new(
        executable: impl Into<PathBuf>,
        isolation_root: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
    ) -> Self {
        Self {
            executable: executable.into(),
            args: Vec::new(),
            isolation_root: isolation_root.into(),
            cwd: cwd.into(),
            env_allowlist: default_env_allowlist(),
            timeout_ms: 10_000,
            max_output_bytes: 200_000,
            risk_tier: RiskTier::Low,
        }
    }

    pub fn with_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_env_allowlist<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.env_allowlist = keys.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_output_cap(mut self, max_output_bytes: usize) -> Self {
        self.max_output_bytes = max_output_bytes;
        self
    }

    pub fn with_risk_tier(mut self, risk_tier: RiskTier) -> Self {
        self.risk_tier = risk_tier;
        self
    }

    pub fn validation_issues(&self) -> Vec<String> {
        let mut issues = Vec::new();
        if self.executable.as_os_str().is_empty() {
            issues.push("executable is required".into());
        }
        if !self.isolation_root.is_absolute() {
            issues.push("isolation_root must be absolute".into());
        }
        if !path_is_within(&self.cwd, &self.isolation_root) {
            issues.push("cwd must stay inside isolation_root".into());
        }
        for key in &self.env_allowlist {
            if is_sensitive_env_key(key) {
                issues.push(format!("sensitive env key cannot be allowlisted: {key}"));
            }
        }
        if self.timeout_ms == 0 {
            issues.push("timeout_ms must be positive".into());
        }
        if self.max_output_bytes == 0 {
            issues.push("max_output_bytes must be positive".into());
        }
        issues
    }

    pub fn validate(&self) -> std::result::Result<(), ToolError> {
        let issues = self.validation_issues();
        if issues.is_empty() {
            Ok(())
        } else {
            Err(ToolError::Validation(format!(
                "invalid sandbox profile: {}",
                issues.join("; ")
            )))
        }
    }

    /// Describe the plan without running anything. The environment is filtered
    /// through the allowlist with the sensitive-key deny rule still winning.
    pub fn to_command_plan(&self) -> std::result::Result<CommandPlan, ToolError> {
        self.to_command_plan_with_env(&BTreeMap::new())
    }

    pub fn to_command_plan_with_env(
        &self,
        env: &BTreeMap<String, String>,
    ) -> std::result::Result<CommandPlan, ToolError> {
        self.validate()?;
        let sanitized = sanitize_env(env, &self.env_allowlist);
        let env_keys = sanitized.keys().cloned().collect();
        Ok(CommandPlan {
            executable: self.executable.clone(),
            args: self.args.clone(),
            env: sanitized,
            env_keys,
            cwd: self.cwd.clone(),
            isolation_root: self.isolation_root.clone(),
            timeout_ms: self.timeout_ms,
            max_output_bytes: self.max_output_bytes,
            risk_tier: self.risk_tier,
            description: format!(
                "plan-only: {} ({}) cwd={} timeout_ms={} max_output_bytes={}",
                self.executable.display(),
                self.args.join(" "),
                self.cwd.display(),
                self.timeout_ms,
                self.max_output_bytes
            ),
        })
    }

    pub fn enforce_output_cap(&self, bytes: &[u8]) -> String {
        truncate_output(bytes, self.max_output_bytes)
    }

    pub fn output_exceeds_cap(&self, bytes: &[u8]) -> bool {
        bytes.len() > self.max_output_bytes
    }
}

/// A purely descriptive command plan. It contains no process handle and no
/// execution method: converting a profile to a plan cannot launch a tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandPlan {
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub env_keys: BTreeSet<String>,
    pub cwd: PathBuf,
    pub isolation_root: PathBuf,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub risk_tier: RiskTier,
    pub description: String,
}

impl CommandPlan {
    /// Never exceed the profile's timeout, even if a caller asks for more.
    pub fn effective_timeout_ms(&self, requested_ms: u64) -> u64 {
        requested_ms.min(self.timeout_ms)
    }

    pub fn enforce_output_cap(&self, bytes: &[u8]) -> String {
        truncate_output(bytes, self.max_output_bytes)
    }

    pub fn output_exceeds_cap(&self, bytes: &[u8]) -> bool {
        bytes.len() > self.max_output_bytes
    }

    pub fn describe(&self) -> String {
        self.description.clone()
    }
}

/// Normalise `path` lexically (no filesystem access) and check that it is
/// `root` or one of its descendants. Comparison is case-insensitive on all
/// platforms so Windows drive-letter casing cannot escape the root.
fn path_is_within(path: &Path, root: &Path) -> bool {
    fn lexical(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for component in path.components() {
            match component {
                Component::CurDir => {}
                Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other.as_os_str()),
            }
        }
        out
    }

    let key = |p: &Path| {
        lexical(p)
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_ascii_lowercase()
    };
    let path = key(path);
    let root = key(root);
    if path.is_empty() || root.is_empty() {
        return false;
    }
    path == root || path.starts_with(&format!("{root}/"))
}

// ---------------------------------------------------------------------------
// Tool output -> evidence records
// ---------------------------------------------------------------------------

/// One normalised tool-output line. `content_hash` covers the original,
/// unredacted trimmed line so evidence can still be correlated with a raw log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub line_number: usize,
    pub key: String,
    pub value: String,
    pub redacted: bool,
    pub content_hash: String,
}

pub fn is_sensitive_output_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    REDACTION_KEY_MARKERS
        .iter()
        .any(|marker| upper.contains(marker))
}

/// Obvious credential shapes are redacted even when the key looks harmless.
pub fn looks_like_secret(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    SECRET_VALUE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Convert simple `key:value` / `key=value` lines into evidence records.
/// Blank lines, comments and lines without a separator are ignored. Secrets
/// are replaced with [`REDACTED_VALUE`] while the content hash retains a
/// stable fingerprint of the original line.
pub fn normalize_tool_output(input: &str) -> Vec<EvidenceRecord> {
    input
        .lines()
        .enumerate()
        .filter_map(|(index, raw)| {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                return None;
            }
            let separator = line.find([':', '='])?;
            let key = line[..separator].trim();
            let value = line[separator + 1..].trim();
            if key.is_empty()
                || key.len() > 128
                || key.chars().any(char::is_control)
                || value.is_empty()
            {
                return None;
            }
            let redacted = is_sensitive_output_key(key) || looks_like_secret(value);
            Some(EvidenceRecord {
                line_number: index + 1,
                key: key.to_string(),
                value: if redacted {
                    REDACTED_VALUE.to_string()
                } else {
                    value.to_string()
                },
                redacted,
                content_hash: sha256_hex(line.as_bytes()),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    fn valid_bundle() -> VettedBundle {
        let mut bundle = VettedBundle::new(
            "demo",
            "linux",
            "x86_64",
            "1.2.3",
            sha256_hex(b"trusted bytes"),
            "operator pinned local copy at review 2026-01-01; offline record",
        );
        bundle.size_bytes = Some(b"trusted bytes".len() as u64);
        bundle
    }

    fn approval_at(expires_at: DateTime<Utc>, token: &str) -> OperatorApproval {
        let mut approval = OperatorApproval::new(
            ApprovalScope::Project(Uuid::nil()),
            RiskTier::High,
            true,
            "approved intrusive check",
            "alice",
            token,
            expires_at,
        );
        approval.issued_at = Utc::now() - ChronoDuration::minutes(5);
        approval
    }

    fn future() -> DateTime<Utc> {
        Utc::now() + ChronoDuration::hours(1)
    }

    fn high_auth() -> RunAuthorization {
        RunAuthorization::new(RiskTier::High, true, "engagement FS-42", "alice")
    }

    fn target() -> ApprovalTarget {
        ApprovalTarget::new(Uuid::nil())
    }

    fn sandbox_root() -> PathBuf {
        std::env::temp_dir().join(format!("fs-tools-sandbox-{}", Uuid::new_v4()))
    }

    #[test]
    fn catalog_validation_accepts_valid_entries_and_rejects_bad_fields() {
        let bundle = valid_bundle();
        assert!(
            bundle.validation_issues().is_empty(),
            "{:?}",
            bundle.validation_issues()
        );
        let catalog = VettedCatalog::new(vec![bundle.clone()]);
        assert!(
            catalog.validate().is_ok(),
            "{:?}",
            catalog.validation_issues()
        );

        let mut bad_checksum = bundle.clone();
        bad_checksum.sha256 = "not-a-hash".into();
        assert!(
            bad_checksum
                .validation_issues()
                .iter()
                .any(|i| i.contains("64 hex"))
        );

        let mut no_provenance = bundle.clone();
        no_provenance.provenance = "  ".into();
        assert!(
            no_provenance
                .validation_issues()
                .iter()
                .any(|i| i.contains("provenance"))
        );

        let duplicate = VettedCatalog::new(vec![bundle.clone(), bundle]);
        assert!(
            duplicate
                .validation_issues()
                .iter()
                .any(|i| i.contains("duplicate"))
        );
    }

    #[test]
    fn tampered_checksum_and_size_are_rejected() {
        let bundle = valid_bundle();
        assert!(bundle.verify_bytes(b"trusted bytes").is_ok());
        // Same length so the checksum, not the optional size check, rejects it.
        let tampered = bundle.verify_bytes(b"trust3d bytes");
        assert!(tampered.is_err());
        assert!(
            tampered
                .unwrap_err()
                .to_string()
                .contains("checksum mismatch")
        );
        let wrong_size = bundle.verify_bytes(b"short");
        assert!(
            wrong_size
                .unwrap_err()
                .to_string()
                .contains("size mismatch")
        );

        let catalog = VettedCatalog::new(vec![bundle]);
        assert!(
            catalog
                .verify("demo", "linux", "x86_64", Some("1.2.3"), b"trusted bytes")
                .is_ok()
        );
        assert!(
            catalog
                .verify("demo", "linux", "x86_64", Some("1.2.3"), b"evil")
                .is_err()
        );
        assert!(
            catalog
                .verify("demo", "windows", "x86_64", Some("1.2.3"), b"trusted bytes")
                .is_err()
        );
    }

    #[test]
    fn builtin_catalog_is_offline_and_valid() {
        let catalog = VettedCatalog::builtin();
        assert!(
            catalog.validate().is_ok(),
            "{:?}",
            catalog.validation_issues()
        );
        assert_eq!(catalog.bundles.len(), 3);
        assert!(catalog.bundles.iter().all(|b| {
            b.provenance
                .to_ascii_lowercase()
                .contains("no download is performed")
        }));
        let stanza = catalog
            .select("hashcat", "windows", "x86_64", None)
            .unwrap();
        let descriptor = b"FableScope offline vetted reference: hashcat 6.2.6";
        assert!(stanza.verify_bytes(descriptor).is_ok());
        assert!(stanza.verify_bytes(b"random binary").is_err());
    }

    #[test]
    fn expired_approval_is_denied() {
        let mut gate = ApprovalGate::new();
        let expired = approval_at(Utc::now() - ChronoDuration::minutes(1), "expired-token");
        gate.grant(expired).unwrap();
        let decision = gate.authorize(RiskTier::High, Some(&high_auth()), &target(), Utc::now());
        assert!(!decision.allowed);
        assert!(decision.reason.contains("approval"));
        let consumed =
            gate.authorize_and_consume(RiskTier::High, Some(&high_auth()), &target(), Utc::now());
        assert!(!consumed.allowed);
        assert!(gate.find_by_token("expired-token").unwrap().is_expired());
    }

    #[test]
    fn missing_explicit_authorization_is_denied_even_with_approval() {
        let mut gate = ApprovalGate::new();
        gate.grant(approval_at(future(), "auth-token")).unwrap();
        let decision = gate.authorize(RiskTier::High, None, &target(), Utc::now());
        assert!(!decision.allowed);
        assert!(decision.reason.contains("explicit authorization"));

        let unauthorized = RunAuthorization::new(RiskTier::High, false, "none", "alice");
        let decision = gate.authorize(RiskTier::High, Some(&unauthorized), &target(), Utc::now());
        assert!(!decision.allowed);
        assert!(decision.reason.contains("explicit authorization"));
    }

    #[test]
    fn scope_and_risk_acknowledgement_are_enforced() {
        let mut gate = ApprovalGate::new();
        let mut unacknowledged = approval_at(future(), "no-risk-token");
        unacknowledged.risk_acknowledged = false;
        assert!(gate.grant(unacknowledged).is_err());

        let mut low_tier = approval_at(future(), "low-token");
        low_tier.risk_tier = RiskTier::Low;
        gate.grant(low_tier).unwrap();
        let decision = gate.authorize(RiskTier::High, Some(&high_auth()), &target(), Utc::now());
        assert!(!decision.allowed);

        let job_approval = OperatorApproval::new(
            ApprovalScope::Job {
                project_id: Uuid::nil(),
                job_id: "job-1".into(),
            },
            RiskTier::High,
            true,
            "job scope",
            "alice",
            "job-token",
            future(),
        );
        gate.grant(job_approval).unwrap();
        assert!(
            !gate
                .authorize(RiskTier::High, Some(&high_auth()), &target(), Utc::now())
                .allowed
        );
        assert!(
            gate.authorize(
                RiskTier::High,
                Some(&high_auth()),
                &target().with_job("job-1"),
                Utc::now()
            )
            .allowed
        );
    }

    #[test]
    fn one_time_token_consumed_once_and_revocable() {
        let mut gate = ApprovalGate::new();
        gate.grant(approval_at(future(), "one-shot")).unwrap();

        let first =
            gate.authorize_and_consume(RiskTier::High, Some(&high_auth()), &target(), Utc::now());
        assert!(first.allowed);
        assert_eq!(first.approval_id, Some(gate.approvals()[0].id));
        assert!(gate.approvals()[0].consumed);

        let second =
            gate.authorize_and_consume(RiskTier::High, Some(&high_auth()), &target(), Utc::now());
        assert!(!second.allowed);
        assert!(gate.consume("one-shot", Utc::now()).is_err());

        let mut revoked = approval_at(future(), "revoked-token");
        revoked.revoke().unwrap();
        assert!(revoked.consume(Utc::now()).is_err());
        assert!(revoked.revoke().is_ok());

        let mut direct = approval_at(future(), "direct-token");
        direct.consume(Utc::now()).unwrap();
        assert!(direct.consume(Utc::now()).is_err());
        assert!(direct.revoke().is_err());
    }

    #[test]
    fn medium_risk_needs_authorization_but_no_approval() {
        let gate = ApprovalGate::new();
        assert!(
            !gate
                .authorize(
                    RiskTier::Medium,
                    Some(&RunAuthorization::new(RiskTier::Low, true, "x", "alice")),
                    &target(),
                    Utc::now()
                )
                .allowed
        );
        assert!(
            gate.authorize(
                RiskTier::Medium,
                Some(&RunAuthorization::new(
                    RiskTier::Medium,
                    true,
                    "web test",
                    "alice"
                )),
                &target(),
                Utc::now()
            )
            .allowed
        );
        assert!(
            gate.authorize(RiskTier::Low, None, &target(), Utc::now())
                .allowed
        );
    }

    #[test]
    fn sandbox_plan_describes_only_and_enforces_cap() {
        let root = sandbox_root();
        let cwd = root.join("work");
        let profile = SandboxProfile::new("tool.exe", &root, &cwd)
            .with_args(["--scan", "target"])
            .with_env_allowlist(["PATH", "FS_PROJECT_ID"])
            .with_timeout_ms(250)
            .with_output_cap(8)
            .with_risk_tier(RiskTier::High);
        assert!(
            profile.validate().is_ok(),
            "{:?}",
            profile.validation_issues()
        );

        let env = BTreeMap::from([
            ("PATH".into(), "/usr/bin".into()),
            ("FS_PROJECT_ID".into(), "p1".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "leak".into()),
        ]);
        let plan = profile.to_command_plan_with_env(&env).unwrap();
        assert_eq!(plan.executable, PathBuf::from("tool.exe"));
        assert_eq!(plan.args, vec!["--scan", "target"]);
        assert_eq!(plan.cwd, cwd);
        assert_eq!(
            plan.env.get("FS_PROJECT_ID").map(String::as_str),
            Some("p1")
        );
        assert!(!plan.env.contains_key("AWS_SECRET_ACCESS_KEY"));
        assert!(!plan.env_keys.contains("AWS_SECRET_ACCESS_KEY"));
        assert_eq!(plan.max_output_bytes, 8);
        assert_eq!(plan.timeout_ms, 250);
        assert_eq!(plan.effective_timeout_ms(10_000), 250);
        assert!(plan.describe().starts_with("plan-only:"));

        let bytes = b"more than eight bytes";
        assert!(plan.output_exceeds_cap(bytes));
        let capped = plan.enforce_output_cap(bytes);
        assert!(capped.ends_with("[truncated]..."));
        assert_eq!(profile.enforce_output_cap(bytes), capped);
    }

    #[test]
    fn sandbox_profile_json_defaults_match_constructor() {
        let from_json: SandboxProfile = serde_json::from_str(
            r#"{"executable":"tool","isolation_root":"/tmp/fs","cwd":"/tmp/fs/job"}"#,
        )
        .unwrap();
        let from_ctor = SandboxProfile::new("tool", "/tmp/fs", "/tmp/fs/job");
        assert_eq!(from_json.timeout_ms, from_ctor.timeout_ms);
        assert_eq!(from_json.max_output_bytes, from_ctor.max_output_bytes);
        assert_eq!(from_json.env_allowlist, from_ctor.env_allowlist);
    }

    #[test]
    fn sandbox_requires_isolated_cwd_and_rejects_sensitive_allowlist() {
        let root = sandbox_root();
        let escaping = SandboxProfile::new("tool", &root, root.join("..").join("outside"));
        assert!(
            escaping
                .validation_issues()
                .iter()
                .any(|i| i.contains("isolation_root"))
        );
        assert!(escaping.to_command_plan().is_err());

        let sensitive = SandboxProfile::new("tool", &root, root.join("work"))
            .with_env_allowlist(["MY_API_KEY"]);
        assert!(
            sensitive
                .validation_issues()
                .iter()
                .any(|i| i.contains("sensitive"))
        );
        assert!(sensitive.to_command_plan().is_err());

        let zero_cap = SandboxProfile::new("tool", &root, root.join("work")).with_output_cap(0);
        assert!(zero_cap.to_command_plan().is_err());
        let zero_timeout = SandboxProfile::new("tool", &root, root.join("work")).with_timeout_ms(0);
        assert!(zero_timeout.to_command_plan().is_err());
    }

    #[test]
    fn normalization_redacts_secrets_and_hashes_lines() {
        let output = concat!(
            "# comment line\n",
            "user: alice\n",
            "password: hunter2\n",
            "API_KEY=abc123\n",
            "note: hello world\n",
            "token: ghp_abcdefghijklmnop\n",
            "plain noise without separator\n",
            "\n"
        );
        let records = normalize_tool_output(output);
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].key, "user");
        assert_eq!(records[0].value, "alice");
        assert!(!records[0].redacted);
        assert_eq!(records[0].line_number, 2);

        assert_eq!(records[1].key, "password");
        assert_eq!(records[1].value, REDACTED_VALUE);
        assert!(records[1].redacted);
        assert_eq!(records[2].key, "API_KEY");
        assert_eq!(records[2].value, REDACTED_VALUE);
        assert!(records[2].redacted);
        assert_eq!(records[3].value, "hello world");
        assert!(!records[3].redacted);
        assert_eq!(records[4].key, "token");
        assert!(records[4].redacted);

        for record in &records {
            assert_eq!(record.content_hash.len(), 64);
            assert!(record.content_hash.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        assert_eq!(records[1].content_hash, sha256_hex(b"password: hunter2"));
        assert!(is_sensitive_output_key("github_token"));
        assert!(!is_sensitive_output_key("hash"));
        assert!(looks_like_secret("Bearer abcdef"));
    }
}
