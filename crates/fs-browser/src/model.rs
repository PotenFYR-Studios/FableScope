//! Serde models for recorded browser flows and offline replay planning.
//!
//! Nothing in this module launches a browser. Steps are data describing an
//! operator-authored flow; replay is a planning/validation pass only.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

fn default_timeout_ms() -> u64 {
    10_000
}

/// A single recorded browser interaction. Values never contain live secrets:
/// sensitive inputs are references such as `${otp}` or `vault://profile/password`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserStep {
    Navigate {
        url: String,
    },
    Click {
        selector: String,
    },
    Fill {
        selector: String,
        value_ref: String,
    },
    WaitFor {
        selector: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    AssertUrl {
        pattern: String,
    },
    AssertText {
        selector: String,
        expected_ref: String,
    },
    Screenshot {
        name: String,
    },
    Upload {
        selector: String,
        artifact_ref: String,
    },
    Download {
        selector: String,
        artifact_ref: String,
    },
    ExtractCookies {
        profile_ref: String,
    },
    ExtractStorage {
        profile_ref: String,
    },
    OtpPrompt {
        prompt: String,
    },
    CaptchaPrompt {
        prompt: String,
    },
    ManualApproval {
        reason: String,
    },
    Abort {
        reason: String,
    },
}

impl BrowserStep {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Navigate { .. } => "navigate",
            Self::Click { .. } => "click",
            Self::Fill { .. } => "fill",
            Self::WaitFor { .. } => "wait_for",
            Self::AssertUrl { .. } => "assert_url",
            Self::AssertText { .. } => "assert_text",
            Self::Screenshot { .. } => "screenshot",
            Self::Upload { .. } => "upload",
            Self::Download { .. } => "download",
            Self::ExtractCookies { .. } => "extract_cookies",
            Self::ExtractStorage { .. } => "extract_storage",
            Self::OtpPrompt { .. } => "otp_prompt",
            Self::CaptchaPrompt { .. } => "captcha_prompt",
            Self::ManualApproval { .. } => "manual_approval",
            Self::Abort { .. } => "abort",
        }
    }

    /// The authority/URL a step wants to touch, if any. Used for scope checks.
    pub fn scope_candidate(&self) -> Option<&str> {
        match self {
            Self::Navigate { url } => Some(url),
            Self::AssertUrl { pattern }
                if pattern.contains("://") || pattern.contains('.') || pattern.contains(':') =>
            {
                Some(pattern)
            }
            _ => None,
        }
    }

    /// Steps that must pause for a human before any execution is even planned.
    pub fn human_gate(&self) -> Option<PauseKind> {
        match self {
            Self::OtpPrompt { .. } => Some(PauseKind::Otp),
            Self::CaptchaPrompt { .. } => Some(PauseKind::Captcha),
            Self::ManualApproval { .. }
            | Self::Upload { .. }
            | Self::Download { .. }
            | Self::ExtractCookies { .. }
            | Self::ExtractStorage { .. } => Some(PauseKind::Approval),
            _ => None,
        }
    }
}

/// Why replay must stop and ask the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseKind {
    Otp,
    Captcha,
    Approval,
    Secret,
}

impl PauseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Otp => "otp",
            Self::Captcha => "captcha",
            Self::Approval => "approval",
            Self::Secret => "secret",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseState {
    #[default]
    Pending,
    Resolved,
    Skipped,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseRequest {
    pub id: Uuid,
    pub flow_id: Uuid,
    pub step_index: usize,
    pub kind: PauseKind,
    pub prompt: String,
    pub state: PauseState,
    pub created_at: DateTime<Utc>,
}

impl PauseRequest {
    pub fn new(
        flow_id: Uuid,
        step_index: usize,
        kind: PauseKind,
        prompt: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            flow_id,
            step_index,
            kind,
            prompt: prompt.into(),
            state: PauseState::Pending,
            created_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VariableKind {
    /// Plain text that may be substituted into a step field.
    Literal,
    /// A pointer into an external secret store. Never resolved by fs-browser.
    SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowVariable {
    pub name: String,
    pub kind: VariableKind,
    /// Literal text, or a store reference (`vault://...`) for `SecretRef`.
    pub value: String,
}

impl FlowVariable {
    pub fn literal(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: VariableKind::Literal,
            value: value.into(),
        }
    }

    /// Records a reference only; the secret itself must never be stored here.
    pub fn secret_ref(name: impl Into<String>, store_key: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: VariableKind::SecretRef,
            value: store_key.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    pub store: String,
    pub key: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl SecretRef {
    pub fn new(store: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            store: store.into(),
            key: key.into(),
            label: None,
        }
    }

    pub fn uri(&self) -> String {
        format!("{}://{}", self.store, self.key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProfileRef {
    pub profile_id: String,
    pub store: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub secret_refs: Vec<SecretRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Screenshot,
    Download,
    CookieJar,
    StorageState,
    Log,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub id: Uuid,
    pub kind: ArtifactKind,
    pub path: Option<String>,
    pub sha256: Option<String>,
    /// Always true for session artifacts; redaction is applied before capture.
    pub redacted: bool,
    pub created_at: DateTime<Utc>,
}

impl ArtifactRef {
    pub fn new(kind: ArtifactKind, path: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind,
            path,
            sha256: None,
            redacted: true,
            created_at: Utc::now(),
        }
    }
}

/// An operator-authored, scope-bound flow. Safe to persist: contains only
/// references to credentials and artifacts, never their contents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordedFlow {
    pub id: Uuid,
    pub name: String,
    pub target_scope: fs_core::ScopePolicy,
    pub steps: Vec<BrowserStep>,
    pub variables: Vec<FlowVariable>,
    pub auth_profile: Option<AuthProfileRef>,
    pub artifacts: Vec<ArtifactRef>,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl RecordedFlow {
    pub fn new(
        name: impl Into<String>,
        target_scope: fs_core::ScopePolicy,
        created_by: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            target_scope,
            steps: Vec::new(),
            variables: Vec::new(),
            auth_profile: None,
            artifacts: Vec::new(),
            created_by: created_by.into(),
            created_at: now,
            updated_at: now,
        }
    }

    pub fn push_step(&mut self, step: BrowserStep) -> &mut Self {
        self.steps.push(step);
        self.updated_at = Utc::now();
        self
    }

    pub fn set_auth_profile(&mut self, profile: AuthProfileRef) -> &mut Self {
        self.auth_profile = Some(profile);
        self.updated_at = Utc::now();
        self
    }

    pub fn variable_map(&self) -> BTreeMap<String, FlowVariable> {
        self.variables
            .iter()
            .map(|v| (v.name.clone(), v.clone()))
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionKind {
    Url,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionOutcome {
    #[default]
    Pending,
    Passed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionRecord {
    pub step_index: usize,
    pub kind: AssertionKind,
    pub selector: Option<String>,
    pub expected: String,
    pub actual: Option<String>,
    pub outcome: AssertionOutcome,
}

/// A validated, variable-resolved, human-gated plan. Producing this does not
/// execute any step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayPlan {
    pub id: Uuid,
    pub flow_id: Uuid,
    pub flow_name: String,
    pub target_scope: fs_core::ScopePolicy,
    /// Resolved step fields keyed as `<step_index>.<field>`.
    pub resolved_values: BTreeMap<String, String>,
    /// Literal-only variable snapshot; secret references are excluded.
    pub variables: BTreeMap<String, String>,
    pub prompts: Vec<PauseRequest>,
    pub blocked_reasons: Vec<String>,
    pub assertions: Vec<AssertionRecord>,
    pub artifacts: Vec<ArtifactRef>,
    pub created_at: DateTime<Utc>,
}

impl ReplayPlan {
    pub fn is_executable(&self) -> bool {
        self.blocked_reasons.is_empty() && self.prompts.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayStatus {
    #[default]
    Planned,
    Blocked,
    Paused,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    PauseRequested,
    OtpSupplied,
    ApprovalGranted,
    Skipped,
    Aborted,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub flow_id: Uuid,
    pub pause_id: Option<Uuid>,
    pub action: AuditAction,
    pub actor: String,
    /// Already redacted; never contains credentials or raw OTP values.
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayResult {
    pub id: Uuid,
    pub plan_id: Uuid,
    pub flow_id: Uuid,
    /// Always zero: fs-browser has no driver and executes nothing.
    pub steps_executed: usize,
    pub assertions: Vec<AssertionRecord>,
    pub artifacts: Vec<ArtifactRef>,
    pub blocked_reasons: Vec<String>,
    pub prompts: Vec<PauseRequest>,
    pub events: Vec<AuditEvent>,
    pub status: ReplayStatus,
    pub finished_at: DateTime<Utc>,
}

/// Convenience for callers that only need the scope type from fs-core.
pub type FlowScope = fs_core::ScopePolicy;
