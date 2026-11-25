//! FableScope AI runtime: scoped agents, deterministic local inference,
//! opt-in HTTP providers, redaction, budgets and audit records.
//!
//! The legacy surface (`AiProvider`, `provider_from_config`, `AiRequest`,
//! `AiResponse`) remains no-egress so desktop callers stay safe by default.

pub mod agents;
pub mod audit;
pub mod provider;
pub mod redaction;
pub mod schema;
pub mod suggestions;

pub use agents::{
    AgentKind, BackgroundTaskAgent, ContextPack, ContextPackBuilder, ModuleAgent, ModuleKind,
    ProjectAgent, PromptTemplate, Scope, ScopedAgent, builtin_template, default_allowed_fields,
};
pub use audit::{AiAuditLog, AiAuditRecord, AuditInput, AuditOutcome};
pub use provider::{
    AiRuntime, Budget, CompletionContext, CompletionOutcome, CostEstimate, DeniedProvider,
    EgressPolicy, HttpProvider, HttpTransport, LocalProvider, ProviderConfig, ProviderKind,
    ProviderRegistry, ProviderRequest, ProviderResponse, ReqwestTransport, Route, RouteRule,
    RoutingConfig, estimate_tokens,
};
pub use redaction::{REDACTION_POLICY_ID, RedactionPolicy, RedactionReport, RedactionResult};
pub use schema::{
    JsonSchemaSpec, JsonType, SchemaError, builtin_schema, extract_json, validate_against,
};
pub use suggestions::{
    FilterSuggestion, FindingsSummary, ReportSectionDraft, SuggestionMeta, draft_report_section,
    suggest_filter, summarize_findings,
};

use async_trait::async_trait;
use fs_config::{AiProviderProfile, WorkspaceConfig};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, AiError>;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("ai disabled")]
    Disabled,
    #[error("no provider configured")]
    NoProvider,
    #[error("provider error: {0}")]
    Provider(String),
    #[error("egress denied: {0}")]
    EgressDenied(String),
    #[error("context scope violation: {0}")]
    Scope(String),
    #[error("budget exceeded: {0}")]
    BudgetExceeded(String),
    #[error("invalid structured output: {0}")]
    InvalidOutput(String),
    #[error("config error: {0}")]
    Config(String),
}

/// Stable request shape used by desktop and agent callers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiRequest {
    pub agent: String,
    pub prompt: String,
    pub context: serde_json::Value,
}

impl AiRequest {
    pub fn new(agent: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
            prompt: prompt.into(),
            context: serde_json::Value::Object(Default::default()),
        }
    }
}

/// Stable response shape used by desktop and agent callers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiResponse {
    pub provider: String,
    pub model: String,
    pub content: String,
    pub redacted: bool,
}

impl AiResponse {
    /// Parse structured content if it contains a JSON object/array.
    pub fn json(&self) -> Result<serde_json::Value> {
        schema::extract_json(&self.content)
    }
}

#[async_trait]
pub trait AiProvider: Send + Sync {
    fn name(&self) -> &str;
    /// Provider family; defaults to a local adapter for compatibility.
    fn kind(&self) -> provider::ProviderKind {
        provider::ProviderKind::LocalOpenAiCompatible
    }
    /// True only for adapters capable of network egress.
    fn is_remote(&self) -> bool {
        false
    }
    async fn complete(&self, req: &AiRequest) -> Result<AiResponse>;
}

/// Provider returned when no configuration enables AI.
pub struct DisabledProvider;
#[async_trait]
impl AiProvider for DisabledProvider {
    fn name(&self) -> &str {
        "disabled"
    }
    async fn complete(&self, _req: &AiRequest) -> Result<AiResponse> {
        Err(AiError::Disabled)
    }
}

/// Deterministic no-egress provider retained for desktop compatibility.
pub struct DeterministicProvider {
    inner: LocalProvider,
    profile: AiProviderProfile,
}

impl DeterministicProvider {
    pub fn new(profile: AiProviderProfile) -> Self {
        Self {
            inner: LocalProvider::from_profile(&profile),
            profile,
        }
    }

    pub fn profile(&self) -> &AiProviderProfile {
        &self.profile
    }
}

#[async_trait]
impl AiProvider for DeterministicProvider {
    fn name(&self) -> &str {
        &self.profile.name
    }

    fn kind(&self) -> provider::ProviderKind {
        provider::ProviderKind::from_config(self.profile.kind.clone())
    }

    fn is_remote(&self) -> bool {
        false
    }

    async fn complete(&self, req: &AiRequest) -> Result<AiResponse> {
        self.inner.complete(req).await
    }
}

/// Legacy desktop entry point. Always local-only: it never constructs an HTTP
/// provider even if the workspace config contains remote profiles.
pub fn provider_from_config(cfg: &WorkspaceConfig) -> Box<dyn AiProvider> {
    if let Some(p) = cfg.ai_providers.iter().find(|p| p.enabled) {
        return Box::new(DeterministicProvider::new(p.clone()));
    }
    Box::new(DisabledProvider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_config::AiProviderKind;

    #[tokio::test]
    async fn disabled_by_default() {
        let cfg = WorkspaceConfig::default();
        let p = provider_from_config(&cfg);
        let err = p
            .complete(&AiRequest {
                agent: "project".into(),
                prompt: "x".into(),
                context: serde_json::json!({}),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Disabled));
        assert!(!p.is_remote());
    }

    #[tokio::test]
    async fn legacy_provider_is_deterministic_and_never_egresses() {
        let mut cfg = WorkspaceConfig::default();
        cfg.ai_providers.push(AiProviderProfile {
            id: "remote".into(),
            kind: AiProviderKind::OpenAiCompatible,
            name: "cloud".into(),
            endpoint: Some("https://api.example.com/v1".into()),
            model: Some("gpt-4o-mini".into()),
            enabled: true,
            local_only: false,
        });
        let provider = provider_from_config(&cfg);
        assert_eq!(provider.name(), "cloud");
        assert!(!provider.is_remote());
        let request = AiRequest::new("project", "repeatable prompt");
        let first = provider.complete(&request).await.unwrap();
        let second = provider.complete(&request).await.unwrap();
        assert_eq!(first.content, second.content);
        assert!(
            first
                .content
                .starts_with("[deterministic:OpenAiCompatible]")
        );
        assert!(first.redacted);
    }
}
