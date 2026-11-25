//! Advisory-only helpers built on scoped agents.
//!
//! These helpers validate structured JSON before returning a suggestion. They
//! never execute tools, mutate projects, or confirm findings.

use crate::agents::{BackgroundTaskAgent, ContextPack, ModuleAgent, ProjectAgent, ScopedAgent};
use crate::provider::CompletionOutcome;
use crate::schema::{builtin_schema, validate_against};
use crate::{AiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Common provenance/advisory metadata for all suggestions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuggestionMeta {
    /// Always true: nothing returned by AI is applied automatically.
    pub advisory: bool,
    pub agent: String,
    pub scope: String,
    pub provider: String,
    pub model: String,
    pub audit_id: String,
}

/// JSON filter/group preset proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterSuggestion {
    pub filter: Value,
    pub rationale: String,
    pub confidence: f32,
    pub evidence_refs: Vec<String>,
    #[serde(flatten)]
    pub meta: SuggestionMeta,
}

/// Structured findings summary proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingsSummary {
    pub summary: String,
    pub key_points: Vec<String>,
    pub confidence: f32,
    pub evidence_refs: Vec<String>,
    #[serde(flatten)]
    pub meta: SuggestionMeta,
}

/// Report section draft proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportSectionDraft {
    pub title: String,
    pub body: String,
    pub confidence: f32,
    pub evidence_refs: Vec<String>,
    #[serde(flatten)]
    pub meta: SuggestionMeta,
}

fn meta(agent: &ScopedAgent, outcome: &CompletionOutcome) -> SuggestionMeta {
    SuggestionMeta {
        advisory: true,
        agent: agent.template().id.clone(),
        scope: agent.scope().key(),
        provider: outcome.response.provider.clone(),
        model: outcome.response.model.clone(),
        audit_id: outcome.audit_id.clone(),
    }
}

fn confidence(value: &Value) -> f32 {
    let raw = value
        .get("confidence")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    raw.clamp(0.0, 1.0) as f32
}

fn evidence_refs(value: &Value) -> Vec<String> {
    value
        .get("evidence_refs")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn string_field(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

async fn structured(
    agent: &ScopedAgent,
    task: &str,
    pack: &ContextPack,
    schema_id: &str,
) -> Result<(CompletionOutcome, Value)> {
    let schema = builtin_schema(schema_id)
        .ok_or_else(|| AiError::InvalidOutput(format!("unknown schema '{schema_id}'")))?;
    let outcome = agent.complete_with_schema(task, pack, schema_id).await?;
    let value = validate_against(&outcome.response.content, &schema)?;
    Ok((outcome, value))
}

/// Suggest a filter/group preset. The caller must preview before applying.
pub async fn suggest_filter(
    agent: &ScopedAgent,
    task: &str,
    pack: ContextPack,
) -> Result<FilterSuggestion> {
    let (outcome, value) = structured(agent, task, &pack, "filter_suggestion").await?;
    Ok(FilterSuggestion {
        filter: value
            .get("filter")
            .cloned()
            .unwrap_or_else(|| Value::Object(Default::default())),
        rationale: string_field(&value, "rationale"),
        confidence: confidence(&value),
        evidence_refs: evidence_refs(&value),
        meta: meta(agent, &outcome),
    })
}

/// Summarize findings with evidence citations and a confidence score.
pub async fn summarize_findings(
    agent: &ScopedAgent,
    task: &str,
    pack: ContextPack,
) -> Result<FindingsSummary> {
    let (outcome, value) = structured(agent, task, &pack, "findings_summary").await?;
    let key_points = value
        .get("key_points")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(FindingsSummary {
        summary: string_field(&value, "summary"),
        key_points,
        confidence: confidence(&value),
        evidence_refs: evidence_refs(&value),
        meta: meta(agent, &outcome),
    })
}

/// Draft a report section; always a suggestion requiring user review.
pub async fn draft_report_section(
    agent: &ScopedAgent,
    task: &str,
    pack: ContextPack,
) -> Result<ReportSectionDraft> {
    let (outcome, value) = structured(agent, task, &pack, "report_section_draft").await?;
    Ok(ReportSectionDraft {
        title: string_field(&value, "title"),
        body: string_field(&value, "body"),
        confidence: confidence(&value),
        evidence_refs: evidence_refs(&value),
        meta: meta(agent, &outcome),
    })
}

impl ProjectAgent {
    pub async fn suggest_filter(&self, task: &str, pack: ContextPack) -> Result<FilterSuggestion> {
        suggest_filter(self.core(), task, pack).await
    }

    pub async fn summarize_findings(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<FindingsSummary> {
        summarize_findings(self.core(), task, pack).await
    }

    pub async fn draft_report_section(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<ReportSectionDraft> {
        draft_report_section(self.core(), task, pack).await
    }
}

impl ModuleAgent {
    pub async fn suggest_filter(&self, task: &str, pack: ContextPack) -> Result<FilterSuggestion> {
        suggest_filter(self.core(), task, pack).await
    }

    pub async fn summarize_findings(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<FindingsSummary> {
        summarize_findings(self.core(), task, pack).await
    }

    pub async fn draft_report_section(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<ReportSectionDraft> {
        draft_report_section(self.core(), task, pack).await
    }
}

impl BackgroundTaskAgent {
    pub async fn suggest_filter(&self, task: &str, pack: ContextPack) -> Result<FilterSuggestion> {
        suggest_filter(self.core(), task, pack).await
    }

    pub async fn summarize_findings(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<FindingsSummary> {
        summarize_findings(self.core(), task, pack).await
    }

    pub async fn draft_report_section(
        &self,
        task: &str,
        pack: ContextPack,
    ) -> Result<ReportSectionDraft> {
        draft_report_section(self.core(), task, pack).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{ContextPackBuilder, ModuleKind};
    use crate::audit::AiAuditLog;
    use crate::provider::{
        EgressPolicy, LocalProvider, ProviderConfig, ProviderKind, ProviderRegistry, RoutingConfig,
    };
    use crate::redaction::RedactionPolicy;
    use crate::{AiProvider, AiRequest, AiResponse, AiRuntime};
    use async_trait::async_trait;
    use serde_json::json;

    fn runtime() -> AiRuntime {
        let config = ProviderConfig {
            id: "local".into(),
            kind: ProviderKind::LocalOpenAiCompatible,
            name: "offline-local".into(),
            endpoint: None,
            model: Some("deterministic".into()),
            enabled: true,
            local_only: true,
            api_key_env: None,
            api_version: None,
            headers: Default::default(),
        };
        let mut registry = ProviderRegistry::default();
        registry.insert("local", Box::new(LocalProvider::new(config)));
        AiRuntime::with_registry(
            registry,
            RoutingConfig {
                default_provider: Some("local".into()),
                ..RoutingConfig::default()
            },
            EgressPolicy::offline(),
            RedactionPolicy::default(),
            AiAuditLog::default(),
        )
    }

    struct BrokenProvider;

    #[async_trait]
    impl AiProvider for BrokenProvider {
        fn name(&self) -> &str {
            "broken"
        }

        async fn complete(&self, _req: &AiRequest) -> Result<AiResponse> {
            Ok(AiResponse {
                provider: "broken".into(),
                model: "x".into(),
                content: "definitely not JSON".into(),
                redacted: false,
            })
        }
    }

    #[tokio::test]
    async fn helpers_return_validated_advisory_suggestions() {
        let agent = ProjectAgent::new("p1", runtime());
        let pack = ContextPackBuilder::new(agent.core().scope().clone())
            .insert("findings_summary", json!(["f-1"]))
            .unwrap()
            .build();
        let filter = agent
            .suggest_filter("find high severity", pack.clone())
            .await
            .unwrap();
        assert!(filter.meta.advisory);
        assert!(filter.meta.scope.starts_with("project:p1"));
        assert!((0.0..=1.0).contains(&filter.confidence));
        assert!(!filter.evidence_refs.is_empty());
        assert!(!filter.meta.audit_id.is_empty());

        let summary = agent
            .summarize_findings("summarize", pack.clone())
            .await
            .unwrap();
        assert!(summary.meta.advisory);
        assert!(!summary.summary.is_empty());

        let draft = agent.draft_report_section("draft", pack).await.unwrap();
        assert!(draft.meta.advisory);
        assert!(!draft.title.is_empty());
    }

    #[tokio::test]
    async fn background_agent_draft_is_job_scoped_and_advisory() {
        let agent = BackgroundTaskAgent::new("p1", ModuleKind::Reporting, "job-42", runtime());
        let pack = ContextPackBuilder::new(agent.core().scope().clone())
            .insert("task_id", json!("job-42"))
            .unwrap()
            .insert("inputs", json!({"finding_id": "f-1"}))
            .unwrap()
            .build();
        let draft = agent
            .draft_report_section("write section", pack)
            .await
            .unwrap();
        assert!(draft.meta.scope.contains("job-42"));
        assert!(draft.meta.advisory);
    }

    #[tokio::test]
    async fn invalid_structured_output_is_rejected() {
        let mut registry = ProviderRegistry::default();
        registry.insert("broken", Box::new(BrokenProvider));
        let runtime = AiRuntime::with_registry(
            registry,
            RoutingConfig {
                default_provider: Some("broken".into()),
                ..RoutingConfig::default()
            },
            EgressPolicy::offline(),
            RedactionPolicy::default(),
            AiAuditLog::default(),
        );
        let agent = ModuleAgent::new("p1", ModuleKind::Recon, runtime);
        let pack = ContextPackBuilder::new(agent.core().scope().clone())
            .insert("findings", json!([]))
            .unwrap()
            .build();
        let err = agent
            .summarize_findings("summarize", pack)
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::InvalidOutput(_)));
    }
}
