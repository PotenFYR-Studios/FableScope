//! Offline-first, gated replay planner. This module deliberately has no CDP or
//! browser driver: it resolves variables, checks scope, produces pause requests
//! and a result that records that zero steps were executed.

use crate::model::*;
use crate::redaction::{redact_json, scrub_string, url_for_evidence};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    /// Capability declaration: no driver, no execution (default).
    #[default]
    Offline,
    /// A plan can be produced and reviewed, but still no execution.
    Planned,
    /// External driver could be configured; fs-browser still plans only.
    Configured,
}

impl EngineStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Planned => "planned",
            Self::Configured => "configured",
        }
    }

    pub fn can_execute(self) -> bool {
        false
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReplayError {
    #[error("invalid flow: {0}")]
    InvalidFlow(String),
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    #[error("unresolved variable: {0}")]
    UnresolvedVariable(String),
    #[error("secret reference requires operator: {0}")]
    SecretReference(String),
    #[error("pause not found: {0}")]
    PauseNotFound(Uuid),
    #[error("pause is not pending: {0}")]
    PauseNotPending(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEngine {
    status: EngineStatus,
}

impl Default for ReplayEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayEngine {
    pub fn new() -> Self {
        Self {
            status: EngineStatus::Offline,
        }
    }

    pub fn planned() -> Self {
        Self {
            status: EngineStatus::Planned,
        }
    }

    /// Declares that an external driver may be configured. Execution is still
    /// not performed by this crate.
    pub fn configured() -> Self {
        Self {
            status: EngineStatus::Configured,
        }
    }

    /// Safe-mode workspaces keep the browser engine offline.
    pub fn from_workspace_config(config: &fs_config::WorkspaceConfig) -> Self {
        Self {
            status: if config.bug_bounty.safe_mode {
                EngineStatus::Offline
            } else {
                EngineStatus::Planned
            },
        }
    }

    pub fn status(&self) -> EngineStatus {
        self.status
    }

    /// Validate and resolve a flow into a plan. No side effects.
    pub fn plan(&self, flow: &RecordedFlow) -> Result<ReplayPlan, ReplayError> {
        if flow.steps.is_empty() {
            return Err(ReplayError::InvalidFlow("flow has no steps".into()));
        }

        let vars = flow.variable_map();
        let literals: BTreeMap<String, String> = vars
            .iter()
            .filter(|(_, v)| v.kind == VariableKind::Literal)
            .map(|(k, v)| (k.clone(), v.value.clone()))
            .collect();
        let mut resolved_values = BTreeMap::new();
        let mut prompts = Vec::new();
        let mut blocked_reasons = Vec::new();
        let mut assertions = Vec::new();

        for (index, step) in flow.steps.iter().enumerate() {
            let fields = step_fields(step);
            let mut step_values: BTreeMap<String, String> = BTreeMap::new();
            for (field, raw) in fields {
                match resolve_field(raw, &vars) {
                    FieldResolution::Value(value) => {
                        step_values.insert(field.to_string(), value);
                    }
                    FieldResolution::Missing(name) => {
                        blocked_reasons.push(format!("unresolved variable: {name}"));
                    }
                    FieldResolution::Secret(name) => {
                        prompts.push(PauseRequest::new(
                            flow.id,
                            index,
                            PauseKind::Secret,
                            format!("secret reference '${{{name}}}' requires operator input"),
                        ));
                    }
                }
            }

            let candidate = step
                .scope_candidate()
                .and_then(|_| step_values.get(scope_field_for(step).unwrap_or("")))
                .map(String::as_str)
                .or_else(|| step.scope_candidate());
            if let Some(candidate) = candidate {
                if let Err(err) = flow.target_scope.assert_allowed(candidate) {
                    blocked_reasons.push(format!(
                        "scope denied: {} ({err})",
                        url_for_evidence(candidate)
                    ));
                }
            }

            if let Some(kind) = step.human_gate() {
                let prompt = match step {
                    BrowserStep::OtpPrompt { prompt } | BrowserStep::CaptchaPrompt { prompt } => {
                        prompt.clone()
                    }
                    BrowserStep::ManualApproval { reason } => reason.clone(),
                    other => format!("human approval required for {} step", other.label()),
                };
                prompts.push(PauseRequest::new(flow.id, index, kind, prompt));
            }

            for (key, value) in step_values {
                resolved_values.insert(format!("{index}.{key}"), value);
            }

            match step {
                BrowserStep::AssertUrl { .. } => {
                    let expected = resolved_values
                        .get(&format!("{index}.pattern"))
                        .cloned()
                        .unwrap_or_default();
                    assertions.push(AssertionRecord {
                        step_index: index,
                        kind: AssertionKind::Url,
                        selector: None,
                        expected: scrub_string(&expected, &[]),
                        actual: None,
                        outcome: AssertionOutcome::Pending,
                    });
                }
                BrowserStep::AssertText { selector, .. } => {
                    let expected = resolved_values
                        .get(&format!("{index}.expected_ref"))
                        .cloned()
                        .unwrap_or_default();
                    assertions.push(AssertionRecord {
                        step_index: index,
                        kind: AssertionKind::Text,
                        selector: Some(selector.clone()),
                        expected: scrub_string(&expected, &[]),
                        actual: None,
                        outcome: AssertionOutcome::Pending,
                    });
                }
                _ => {}
            }
        }

        Ok(ReplayPlan {
            id: Uuid::new_v4(),
            flow_id: flow.id,
            flow_name: flow.name.clone(),
            target_scope: flow.target_scope.clone(),
            resolved_values,
            variables: literals,
            prompts,
            blocked_reasons,
            assertions,
            artifacts: flow.artifacts.clone(),
            created_at: Utc::now(),
        })
    }

    /// Produce an auditable result. Never executes a step, even when configured.
    pub fn replay(&self, plan: &ReplayPlan) -> ReplayResult {
        let mut blocked_reasons = plan.blocked_reasons.clone();
        if self.status == EngineStatus::Offline {
            blocked_reasons.push("engine offline: no browser driver".into());
        }

        let status = if !blocked_reasons.is_empty() {
            ReplayStatus::Blocked
        } else if !plan.prompts.is_empty() {
            ReplayStatus::Paused
        } else {
            ReplayStatus::Planned
        };

        ReplayResult {
            id: Uuid::new_v4(),
            plan_id: plan.id,
            flow_id: plan.flow_id,
            steps_executed: 0,
            assertions: plan.assertions.clone(),
            artifacts: plan.artifacts.clone(),
            blocked_reasons,
            prompts: plan.prompts.clone(),
            events: Vec::new(),
            status,
            finished_at: Utc::now(),
        }
    }
}

fn scope_field_for(step: &BrowserStep) -> Option<&'static str> {
    match step {
        BrowserStep::Navigate { .. } => Some("url"),
        BrowserStep::AssertUrl { .. } => Some("pattern"),
        _ => None,
    }
}

fn step_fields(step: &BrowserStep) -> Vec<(&'static str, &str)> {
    match step {
        BrowserStep::Navigate { url } => vec![("url", url)],
        BrowserStep::Fill { value_ref, .. } => vec![("value_ref", value_ref)],
        BrowserStep::AssertUrl { pattern } => vec![("pattern", pattern)],
        BrowserStep::AssertText { expected_ref, .. } => vec![("expected_ref", expected_ref)],
        BrowserStep::Upload { artifact_ref, .. } => vec![("artifact_ref", artifact_ref)],
        BrowserStep::Download { artifact_ref, .. } => vec![("artifact_ref", artifact_ref)],
        BrowserStep::ExtractCookies { profile_ref }
        | BrowserStep::ExtractStorage { profile_ref } => vec![("profile_ref", profile_ref)],
        _ => Vec::new(),
    }
}

enum FieldResolution {
    Value(String),
    Missing(String),
    Secret(String),
}

fn resolve_field(input: &str, vars: &BTreeMap<String, FlowVariable>) -> FieldResolution {
    if !input.contains("${") {
        return FieldResolution::Value(input.to_string());
    }
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return FieldResolution::Value(out);
        };
        let name = &after[..end];
        match vars.get(name) {
            Some(var) if var.kind == VariableKind::Literal => out.push_str(&var.value),
            Some(_) => return FieldResolution::Secret(name.to_string()),
            None => return FieldResolution::Missing(name.to_string()),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    FieldResolution::Value(out)
}

/// Render plan details as redacted JSON for logs/artifacts.
pub fn redacted_plan_json(plan: &ReplayPlan) -> String {
    redact_json(&serde_json::to_value(plan).unwrap_or_default(), &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> RecordedFlow {
        let mut flow = RecordedFlow::new(
            "login replay",
            fs_core::ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec!["admin.example.com".into()],
            },
            "tester",
        );
        flow.push_step(BrowserStep::Navigate {
            url: "https://app.example.com/login".into(),
        });
        flow
    }

    #[test]
    fn engine_status_is_capability_only() {
        assert_eq!(EngineStatus::default(), EngineStatus::Offline);
        assert_eq!(EngineStatus::Configured.as_str(), "configured");
        assert!(!EngineStatus::Configured.can_execute());
        assert_eq!(ReplayEngine::new().status(), EngineStatus::Offline);
    }

    #[test]
    fn plan_rejects_empty_flow() {
        let flow = RecordedFlow::new("empty", fs_core::ScopePolicy::default(), "tester");
        assert!(matches!(
            ReplayEngine::new().plan(&flow),
            Err(ReplayError::InvalidFlow(_))
        ));
    }

    #[test]
    fn plan_resolves_literal_variables() {
        let mut flow = flow();
        flow.variables
            .push(FlowVariable::literal("base", "app.example.com"));
        flow.push_step(BrowserStep::Fill {
            selector: "#username".into(),
            value_ref: "user-${base}".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        assert_eq!(
            plan.resolved_values.get("1.value_ref").map(String::as_str),
            Some("user-app.example.com")
        );
        assert_eq!(
            plan.variables.get("base").map(String::as_str),
            Some("app.example.com")
        );
    }

    #[test]
    fn plan_does_not_resolve_secret_variables() {
        let mut flow = flow();
        flow.variables
            .push(FlowVariable::secret_ref("otp", "vault://auth/otp"));
        flow.push_step(BrowserStep::Fill {
            selector: "#otp".into(),
            value_ref: "${otp}".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        assert!(plan.resolved_values.get("1.value_ref").is_none());
        assert_eq!(plan.prompts.len(), 1);
        assert_eq!(plan.prompts[0].kind, PauseKind::Secret);
        assert!(!redacted_plan_json(&plan).contains("vault://auth/otp"));
    }

    #[test]
    fn plan_blocks_out_of_scope_navigation() {
        let mut flow = flow();
        flow.push_step(BrowserStep::Navigate {
            url: "https://evil.example.org/pwn".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        assert!(
            plan.blocked_reasons
                .iter()
                .any(|r| r.contains("scope denied"))
        );
        assert!(!plan.is_executable());
    }

    #[test]
    fn plan_honors_deny_list() {
        let mut flow = flow();
        flow.push_step(BrowserStep::Navigate {
            url: "https://admin.example.com/".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        assert!(
            plan.blocked_reasons
                .iter()
                .any(|r| r.contains("scope denied"))
        );
    }

    #[test]
    fn plan_detects_all_interactive_prompts() {
        let mut flow = flow();
        flow.push_step(BrowserStep::OtpPrompt {
            prompt: "enter otp".into(),
        });
        flow.push_step(BrowserStep::CaptchaPrompt {
            prompt: "solve captcha".into(),
        });
        flow.push_step(BrowserStep::ManualApproval {
            reason: "confirm upload".into(),
        });
        flow.push_step(BrowserStep::ExtractCookies {
            profile_ref: "profile-1".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        let kinds: Vec<PauseKind> = plan.prompts.iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                PauseKind::Otp,
                PauseKind::Captcha,
                PauseKind::Approval,
                PauseKind::Approval
            ]
        );
        assert!(plan.prompts.iter().all(|p| p.state == PauseState::Pending));
    }

    #[test]
    fn plan_records_pending_assertions() {
        let mut flow = flow();
        flow.variables
            .push(FlowVariable::literal("expected", "Dashboard"));
        flow.push_step(BrowserStep::AssertText {
            selector: "h1".into(),
            expected_ref: "${expected}".into(),
        });
        flow.push_step(BrowserStep::AssertUrl {
            pattern: "https://app.example.com/home".into(),
        });
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        assert_eq!(plan.assertions.len(), 2);
        assert_eq!(plan.assertions[0].kind, AssertionKind::Text);
        assert_eq!(plan.assertions[0].expected, "Dashboard");
        assert_eq!(plan.assertions[0].outcome, AssertionOutcome::Pending);
    }

    #[test]
    fn offline_replay_executes_zero_steps() {
        let flow = flow();
        let plan = ReplayEngine::new().plan(&flow).unwrap();
        let result = ReplayEngine::new().replay(&plan);
        assert_eq!(result.steps_executed, 0);
        assert_eq!(result.status, ReplayStatus::Blocked);
        assert!(
            result
                .blocked_reasons
                .iter()
                .any(|r| r.contains("engine offline"))
        );
    }

    #[test]
    fn configured_replay_of_clean_plan_is_still_only_planned() {
        let flow = flow();
        let plan = ReplayEngine::configured().plan(&flow).unwrap();
        let result = ReplayEngine::configured().replay(&plan);
        assert_eq!(result.status, ReplayStatus::Planned);
        assert_eq!(result.steps_executed, 0);
    }

    #[test]
    fn replay_preserves_artifacts_and_pauses() {
        let mut flow = flow();
        flow.artifacts.push(ArtifactRef::new(
            ArtifactKind::Screenshot,
            Some("shot.png".into()),
        ));
        flow.push_step(BrowserStep::ManualApproval {
            reason: "check".into(),
        });
        let plan = ReplayEngine::planned().plan(&flow).unwrap();
        let result = ReplayEngine::planned().replay(&plan);
        assert_eq!(result.status, ReplayStatus::Paused);
        assert_eq!(result.prompts.len(), 1);
        assert_eq!(result.artifacts.len(), 1);
    }

    #[test]
    fn workspace_safe_mode_forces_offline() {
        let mut config = fs_config::WorkspaceConfig::default();
        assert_eq!(
            ReplayEngine::from_workspace_config(&config).status(),
            EngineStatus::Offline
        );
        config.bug_bounty.safe_mode = false;
        assert_eq!(
            ReplayEngine::from_workspace_config(&config).status(),
            EngineStatus::Planned
        );
    }
}
