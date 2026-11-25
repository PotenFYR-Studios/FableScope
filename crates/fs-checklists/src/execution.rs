//! Check-execution detail export (JSON / JSONL) for review and improvement.
//!
//! Exports are dependency-free with respect to storage: callers supply the
//! checklist items and execution metadata they want to serialize.

use crate::template_for_check;
use chrono::{DateTime, Utc};
use fs_core::{CheckStatus, ChecklistItem, OwaspRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

const REDACTED: &str = "[REDACTED]";
const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "cookie",
    "set-cookie",
    "session",
    "csrf",
    "private_key",
    "credential",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStepState {
    #[default]
    Ok,
    Skipped,
    Failed,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionStep {
    pub name: String,
    pub detail: String,
    pub state: ExecutionStepState,
    pub at: DateTime<Utc>,
}

impl ExecutionStep {
    pub fn new(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            detail: detail.into(),
            state: ExecutionStepState::Ok,
            at: Utc::now(),
        }
    }

    pub fn state(mut self, state: ExecutionStepState) -> Self {
        self.state = state;
        self
    }
}

/// Audit record describing how one checklist item was executed and validated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckExecutionDetail {
    pub project_id: Uuid,
    pub check_id: String,
    pub title: String,
    pub owasp: Vec<OwaspRef>,
    pub status: CheckStatus,
    pub test_method: String,
    pub tools: Vec<String>,
    pub adapters: Vec<String>,
    pub inputs: Vec<String>,
    pub config_profiles: Vec<String>,
    pub commands: Vec<String>,
    pub steps: Vec<ExecutionStep>,
    pub logs: Vec<String>,
    pub artifact_ids: Vec<String>,
    pub evidence_ids: Vec<Uuid>,
    pub validation_result: Option<String>,
    pub validation_evidence: Vec<String>,
    pub false_positive_reason: Option<String>,
    pub improvement_feedback: Option<String>,
    pub confidence: Option<f32>,
    pub finding_ids: Vec<Uuid>,
    pub reviewer: Option<String>,
    pub reason: Option<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: i64,
}

impl CheckExecutionDetail {
    pub fn new(project_id: Uuid, check_id: impl Into<String>, title: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            project_id,
            check_id: check_id.into(),
            title: title.into(),
            owasp: vec![],
            status: CheckStatus::NotStarted,
            test_method: "manual".into(),
            tools: vec![],
            adapters: vec![],
            inputs: vec![],
            config_profiles: vec![],
            commands: vec![],
            steps: vec![],
            logs: vec![],
            artifact_ids: vec![],
            evidence_ids: vec![],
            validation_result: None,
            validation_evidence: vec![],
            false_positive_reason: None,
            improvement_feedback: None,
            confidence: None,
            finding_ids: vec![],
            reviewer: None,
            reason: None,
            started_at: now,
            finished_at: now,
            duration_ms: 0,
        }
    }

    /// Seed an execution record from a persisted checklist item and its
    /// built-in template defaults.
    pub fn from_checklist_item(item: &ChecklistItem) -> Self {
        let template = template_for_check(&item.check_id);
        let tools = template
            .as_ref()
            .map(|t| t.default_tools.clone())
            .unwrap_or_default();
        let profiles = template
            .as_ref()
            .map(|t| t.default_profiles.clone())
            .unwrap_or_default();
        let test_method = if tools.is_empty() { "manual" } else { "tool" };
        Self {
            project_id: item.project_id,
            check_id: item.check_id.clone(),
            title: item.title.clone(),
            owasp: item.owasp.clone(),
            status: item.status.clone(),
            test_method: test_method.into(),
            tools,
            adapters: vec![],
            inputs: vec![],
            config_profiles: profiles,
            commands: vec![],
            steps: vec![],
            logs: item.notes.clone().into_iter().collect(),
            artifact_ids: vec![],
            evidence_ids: item.evidence.iter().map(|e| e.id).collect(),
            validation_result: None,
            validation_evidence: vec![],
            false_positive_reason: None,
            improvement_feedback: None,
            confidence: item.confidence,
            finding_ids: item.finding_id.into_iter().collect(),
            reviewer: None,
            reason: item.notes.clone(),
            started_at: item.updated_at,
            finished_at: item.updated_at,
            duration_ms: 0,
        }
    }

    pub fn test_method(mut self, method: impl Into<String>) -> Self {
        self.test_method = method.into();
        self
    }

    pub fn tool(mut self, tool: impl Into<String>) -> Self {
        self.tools.push(tool.into());
        self
    }

    pub fn adapter(mut self, adapter: impl Into<String>) -> Self {
        self.adapters.push(adapter.into());
        self
    }

    pub fn input(mut self, input: impl Into<String>) -> Self {
        self.inputs.push(input.into());
        self
    }

    pub fn config_profile(mut self, profile: impl Into<String>) -> Self {
        self.config_profiles.push(profile.into());
        self
    }

    pub fn command(mut self, command: impl Into<String>) -> Self {
        self.commands.push(command.into());
        self
    }

    pub fn step(mut self, step: ExecutionStep) -> Self {
        self.steps.push(step);
        self
    }

    pub fn log(mut self, line: impl Into<String>) -> Self {
        self.logs.push(line.into());
        self
    }

    pub fn artifact(mut self, artifact_id: impl Into<String>) -> Self {
        self.artifact_ids.push(artifact_id.into());
        self
    }

    pub fn evidence(mut self, evidence_id: Uuid) -> Self {
        self.evidence_ids.push(evidence_id);
        self
    }

    pub fn validation(mut self, result: impl Into<String>, evidence: impl Into<String>) -> Self {
        self.validation_result = Some(result.into());
        self.validation_evidence.push(evidence.into());
        self
    }

    pub fn false_positive_reason(mut self, reason: impl Into<String>) -> Self {
        self.false_positive_reason = Some(reason.into());
        self
    }

    pub fn improvement_feedback(mut self, feedback: impl Into<String>) -> Self {
        self.improvement_feedback = Some(feedback.into());
        self
    }

    pub fn confidence(mut self, confidence: f32) -> Self {
        self.confidence = Some(confidence.clamp(0.0, 1.0));
        self
    }

    pub fn reviewer(mut self, reviewer: impl Into<String>) -> Self {
        self.reviewer = Some(reviewer.into());
        self
    }

    pub fn reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    pub fn timing(mut self, started_at: DateTime<Utc>, finished_at: DateTime<Utc>) -> Self {
        self.started_at = started_at;
        self.finished_at = finished_at;
        self.duration_ms = (finished_at - started_at).num_milliseconds().max(0);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionExportOptions {
    /// Mask secret-like values in logs, commands and inputs (default: true).
    pub redact: bool,
    pub project: Option<String>,
    pub scope: Vec<String>,
}

impl Default for ExecutionExportOptions {
    fn default() -> Self {
        Self {
            redact: true,
            project: None,
            scope: vec![],
        }
    }
}

impl ExecutionExportOptions {
    pub fn project(mut self, project: impl Into<String>) -> Self {
        self.project = Some(project.into());
        self
    }

    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope.push(scope.into());
        self
    }
}

fn redact_first(input: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    for key in SENSITIVE_KEYS {
        let mut from = 0;
        while let Some(offset) = lower[from..].find(key) {
            let start = from + offset;
            let bytes = input.as_bytes();
            let mut cursor = start + key.len();
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() || (bytes[cursor] != b':' && bytes[cursor] != b'=') {
                from = start + key.len();
                continue;
            }
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() {
                return None;
            }
            if input[cursor..].starts_with(REDACTED) {
                from = start + key.len();
                continue;
            }
            let mut value_start = cursor;
            if input[cursor..].starts_with("Bearer ") {
                value_start = cursor + 7;
                if input[value_start..].starts_with(REDACTED) {
                    from = start + key.len();
                    continue;
                }
            }
            let mut end = value_start;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b',' | b';' | b'}' | b']' | b'&')
            {
                end += 1;
            }
            let mut out = String::with_capacity(input.len());
            out.push_str(&input[..value_start]);
            out.push_str(REDACTED);
            out.push_str(&input[end..]);
            return Some(out);
        }
    }
    None
}

fn redact_secrets(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..8 {
        match redact_first(&current) {
            Some(next) => current = next,
            None => break,
        }
    }
    current
}

fn prepare(
    details: &[CheckExecutionDetail],
    options: &ExecutionExportOptions,
) -> Vec<CheckExecutionDetail> {
    if !options.redact {
        return details.to_vec();
    }
    details
        .iter()
        .map(|d| {
            let mut out = d.clone();
            out.title = redact_secrets(&out.title);
            out.tools = out.tools.iter().map(|s| redact_secrets(s)).collect();
            out.adapters = out.adapters.iter().map(|s| redact_secrets(s)).collect();
            out.inputs = out.inputs.iter().map(|s| redact_secrets(s)).collect();
            out.config_profiles = out
                .config_profiles
                .iter()
                .map(|s| redact_secrets(s))
                .collect();
            out.commands = out.commands.iter().map(|s| redact_secrets(s)).collect();
            out.logs = out.logs.iter().map(|s| redact_secrets(s)).collect();
            out.artifact_ids = out.artifact_ids.iter().map(|s| redact_secrets(s)).collect();
            out.validation_result = out.validation_result.as_deref().map(redact_secrets);
            out.validation_evidence = out
                .validation_evidence
                .iter()
                .map(|s| redact_secrets(s))
                .collect();
            out.false_positive_reason = out.false_positive_reason.as_deref().map(redact_secrets);
            out.improvement_feedback = out.improvement_feedback.as_deref().map(redact_secrets);
            out.reason = out.reason.as_deref().map(redact_secrets);
            out.reviewer = out.reviewer.as_deref().map(redact_secrets);
            for step in &mut out.steps {
                step.name = redact_secrets(&step.name);
                step.detail = redact_secrets(&step.detail);
            }
            out
        })
        .collect()
}

fn document_sha256(details: &[CheckExecutionDetail]) -> String {
    let bytes = serde_json::to_vec(details).unwrap_or_default();
    hex::encode(Sha256::digest(bytes))
}

fn status_counts(details: &[CheckExecutionDetail]) -> serde_json::Value {
    let mut counts = serde_json::Map::new();
    for detail in details {
        let status_value = serde_json::to_value(&detail.status).unwrap_or_default();
        let status = status_value.as_str().unwrap_or("unknown").to_string();
        let entry = counts.entry(status).or_insert_with(|| serde_json::json!(0));
        if let Some(value) = entry.as_u64() {
            *entry = serde_json::json!(value + 1);
        }
    }
    serde_json::Value::Object(counts)
}

fn metadata(
    details: &[CheckExecutionDetail],
    options: &ExecutionExportOptions,
) -> serde_json::Value {
    let project = options.project.as_deref().map(|p| {
        if options.redact {
            redact_secrets(p)
        } else {
            p.to_string()
        }
    });
    let scope: Vec<String> = options
        .scope
        .iter()
        .map(|s| {
            if options.redact {
                redact_secrets(s)
            } else {
                s.clone()
            }
        })
        .collect();
    serde_json::json!({
        "schema_version": "1.0",
        "generated_at": Utc::now().to_rfc3339(),
        "document_sha256": document_sha256(details),
        "redacted": options.redact,
        "project": project,
        "scope": scope,
    })
}

/// Export check-execution details as a structured JSON document.
pub fn export_execution_json_with(
    details: &[CheckExecutionDetail],
    options: &ExecutionExportOptions,
) -> serde_json::Value {
    let details = prepare(details, options);
    let mut out = metadata(&details, options);
    if let serde_json::Value::Object(map) = &mut out {
        map.insert(
            "summary".into(),
            serde_json::json!({
                "execution_count": details.len(),
                "status_counts": status_counts(&details),
            }),
        );
        map.insert(
            "executions".into(),
            serde_json::Value::Array(
                details
                    .iter()
                    .map(|d| serde_json::to_value(d).unwrap_or_default())
                    .collect(),
            ),
        );
    }
    out
}

pub fn export_execution_json(details: &[CheckExecutionDetail]) -> serde_json::Value {
    export_execution_json_with(details, &ExecutionExportOptions::default())
}

/// Export one self-contained execution record per line for log/tooling ingestion.
pub fn export_execution_jsonl_with(
    details: &[CheckExecutionDetail],
    options: &ExecutionExportOptions,
) -> String {
    let details = prepare(details, options);
    let meta = metadata(&details, options);
    details
        .iter()
        .filter_map(|d| {
            let mut line = meta.clone();
            if let serde_json::Value::Object(map) = &mut line {
                map.insert(
                    "execution".into(),
                    serde_json::to_value(d).unwrap_or(serde_json::Value::Null),
                );
            }
            serde_json::to_string(&line).ok()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn export_execution_jsonl(details: &[CheckExecutionDetail]) -> String {
    export_execution_jsonl_with(details, &ExecutionExportOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{builtin_web_minimal, instantiate};

    fn detail() -> CheckExecutionDetail {
        let mut item = instantiate(&builtin_web_minimal(), Uuid::new_v4())[2].clone();
        item.status = CheckStatus::Fail;
        let mut execution = CheckExecutionDetail::from_checklist_item(&item)
            .command("curl -H 'Authorization: Bearer secret-token-123' https://example.com")
            .input("api_key=supersecret&q=test")
            .validation("deterministic replay", "response diff artifact")
            .improvement_feedback("add encoded-payload case");
        execution = execution.step(
            ExecutionStep::new("send payload", "token: abc123").state(ExecutionStepState::Ok),
        );
        execution
    }

    #[test]
    fn from_checklist_item_uses_template_defaults() {
        let execution = detail();
        assert_eq!(execution.check_id, "FS-WEB-003");
        assert_eq!(execution.test_method, "tool");
        assert!(execution.tools.iter().any(|t| t == "sqlmap"));
        assert!(execution.config_profiles.iter().any(|p| p == "detect-safe"));
        assert_eq!(execution.status, CheckStatus::Fail);
        assert_eq!(execution.owasp[0].id, "WSTG-INPV-05");
    }

    #[test]
    fn json_export_includes_hash_metadata_and_redacts() {
        let out = export_execution_json_with(
            &[detail()],
            &ExecutionExportOptions::default()
                .project("Acme")
                .scope("https://example.com"),
        );
        assert!(out["document_sha256"].as_str().unwrap().len() == 64);
        assert!(out["generated_at"].is_string());
        assert_eq!(out["scope"][0], "https://example.com");
        assert_eq!(out["summary"]["execution_count"], 1);
        let text = out.to_string();
        assert!(!text.contains("secret-token-123"));
        assert!(!text.contains("supersecret"));
        assert!(!text.contains("abc123"));
    }

    #[test]
    fn jsonl_has_one_line_per_detail_and_redacts() {
        let out = export_execution_jsonl(&[detail(), detail()]);
        assert_eq!(out.lines().count(), 2);
        assert!(!out.contains("secret-token-123"));
        assert!(export_execution_jsonl(&[]).is_empty());
    }

    #[test]
    fn unredacted_option_preserves_original_values() {
        let out = export_execution_json_with(
            &[detail()],
            &ExecutionExportOptions {
                redact: false,
                ..Default::default()
            },
        );
        assert!(out.to_string().contains("secret-token-123"));
    }
}
