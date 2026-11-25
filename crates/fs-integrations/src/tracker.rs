use crate::error::{IntegrationError, Result};
use crate::redaction::Redaction;
use crate::webhook::sign_payload;
use fs_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TrackerKind {
    Jira,
    GitHub,
    GitLab,
    Slack,
}

impl TrackerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jira => "jira",
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Slack => "slack",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrackerConfig {
    pub kind: TrackerKind,
    pub base_url: String,
    /// Jira project key, GitHub/GitLab repository, or Slack channel.
    pub project_key: String,
    pub labels: Vec<String>,
    /// Supports `{{title}}`, `{{severity}}`, `{{description}}`, `{{cvss}}`,
    /// `{{cwe}}`, `{{owasp}}`, `{{finding_id}}` and `{{project_id}}`.
    pub template: Option<String>,
    pub redaction: Redaction,
    pub dry_run: bool,
}

impl TrackerConfig {
    pub fn new(kind: TrackerKind, base_url: impl Into<String>) -> Self {
        Self {
            kind,
            base_url: base_url.into(),
            project_key: String::new(),
            labels: Vec::new(),
            template: None,
            redaction: Redaction::default(),
            dry_run: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if !(self.base_url.starts_with("https://") || self.base_url.starts_with("http://")) {
            return Err(IntegrationError::Invalid(
                "tracker URL must be http(s)".into(),
            ));
        }
        if self.kind == TrackerKind::Jira && self.project_key.trim().is_empty() {
            return Err(IntegrationError::Invalid(
                "Jira requires a project key".into(),
            ));
        }
        Ok(())
    }

    pub fn endpoint(&self) -> String {
        let base = self.base_url.trim_end_matches('/');
        match self.kind {
            TrackerKind::Jira => format!("{base}/rest/api/2/issue"),
            TrackerKind::GitHub | TrackerKind::GitLab => format!("{base}/issues"),
            TrackerKind::Slack => format!("{base}/chat.postMessage"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrackerFields {
    pub title: String,
    pub description: String,
    pub severity: String,
    pub cvss: Option<f64>,
    pub cwe: Vec<String>,
    pub owasp: Vec<String>,
    pub finding_id: String,
    pub project_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrackerPayload {
    pub kind: TrackerKind,
    pub fields: TrackerFields,
    pub labels: Vec<String>,
    pub body: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrackerPreview {
    pub kind: TrackerKind,
    pub endpoint: String,
    pub method: String,
    pub payload: Value,
    pub dry_run: bool,
    pub redacted: bool,
}

fn value_as_string(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn collect_strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(collect_strings).collect(),
        Value::Object(map) => map.values().flat_map(collect_strings).collect(),
        _ => Vec::new(),
    }
}

fn evidence_strings(finding: &Finding, keys: &[&str]) -> Vec<String> {
    let mut values = Vec::new();
    for key in keys {
        if let Some(value) = finding.evidence.get(*key) {
            values.extend(collect_strings(value));
        }
    }
    values
}

pub fn cvss_from_finding(finding: &Finding) -> Option<f64> {
    for key in ["cvss", "cvss_score", "cvss_base_score"] {
        if let Some(value) = finding.evidence.get(key).and_then(Value::as_f64) {
            return Some(value);
        }
        if let Some(text) = finding.evidence.get(key).and_then(value_as_string) {
            if let Ok(score) = text.parse::<f64>() {
                return Some(score);
            }
        }
    }
    None
}

pub fn cwe_from_finding(finding: &Finding) -> Vec<String> {
    evidence_strings(finding, &["cwe", "cwe_id", "cwes"])
}

pub fn owasp_from_finding(finding: &Finding) -> Vec<String> {
    evidence_strings(finding, &["owasp", "owasp_refs", "owasp_id"])
}

fn severity_text(severity: &Severity) -> &'static str {
    match severity {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn render_template(template: &str, fields: &TrackerFields) -> String {
    let cvss = fields
        .cvss
        .map(|value| value.to_string())
        .unwrap_or_default();
    let replacements = [
        ("{{title}}", fields.title.as_str()),
        ("{{severity}}", fields.severity.as_str()),
        ("{{description}}", fields.description.as_str()),
        ("{{cvss}}", cvss.as_str()),
        ("{{cwe}}", &fields.cwe.join(", ")),
        ("{{owasp}}", &fields.owasp.join(", ")),
        ("{{finding_id}}", fields.finding_id.as_str()),
        ("{{project_id}}", fields.project_id.as_str()),
    ];
    let mut output = template.to_string();
    for (placeholder, value) in replacements {
        output = output.replace(placeholder, value);
    }
    output
}

fn default_template(fields: &TrackerFields) -> String {
    format!(
        "**{}**\n\nSeverity: {}\nCVSS: {}\nCWE: {}\nOWASP: {}\n\n{}\n\nFinding: {}\nProject: {}",
        fields.title,
        fields.severity,
        fields
            .cvss
            .map(|v| v.to_string())
            .unwrap_or_else(|| "n/a".into()),
        if fields.cwe.is_empty() {
            "n/a".into()
        } else {
            fields.cwe.join(", ")
        },
        if fields.owasp.is_empty() {
            "n/a".into()
        } else {
            fields.owasp.join(", ")
        },
        fields.description,
        fields.finding_id,
        fields.project_id,
    )
}

/// Maps a `Finding` into an adapter-specific JSON payload without any I/O.
pub fn map_finding(config: &TrackerConfig, finding: &Finding) -> Result<TrackerPayload> {
    config.validate()?;
    let redaction = &config.redaction;
    let severity = severity_text(&finding.severity).to_string();
    let fields = TrackerFields {
        title: redaction.redact(&finding.title),
        description: redaction.redact(&finding.description),
        severity: severity.clone(),
        cvss: cvss_from_finding(finding),
        cwe: cwe_from_finding(finding)
            .into_iter()
            .map(|value| redaction.redact(&value))
            .collect(),
        owasp: owasp_from_finding(finding)
            .into_iter()
            .map(|value| redaction.redact(&value))
            .collect(),
        finding_id: finding.id.to_string(),
        project_id: finding.project_id.to_string(),
    };
    let body = match &config.template {
        Some(template) => render_template(template, &fields),
        None => default_template(&fields),
    };
    let mut labels = config.labels.clone();
    labels.push(format!("severity:{severity}"));
    labels.extend(fields.cwe.iter().cloned());

    let value = match config.kind {
        TrackerKind::Jira => serde_json::json!({
            "fields": {
                "project": { "key": &config.project_key },
                "summary": &fields.title,
                "description": &body,
                "issuetype": { "name": "Bug" },
                "labels": &labels,
                "customfield_10001": &fields.severity,
                "customfield_10002": fields.cvss,
                "customfield_10003": &fields.cwe,
                "customfield_10004": &fields.owasp,
            }
        }),
        TrackerKind::GitHub => serde_json::json!({
            "title": &fields.title,
            "body": &body,
            "labels": &labels,
        }),
        TrackerKind::GitLab => serde_json::json!({
            "title": &fields.title,
            "description": &body,
            "labels": &labels,
        }),
        TrackerKind::Slack => serde_json::json!({
            "channel": if config.project_key.is_empty() { "#security" } else { &config.project_key },
            "text": format!("{}: {}", fields.severity, fields.title),
            "blocks": [{ "type": "section", "text": { "type": "mrkdwn", "text": &body } }],
            "labels": &labels,
        }),
    };

    Ok(TrackerPayload {
        kind: config.kind,
        fields,
        labels,
        body,
        value,
    })
}

/// Dry-run preview containing the exact request that would be sent.
pub fn preview_finding(config: &TrackerConfig, finding: &Finding) -> Result<TrackerPreview> {
    let payload = map_finding(config, finding)?;
    Ok(TrackerPreview {
        kind: config.kind,
        endpoint: config.endpoint(),
        method: "POST".into(),
        payload: payload.value,
        dry_run: config.dry_run,
        redacted: config.redaction.enabled,
    })
}

/// Optional signature for adapters that require request signing (e.g. Slack).
pub fn sign_request(config: &TrackerConfig, body: &str) -> String {
    sign_payload(&config.project_key, body)
}
