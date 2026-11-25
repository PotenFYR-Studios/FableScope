use crate::error::{IntegrationError, Result};
use crate::redaction::Redaction;
use crate::tracker::{cvss_from_finding, cwe_from_finding, owasp_from_finding};
use fs_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ImportFormat {
    Json,
    Csv,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ImportOptions {
    pub project_id: Uuid,
    pub redaction: Redaction,
}

impl ImportOptions {
    pub fn new(project_id: Uuid) -> Self {
        Self {
            project_id,
            redaction: Redaction::disabled(),
        }
    }
}

pub fn parse_severity(value: &str) -> Severity {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Normalizes external finding data into `fs_core::Finding` values.
pub fn import_findings(
    format: ImportFormat,
    raw: &str,
    options: &ImportOptions,
) -> Result<Vec<Finding>> {
    match format {
        ImportFormat::Json => import_json(raw, options),
        ImportFormat::Csv => import_csv(raw, options),
    }
}

fn import_json(raw: &str, options: &ImportOptions) -> Result<Vec<Finding>> {
    let value: Value = serde_json::from_str(raw)?;
    let items = match value {
        Value::Array(items) => items,
        Value::Object(mut map) => match map.remove("findings") {
            Some(Value::Array(items)) => items,
            _ => {
                return Err(IntegrationError::Invalid(
                    "JSON object needs a findings array".into(),
                ));
            }
        },
        _ => {
            return Err(IntegrationError::Invalid(
                "JSON findings must be an array".into(),
            ));
        }
    };

    items
        .into_iter()
        .enumerate()
        .map(|(index, item)| {
            let title = item.get("title").and_then(Value::as_str).ok_or_else(|| {
                IntegrationError::Invalid(format!("finding #{index} has no title"))
            })?;
            let severity = item
                .get("severity")
                .and_then(Value::as_str)
                .map(parse_severity)
                .unwrap_or(Severity::Info);
            let description = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let mut finding = Finding::new(
                options.project_id,
                options.redaction.redact(title),
                severity,
            )?;
            finding.description = options.redaction.redact(description);
            if let Some(evidence) = item.get("evidence") {
                finding.evidence = options
                    .redaction
                    .redact_value(evidence)
                    .as_object()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
            }
            Ok(finding)
        })
        .collect()
}

fn import_csv(raw: &str, options: &ImportOptions) -> Result<Vec<Finding>> {
    let mut lines = raw.lines().filter(|line| !line.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| IntegrationError::Invalid("empty CSV".into()))?;
    let columns: Vec<String> = split_csv_line(header)
        .into_iter()
        .map(|column| column.trim().to_ascii_lowercase())
        .collect();
    let title_index = column_index(&columns, "title")?
        .ok_or_else(|| IntegrationError::Invalid("CSV needs a title column".into()))?;
    let severity_index = column_index(&columns, "severity").unwrap_or(None);
    let description_index = column_index(&columns, "description").unwrap_or(None);

    let mut findings = Vec::new();
    for (line_number, line) in lines.enumerate() {
        let cells = split_csv_line(line);
        let title = cells
            .get(title_index)
            .map(|cell| cell.trim())
            .filter(|cell| !cell.is_empty())
            .ok_or_else(|| {
                IntegrationError::Invalid(format!("CSV line {} has no title", line_number + 2))
            })?;
        let severity = severity_index
            .and_then(|index| cells.get(index))
            .map(|cell| parse_severity(cell))
            .unwrap_or(Severity::Info);
        let description = description_index
            .and_then(|index| cells.get(index))
            .map(|cell| cell.trim())
            .unwrap_or_default();
        let mut finding = Finding::new(
            options.project_id,
            options.redaction.redact(title),
            severity,
        )?;
        finding.description = options.redaction.redact(description);
        findings.push(finding);
    }
    Ok(findings)
}

fn column_index(columns: &[String], name: &str) -> Result<Option<usize>> {
    Ok(columns.iter().position(|column| column == name))
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '"' => {
                if quoted && chars.peek() == Some(&'"') {
                    current.push('"');
                    chars.next();
                } else {
                    quoted = !quoted;
                }
            }
            ',' if !quoted => {
                cells.push(current.trim().to_string());
                current.clear();
            }
            _ => current.push(character),
        }
    }
    cells.push(current.trim().to_string());
    cells
}

/// Re-derives tracker metadata from imported evidence so exports remain stable.
pub fn enrichment_summary(finding: &Finding) -> Value {
    serde_json::json!({
        "cvss": cvss_from_finding(finding),
        "cwe": cwe_from_finding(finding),
        "owasp": owasp_from_finding(finding),
    })
}
