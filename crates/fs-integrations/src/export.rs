use crate::error::Result;
use crate::redaction::Redaction;
use crate::tracker::{cvss_from_finding, cwe_from_finding, owasp_from_finding};
use chrono::{DateTime, Utc};
use fs_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SiemFormat {
    Jsonl,
    Cef,
}

fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 5,
        Severity::High => 7,
        Severity::Critical => 10,
    }
}

fn cef_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('=', "\\=")
}

/// SIEM-friendly export: one JSON object per line or CEF-like rows.
pub fn siem_export(format: SiemFormat, findings: &[Finding], redaction: &Redaction) -> String {
    match format {
        SiemFormat::Jsonl => findings
            .iter()
            .map(|finding| {
                serde_json::json!({
                    "event": {
                        "kind": "finding",
                        "created": finding.created_at.to_rfc3339(),
                        "id": finding.id,
                        "project_id": finding.project_id,
                        "title": redaction.redact(&finding.title),
                        "severity": finding.severity,
                        "description": redaction.redact(&finding.description),
                        "cvss": cvss_from_finding(finding),
                        "cwe": cwe_from_finding(finding),
                        "owasp": owasp_from_finding(finding),
                    }
                })
                .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n"),
        SiemFormat::Cef => findings
            .iter()
            .map(|finding| {
                let title = cef_escape(&redaction.redact(&finding.title));
                let description = cef_escape(&redaction.redact(&finding.description));
                let cwe = cef_escape(&cwe_from_finding(finding).join(", "));
                let owasp = cef_escape(&owasp_from_finding(finding).join(", "));
                let cvss = cvss_from_finding(finding)
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "n/a".into());
                format!(
                    "CEF:0|FableScope|FableScope|0.1|finding|{title}|{}| cs1={cwe} cs1Label=cwe cs2={owasp} cs2Label=owasp cs3={cvss} cs3Label=cvss msg={description} favid={} fsproject={}",
                    severity_rank(&finding.severity),
                    finding.id,
                    finding.project_id
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceFile {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub size: u64,
    pub captured_at: DateTime<Utc>,
}

impl EvidenceFile {
    pub fn from_bytes(path: impl Into<String>, kind: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            path: path.into(),
            kind: kind.into(),
            sha256: hex::encode(Sha256::digest(bytes)),
            size: bytes.len() as u64,
            captured_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceBundleManifest {
    pub version: u32,
    pub generated_at: DateTime<Utc>,
    pub project_id: Uuid,
    pub files: Vec<EvidenceFile>,
    pub finding_ids: Vec<Uuid>,
    pub aggregate_hash: String,
}

/// Builds a deterministic manifest: file hashes and finding IDs are sorted
/// before hashing so equivalent bundles produce the same aggregate hash.
pub fn build_manifest(
    project_id: Uuid,
    mut files: Vec<EvidenceFile>,
    mut finding_ids: Vec<Uuid>,
) -> EvidenceBundleManifest {
    files.sort_by(|left, right| left.path.cmp(&right.path));
    finding_ids.sort();
    let mut hasher = Sha256::new();
    hasher.update(b"fablescope-evidence-v1");
    for file in &files {
        hasher.update(file.sha256.as_bytes());
        hasher.update((file.size as u64).to_be_bytes());
    }
    for id in &finding_ids {
        hasher.update(id.as_bytes());
    }
    EvidenceBundleManifest {
        version: 1,
        generated_at: Utc::now(),
        project_id,
        files,
        finding_ids,
        aggregate_hash: hex::encode(hasher.finalize()),
    }
}

impl EvidenceBundleManifest {
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        Ok(serde_json::from_str(raw)?)
    }

    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|file| file.size).sum()
    }
}
