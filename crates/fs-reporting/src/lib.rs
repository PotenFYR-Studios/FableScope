//! FableScope reporting primitives: CVSS scoring, detailed finding records,
//! export formats, redaction and enterprise HTML reports.

mod cvss;
mod enterprise;
mod exports;
mod finding;
mod redaction;

pub use cvss::{
    CvssScore, CvssV4Builder, CvssV4Vector, calculate_cvss_v31, calculate_cvss_v40,
    severity_from_score,
};
pub use enterprise::{
    Appendix, AssetEntry, ComplianceMapping, DocumentRevision, EnterpriseReportContext,
    RetestEntry, RoadmapItem, render_enterprise_html, render_enterprise_html_with,
};
pub use exports::{
    EvidenceBundleItem, ExportOptions, build_evidence_bundle, render_report_csv,
    render_report_csv_with, render_report_docx, render_report_docx_with, render_report_html,
    render_report_html_with, render_report_json, render_report_json_with, render_report_jsonl,
    render_report_jsonl_with, render_report_markdown, render_report_markdown_with,
    render_report_pdf, render_report_pdf_with, render_report_sarif_like,
    render_report_sarif_like_with, render_report_xlsx, render_report_xlsx_with,
    verify_evidence_bundle,
};
pub use finding::{
    CodeBlock, ConfidenceLevel, EvidenceDetail, FindingConfidence, FindingDetail, FindingStatus,
    FindingTimeline, Owner, Poc, Remediation, SourceRecord,
};
pub use redaction::{is_sensitive_key, redact_secrets, redact_value};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ReportError>;

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("invalid input: {0}")]
    Invalid(String),
}

/// Severity breakdown counts for a set of findings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SeverityBreakdown {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityBreakdown {
    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }
}

/// Tally findings by severity string.
pub fn severity_breakdown(findings: &[serde_json::Value]) -> SeverityBreakdown {
    let mut b = SeverityBreakdown::default();
    for f in findings {
        match f.get("severity").and_then(|v| v.as_str()).unwrap_or("info") {
            "critical" => b.critical += 1,
            "high" => b.high += 1,
            "medium" => b.medium += 1,
            "low" => b.low += 1,
            _ => b.info += 1,
        }
    }
    b
}

/// Checklist coverage: fraction of items with a decided status (not
/// not_started / in_progress).
pub fn checklist_coverage(checklist: &[serde_json::Value]) -> (usize, usize, f32) {
    let total = checklist.len();
    let done = checklist
        .iter()
        .filter(|i| {
            !matches!(
                i.get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("not_started"),
                "not_started" | "in_progress"
            )
        })
        .count();
    let pct = if total == 0 {
        100.0
    } else {
        (done as f32 / total as f32) * 100.0
    };
    (done, total, pct)
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Timestamp helper used by report renderers.
pub fn generated_at() -> String {
    Utc::now().to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_breakdown_and_coverage() {
        let findings = vec![
            serde_json::json!({"severity": "critical"}),
            serde_json::json!({"severity": "high"}),
            serde_json::json!({"severity": "high"}),
        ];
        let b = severity_breakdown(&findings);
        assert_eq!(b.critical, 1);
        assert_eq!(b.high, 2);
        assert_eq!(b.total(), 3);
        let checklist = vec![
            serde_json::json!({"status": "pass"}),
            serde_json::json!({"status": "not_started"}),
        ];
        let (done, total, pct) = checklist_coverage(&checklist);
        assert_eq!((done, total), (1, 2));
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn html_escape_covers_angle_quotes_and_apostrophes() {
        assert_eq!(
            html_escape("<a href='x'>&"),
            "&lt;a href=&#39;x&#39;&gt;&amp;"
        );
    }
}
