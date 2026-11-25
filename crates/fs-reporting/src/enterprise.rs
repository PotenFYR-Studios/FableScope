//! Expanded enterprise HTML report with the full README section set.

use crate::redaction::redact_value;
use crate::{checklist_coverage, html_escape, severity_breakdown};
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DocumentRevision {
    pub version: String,
    pub date: String,
    pub author: String,
    pub change: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetEntry {
    pub kind: String,
    pub value: String,
    pub owner: String,
    pub context: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoadmapItem {
    pub horizon: String,
    pub action: String,
    pub owner: String,
    pub effort: String,
    pub verification: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetestEntry {
    pub finding_id: String,
    pub status: String,
    pub evidence: String,
    pub residual_risk: String,
    pub notes: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ComplianceMapping {
    pub standard: String,
    pub control: String,
    pub coverage: String,
    pub gap: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Appendix {
    pub title: String,
    pub content: String,
}

/// Optional narrative/context data used by the enterprise template.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnterpriseReportContext {
    pub document_id: String,
    pub version: String,
    pub classification: String,
    pub assessment_type: String,
    pub authors: Vec<String>,
    pub reviewers: Vec<String>,
    pub approvers: Vec<String>,
    pub distribution: Vec<String>,
    pub revision_history: Vec<DocumentRevision>,
    pub scope_in: Vec<String>,
    pub scope_out: Vec<String>,
    pub authorization: String,
    pub constraints: Vec<String>,
    pub test_windows: Vec<String>,
    pub assumptions: Vec<String>,
    pub standards: Vec<String>,
    pub tools: Vec<String>,
    pub manual_coverage: String,
    pub ai_usage: String,
    pub assets: Vec<AssetEntry>,
    pub roadmap: Vec<RoadmapItem>,
    pub retest: Vec<RetestEntry>,
    pub compliance: Vec<ComplianceMapping>,
    pub appendices: Vec<Appendix>,
}

impl EnterpriseReportContext {
    pub fn document_id(mut self, value: impl Into<String>) -> Self {
        self.document_id = value.into();
        self
    }

    pub fn version(mut self, value: impl Into<String>) -> Self {
        self.version = value.into();
        self
    }

    pub fn classification(mut self, value: impl Into<String>) -> Self {
        self.classification = value.into();
        self
    }

    pub fn asset(mut self, asset: AssetEntry) -> Self {
        self.assets.push(asset);
        self
    }

    pub fn roadmap_item(mut self, item: RoadmapItem) -> Self {
        self.roadmap.push(item);
        self
    }

    pub fn retest(mut self, entry: RetestEntry) -> Self {
        self.retest.push(entry);
        self
    }

    pub fn compliance(mut self, mapping: ComplianceMapping) -> Self {
        self.compliance.push(mapping);
        self
    }

    pub fn appendix(mut self, appendix: Appendix) -> Self {
        self.appendices.push(appendix);
        self
    }
}

fn str_field(value: &serde_json::Value, key: &str, fallback: &str) -> String {
    value
        .get(key)
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => fallback.to_string(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| fallback.to_string())
}

fn array_field(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Object(obj) => obj
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("source")
                        .to_string(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn list_html(items: &[String], empty: &str) -> String {
    if items.is_empty() {
        return format!("<p class='meta'>{empty}</p>");
    }
    format!(
        "<ul>{}</ul>",
        items
            .iter()
            .map(|i| format!("<li>{}</li>", html_escape(i)))
            .collect::<String>()
    )
}

fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut out = String::from("<table><thead><tr>");
    for h in headers {
        out.push_str(&format!("<th>{}</th>", html_escape(h)));
    }
    out.push_str("</tr></thead><tbody>");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            out.push_str(&format!("<td>{}</td>", html_escape(cell)));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    out
}

fn detail_field(label: &str, value: &str) -> String {
    format!(
        "<p><strong>{}:</strong> {}</p>",
        html_escape(label),
        html_escape(value)
    )
}

fn detail_list(label: &str, items: &[String]) -> String {
    if items.is_empty() {
        String::new()
    } else {
        format!(
            "<p><strong>{}:</strong></p>{}",
            html_escape(label),
            list_html(items, "")
        )
    }
}

fn finding_section(finding: &serde_json::Value) -> (u8, String) {
    let severity = str_field(finding, "severity", "info");
    let rank = match severity.as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };
    let mut block = format!(
        "<section class='finding sev-{}'><h3>{} <span class='badge'>{}</span></h3>",
        html_escape(&severity),
        html_escape(&str_field(finding, "title", "Untitled")),
        html_escape(&severity),
    );
    block.push_str(&detail_field("ID", &str_field(finding, "id", "n/a")));
    block.push_str(&detail_field(
        "Category",
        &str_field(finding, "category", "n/a"),
    ));
    block.push_str(&detail_field(
        "Subcategory",
        &str_field(finding, "subcategory", "n/a"),
    ));
    let owasp = array_field(finding, "owasp_refs");
    let owasp = if owasp.is_empty() {
        array_field(finding, "owasp")
    } else {
        owasp
    };
    block.push_str(&detail_list("OWASP mapping", &owasp));
    block.push_str(&detail_list("CWE", &array_field(finding, "cwe")));
    block.push_str(&detail_list("CVE", &array_field(finding, "cve")));
    block.push_str(&detail_field(
        "CVE score/vector",
        &str_field(finding, "cve_vector", "N/A"),
    ));
    block.push_str(&detail_field(
        "CVSS v3.1",
        &str_field(finding, "cvss_v31", "N/A"),
    ));
    block.push_str(&detail_field(
        "CVSS v4.0",
        &str_field(finding, "cvss_v40", "N/A"),
    ));
    block.push_str(&detail_field(
        "Impact severity",
        &str_field(finding, "impact_severity", "N/A"),
    ));
    block.push_str(&detail_field(
        "Likelihood",
        &str_field(finding, "likelihood", "N/A"),
    ));
    block.push_str(&detail_field(
        "Risk score",
        &str_field(finding, "risk_score", "N/A"),
    ));
    block.push_str(&detail_field(
        "Confidence",
        &str_field(finding, "confidence", "candidate"),
    ));
    block.push_str(&detail_field(
        "Status",
        &str_field(finding, "status", "candidate"),
    ));
    block.push_str(&detail_list(
        "Affected assets",
        &array_field(finding, "affected_assets"),
    ));
    block.push_str(&detail_field(
        "Description",
        &str_field(finding, "description", ""),
    ));
    block.push_str(&detail_field("Impact", &str_field(finding, "impact", "")));
    block.push_str(&detail_field(
        "Root cause",
        &str_field(finding, "root_cause", "N/A"),
    ));
    block.push_str(&detail_list(
        "Reproduction steps",
        &array_field(finding, "reproduction_steps"),
    ));
    block.push_str(&detail_list("PoCs", &array_field(finding, "pocs")));
    block.push_str(&detail_list(
        "Code blocks",
        &array_field(finding, "code_blocks"),
    ));
    block.push_str(&detail_list("Evidence", &array_field(finding, "evidence")));
    block.push_str(&detail_field(
        "Remediation",
        &str_field(finding, "remediation", "N/A"),
    ));
    block.push_str(&detail_list(
        "References",
        &array_field(finding, "references"),
    ));
    block.push_str(&detail_list("Sources", &array_field(finding, "sources")));
    block.push_str(&detail_field(
        "Owner",
        &str_field(finding, "owner", "unassigned"),
    ));
    block.push_str(&detail_field(
        "Timeline",
        &str_field(finding, "timeline", "N/A"),
    ));
    block.push_str(&detail_list("Tags", &array_field(finding, "tags")));
    block.push_str("<details><summary>Raw evidence</summary><pre>");
    block.push_str(&html_escape(
        &serde_json::to_string_pretty(finding).unwrap_or_default(),
    ));
    block.push_str("</pre></details></section>");
    (rank, block)
}

/// Render the full enterprise HTML report with optional contextual sections.
pub fn render_enterprise_html_with(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    context: &EnterpriseReportContext,
) -> String {
    let findings: Vec<serde_json::Value> = findings.iter().map(redact_value).collect();
    let checklist: Vec<serde_json::Value> = checklist.iter().map(redact_value).collect();
    let context: EnterpriseReportContext = serde_json::from_value(redact_value(
        &serde_json::to_value(context).unwrap_or(serde_json::Value::Null),
    ))
    .unwrap_or_default();
    let project = redact_value(&serde_json::Value::String(project.to_string()))
        .as_str()
        .unwrap_or("project")
        .to_string();

    let b = severity_breakdown(&findings);
    let (done, total, pct) = checklist_coverage(&checklist);
    let generated = Utc::now().to_rfc3339();

    let mut details: Vec<(u8, String)> = findings.iter().map(finding_section).collect();
    details.sort_by_key(|(rank, _)| *rank);
    let detail_html = if details.is_empty() {
        "<p>No findings recorded.</p>".to_string()
    } else {
        details
            .into_iter()
            .map(|(_, html)| html)
            .collect::<String>()
    };

    let summary_rows: Vec<Vec<String>> = findings
        .iter()
        .map(|f| {
            vec![
                str_field(f, "id", "n/a"),
                str_field(f, "title", "Untitled"),
                str_field(f, "severity", "info"),
                str_field(f, "status", "candidate"),
                str_field(f, "cvss_v40", "N/A"),
                str_field(f, "affected_assets", "N/A"),
            ]
        })
        .collect();
    let summary_table = table(
        &[
            "ID",
            "Title",
            "Severity",
            "Status",
            "CVSS v4.0",
            "Affected assets",
        ],
        &summary_rows,
    );

    let status_counts = count_statuses(&checklist);
    let coverage_table = table(
        &["Status", "Count"],
        &status_counts
            .iter()
            .map(|(k, v)| vec![k.clone(), v.to_string()])
            .collect::<Vec<_>>(),
    );
    let asset_rows: Vec<Vec<String>> = context
        .assets
        .iter()
        .map(|a| {
            vec![
                a.kind.clone(),
                a.value.clone(),
                a.owner.clone(),
                a.context.clone(),
            ]
        })
        .collect();
    let standards_text = if context.standards.is_empty() {
        "OWASP WSTG/ASVS/API Top 10/MASTG".to_string()
    } else {
        context.standards.join(", ")
    };
    let tools_text = if context.tools.is_empty() {
        "FableScope native checks and scoped managed adapters".to_string()
    } else {
        context.tools.join(", ")
    };
    let ai_text = if context.ai_usage.is_empty() {
        "AI suggestions are advisory; no high-impact finding is confirmed without deterministic evidence or user approval.".to_string()
    } else {
        context.ai_usage.clone()
    };
    let authorization_text = if context.authorization.is_empty() {
        "Testing performed under explicit authorization.".to_string()
    } else {
        context.authorization.clone()
    };
    let document_rows = vec![
        vec!["Document ID".into(), context.document_id.clone()],
        vec!["Version".into(), context.version.clone()],
        vec!["Classification".into(), context.classification.clone()],
        vec!["Assessment type".into(), context.assessment_type.clone()],
        vec!["Authors".into(), context.authors.join(", ")],
        vec!["Reviewers".into(), context.reviewers.join(", ")],
        vec!["Approvers".into(), context.approvers.join(", ")],
        vec!["Distribution".into(), context.distribution.join(", ")],
    ];
    let revision_rows: Vec<Vec<String>> = context
        .revision_history
        .iter()
        .map(|r| {
            vec![
                r.version.clone(),
                r.date.clone(),
                r.author.clone(),
                r.change.clone(),
            ]
        })
        .collect();
    let roadmap_rows: Vec<Vec<String>> = context
        .roadmap
        .iter()
        .map(|r| {
            vec![
                r.horizon.clone(),
                r.action.clone(),
                r.owner.clone(),
                r.effort.clone(),
                r.verification.clone(),
            ]
        })
        .collect();
    let retest_rows: Vec<Vec<String>> = context
        .retest
        .iter()
        .map(|r| {
            vec![
                r.finding_id.clone(),
                r.status.clone(),
                r.evidence.clone(),
                r.residual_risk.clone(),
                r.notes.clone(),
            ]
        })
        .collect();
    let compliance_rows: Vec<Vec<String>> = context
        .compliance
        .iter()
        .map(|c| {
            vec![
                c.standard.clone(),
                c.control.clone(),
                c.coverage.clone(),
                c.gap.clone(),
            ]
        })
        .collect();
    let appendix_html = if context.appendices.is_empty() {
        "<p class='meta'>No appendices supplied.</p>".to_string()
    } else {
        context
            .appendices
            .iter()
            .map(|a| {
                format!(
                    "<section><h3>{}</h3><pre>{}</pre></section>",
                    html_escape(&a.title),
                    html_escape(&a.content)
                )
            })
            .collect::<String>()
    };

    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>FableScope Report - {proj}</title>\
        <style>body{{font-family:system-ui,Segoe UI,Arial;margin:0;color:#1a2233;background:#f5f7fb}}\
        header{{background:#0b1020;color:#fff;padding:28px 32px}}main{{padding:24px 32px;max-width:1100px;margin:0 auto}}\
        h1{{margin:0}}h2{{border-bottom:2px solid #dde3ef;padding-bottom:6px;margin-top:36px}}\
        .sub{{color:#9fb0d0}}.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}}\
        .kpi{{background:#fff;border:1px solid #dde3ef;border-radius:10px;padding:14px 18px;min-width:120px}}\
        .kpi b{{font-size:24px;display:block}}.bar{{height:10px;border-radius:5px;background:#e3e8f2;overflow:hidden}}\
        .bar>i{{display:block;height:100%;background:#4f8cff}}\
        .finding{{background:#fff;border:1px solid #dde3ef;border-left-width:5px;border-radius:8px;padding:14px 18px;margin:12px 0}}\
        .sev-critical{{border-left-color:#b00020}}.sev-high{{border-left-color:#e4572e}}.sev-medium{{border-left-color:#f3a712}}\
        .sev-low{{border-left-color:#3fa34d}}.sev-info{{border-left-color:#4f8cff}}\
        .badge{{font-size:12px;text-transform:uppercase;background:#eef2fb;padding:2px 8px;border-radius:10px;vertical-align:middle}}\
        .meta{{color:#64748b;font-size:13px}}table{{border-collapse:collapse;width:100%;background:#fff;margin:12px 0}}\
        td,th{{border:1px solid #dde3ef;padding:8px;text-align:left}}pre{{white-space:pre-wrap;background:#0c1428;color:#e7ecf5;padding:10px;border-radius:6px}}</style></head>\
        <body><header><h1>FableScope Security Assessment</h1><div class='sub'>{proj} - generated {gen}</div></header><main>\
        <h2>Document Control</h2>{doc_table}\
        <h3>Revision history</h3>{revisions}\
        <h2>Executive Summary</h2>\
        <p>Overall posture: {total_f} findings across {assets_n} inventoried assets. \
        Overall risk is driven by {crit} critical and {high} high severity issues. \
        Key recommendation: remediate critical/high findings first and retest before closure.</p>\
        <div class='cards'>\
        <div class='kpi'><b>{total_f}</b>Findings</div>\
        <div class='kpi sev-critical'><b>{crit}</b>Critical</div>\
        <div class='kpi sev-high'><b>{high}</b>High</div>\
        <div class='kpi sev-medium'><b>{med}</b>Medium</div>\
        <div class='kpi sev-low'><b>{low}</b>Low</div>\
        <div class='kpi'><b>{info}</b>Info</div></div>\
        <h2>Scope &amp; Rules of Engagement</h2>\
        <p><strong>Authorization:</strong> {auth}</p>\
        <p><strong>In scope:</strong></p>{scope_in}\
        <p><strong>Out of scope:</strong></p>{scope_out}\
        <p><strong>Constraints:</strong></p>{constraints}\
        <p><strong>Test windows:</strong></p>{windows}\
        <p><strong>Assumptions:</strong></p>{assumptions}\
        <h2>Methodology</h2>\
        <p>Standards: {standards}</p><p>Tools: {tools}</p>\
        <p>Manual/automated coverage: {manual}</p><p>AI usage: {ai}</p>\
        <h2>Asset Inventory</h2>{assets}\
        <h2>Checklist Coverage</h2>\
        <p>{done} / {ctotal} checks reviewed ({pct:.0}%)</p>\
        <div class='bar'><i style='width:{pct:.0}%'></i></div>{coverage_table}\
        <h2>Findings Summary</h2>{summary_table}\
        <h2>Detailed Findings</h2>{details}\
        <h2>Risk &amp; Prioritization</h2>\
        <p>Priority combines CVSS base scores with impact severity, confidence and asset criticality. \
        Findings with deterministic validation and higher business impact are ranked first.</p>\
        <h2>Remediation Roadmap</h2>{roadmap}\
        <h2>Retest Results</h2>{retest}\
        <h2>Compliance Mapping</h2>{compliance}\
        <h2>Appendices</h2>{appendices}\
        </main></body></html>",
        proj = html_escape(&project), gen = html_escape(&generated),
        doc_table = table(&["Field", "Value"], &document_rows),
        revisions = if revision_rows.is_empty() { "<p class='meta'>No revision history supplied.</p>".into() } else { table(&["Version", "Date", "Author", "Change"], &revision_rows) },
        total_f = b.total(), crit = b.critical, high = b.high, med = b.medium, low = b.low, info = b.info,
        assets_n = context.assets.len(),
        auth = html_escape(&authorization_text),
        scope_in = list_html(&context.scope_in, "No in-scope assets supplied."),
        scope_out = list_html(&context.scope_out, "No out-of-scope assets supplied."),
        constraints = list_html(&context.constraints, "No constraints supplied."),
        windows = list_html(&context.test_windows, "No test windows supplied."),
        assumptions = list_html(&context.assumptions, "No assumptions supplied."),
        standards = html_escape(&standards_text),
        tools = html_escape(&tools_text),
        manual = html_escape(&context.manual_coverage),
        ai = html_escape(&ai_text),
        assets = if asset_rows.is_empty() { "<p class='meta'>No asset inventory supplied.</p>".into() } else { table(&["Kind", "Value", "Owner", "Context"], &asset_rows) },
        done = done, ctotal = total, pct = pct, coverage_table = coverage_table,
        summary_table = summary_table, details = detail_html,
        roadmap = if roadmap_rows.is_empty() { "<p class='meta'>No roadmap items supplied.</p>".into() } else { table(&["Horizon", "Action", "Owner", "Effort", "Verification"], &roadmap_rows) },
        retest = if retest_rows.is_empty() { "<p class='meta'>No retest results supplied.</p>".into() } else { table(&["Finding", "Status", "Evidence", "Residual risk", "Notes"], &retest_rows) },
        compliance = if compliance_rows.is_empty() { "<p class='meta'>No compliance mappings supplied.</p>".into() } else { table(&["Standard", "Control", "Coverage", "Gap"], &compliance_rows) },
        appendices = appendix_html,
    )
}

fn count_statuses(checklist: &[serde_json::Value]) -> Vec<(String, usize)> {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for item in checklist {
        *counts
            .entry(
                item.get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("not_started")
                    .to_string(),
            )
            .or_insert(0) += 1;
    }
    counts.into_iter().collect()
}

/// Render the enterprise report with default context.
pub fn render_enterprise_html(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> String {
    render_enterprise_html_with(
        project,
        findings,
        checklist,
        &EnterpriseReportContext::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enterprise_report_contains_all_sections() {
        let findings = vec![serde_json::json!({
            "id": "FS-WEB-0001", "title": "XSS", "severity": "high", "status": "confirmed",
            "description": "token: abc123secret",
            "affected_assets": ["https://example.com"], "reproduction_steps": ["step 1"],
        })];
        let checklist = vec![
            serde_json::json!({"status": "pass"}),
            serde_json::json!({"status": "not_applicable"}),
        ];
        let context = EnterpriseReportContext::default()
            .document_id("DOC-1")
            .version("1.0")
            .classification("Confidential")
            .asset(AssetEntry {
                kind: "url".into(),
                value: "https://example.com".into(),
                owner: "web".into(),
                context: "primary".into(),
            })
            .roadmap_item(RoadmapItem {
                horizon: "immediate".into(),
                action: "patch".into(),
                owner: "appsec".into(),
                effort: "low".into(),
                verification: "retest".into(),
            })
            .retest(RetestEntry {
                finding_id: "FS-WEB-0001".into(),
                status: "open".into(),
                evidence: "none".into(),
                residual_risk: "high".into(),
                notes: "".into(),
            })
            .compliance(ComplianceMapping {
                standard: "OWASP".into(),
                control: "WSTG-INPV".into(),
                coverage: "partial".into(),
                gap: "none".into(),
            })
            .appendix(Appendix {
                title: "Logs".into(),
                content: "raw".into(),
            });
        let html = render_enterprise_html_with("Acme", &findings, &checklist, &context);
        for section in [
            "Document Control",
            "Executive Summary",
            "Scope &amp; Rules of Engagement",
            "Methodology",
            "Asset Inventory",
            "Checklist Coverage",
            "Findings Summary",
            "Detailed Findings",
            "Risk &amp; Prioritization",
            "Remediation Roadmap",
            "Retest Results",
            "Compliance Mapping",
            "Appendices",
        ] {
            assert!(html.contains(section), "missing section: {section}");
        }
        assert!(html.contains("https://example.com"));
        assert!(html.contains("step 1"));
        assert!(html.contains("DOC-1"));
        assert!(!html.contains("abc123secret"));
    }

    #[test]
    fn default_context_still_renders_all_sections() {
        let html = render_enterprise_html("P", &[], &[]);
        assert!(html.contains("No findings recorded."));
        assert!(html.contains("Detailed Findings"));
        assert!(html.contains("Appendices"));
        assert!(html.contains("P</div>") || html.contains("P - generated"));
    }
}
