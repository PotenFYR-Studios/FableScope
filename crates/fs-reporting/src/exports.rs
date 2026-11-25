//! Report exporters: JSON/MD/HTML/CSV/SARIF/JSONL plus PDF, DOCX, XLSX and
//! an evidence ZIP bundle. Every export redacts secrets by default.

use crate::redaction::{redact_secrets, redact_value};
use crate::{ReportError, Result, checklist_coverage, html_escape, severity_breakdown};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportOptions {
    /// Mask secret-like values in all exported text (default: true).
    pub redact: bool,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self { redact: true }
    }
}

fn prepared(findings: &[serde_json::Value], options: ExportOptions) -> Vec<serde_json::Value> {
    if options.redact {
        findings.iter().map(redact_value).collect()
    } else {
        findings.to_vec()
    }
}

pub fn render_report_json_with(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    options: ExportOptions,
) -> serde_json::Value {
    let findings = prepared(findings, options);
    let checklist = if options.redact {
        checklist.iter().map(redact_value).collect()
    } else {
        checklist.to_vec()
    };
    serde_json::json!({
        "generated_at": Utc::now().to_rfc3339(),
        "project": if options.redact { redact_secrets(project) } else { project.to_string() },
        "summary": {
            "finding_count": findings.len(),
            "checklist_count": checklist.len(),
        },
        "findings": findings,
        "checklist_review": checklist,
    })
}

pub fn render_report_json(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> serde_json::Value {
    render_report_json_with(project, findings, checklist, ExportOptions::default())
}

pub fn render_report_markdown_with(
    project: &str,
    findings: &[serde_json::Value],
    options: ExportOptions,
) -> String {
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    let mut out = format!("# FableScope Report\n\nProject: {project}\n\n## Findings\n\n");
    let findings = prepared(findings, options);
    if findings.is_empty() {
        out.push_str("No findings.\n");
    }
    for f in findings {
        out.push_str(&format!(
            "- **{}** ({}) - {}\n",
            f.get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled"),
            f.get("severity").and_then(|v| v.as_str()).unwrap_or("info"),
            f.get("description").and_then(|v| v.as_str()).unwrap_or("")
        ));
    }
    out
}

pub fn render_report_markdown(project: &str, findings: &[serde_json::Value]) -> String {
    render_report_markdown_with(project, findings, ExportOptions::default())
}

pub fn render_report_html_with(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    options: ExportOptions,
) -> String {
    let mut rows = String::new();
    for f in prepared(findings, options) {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(
                f.get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Untitled")
            ),
            html_escape(f.get("severity").and_then(|v| v.as_str()).unwrap_or("info")),
            html_escape(f.get("status").and_then(|v| v.as_str()).unwrap_or("")),
            html_escape(f.get("description").and_then(|v| v.as_str()).unwrap_or("")),
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"4\">No findings</td></tr>");
    }
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>FableScope Report</title>\
        <style>body{{font-family:system-ui;margin:24px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:8px;text-align:left}}</style>\
        </head><body><h1>FableScope Report</h1><p>Project: {}</p><p>Findings: {} | Checklist: {}</p>\
        <h2>Findings</h2><table><thead><tr><th>Title</th><th>Severity</th><th>Status</th><th>Description</th></tr></thead><tbody>{}</tbody></table></body></html>",
        html_escape(&project),
        findings.len(),
        checklist.len(),
        rows
    )
}

pub fn render_report_html(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> String {
    render_report_html_with(project, findings, checklist, ExportOptions::default())
}

pub fn render_report_csv_with(findings: &[serde_json::Value], options: ExportOptions) -> String {
    let mut out = String::from("title,severity,status,source_check_id,description\n");
    for f in prepared(findings, options) {
        let row = [
            f.get("title").and_then(|v| v.as_str()).unwrap_or(""),
            f.get("severity").and_then(|v| v.as_str()).unwrap_or(""),
            f.get("status").and_then(|v| v.as_str()).unwrap_or(""),
            f.get("source_check_id")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            f.get("description").and_then(|v| v.as_str()).unwrap_or(""),
        ];
        let escaped: Vec<String> = row.iter().map(|c| csv_escape(c)).collect();
        out.push_str(&escaped.join(","));
        out.push('\n');
    }
    out
}

pub fn render_report_csv(findings: &[serde_json::Value]) -> String {
    render_report_csv_with(findings, ExportOptions::default())
}

pub fn render_report_sarif_like_with(
    project: &str,
    findings: &[serde_json::Value],
    options: ExportOptions,
) -> serde_json::Value {
    let results: Vec<serde_json::Value> = prepared(findings, options)
        .iter()
        .map(|f| {
            serde_json::json!({
                "ruleId": f.get("source_check_id").and_then(|v| v.as_str()).unwrap_or("FABLESCOPE.FINDING"),
                "level": match f.get("severity").and_then(|v| v.as_str()).unwrap_or("info") {
                    "critical" | "high" => "error",
                    "medium" => "warning",
                    _ => "note",
                },
                "message": {"text": f.get("title").and_then(|v| v.as_str()).unwrap_or("Finding")},
                "properties": {
                    "status": f.get("status"),
                    "description": f.get("description"),
                    "correlation_id": f.get("correlation_id"),
                }
            })
        })
        .collect();
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "FableScope", "informationUri": "https://github.com/FableScope/FableScope"}},
            "invocations": [{"executionSuccessful": true, "properties": {"project": project}}],
            "results": results
        }]
    })
}

pub fn render_report_sarif_like(
    project: &str,
    findings: &[serde_json::Value],
) -> serde_json::Value {
    render_report_sarif_like_with(project, findings, ExportOptions::default())
}

/// One finding per line, suitable for log/tooling ingestion.
pub fn render_report_jsonl_with(findings: &[serde_json::Value], options: ExportOptions) -> String {
    prepared(findings, options)
        .iter()
        .filter_map(|f| serde_json::to_string(f).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn render_report_jsonl(findings: &[serde_json::Value]) -> String {
    render_report_jsonl_with(findings, ExportOptions::default())
}

fn csv_escape(s: &str) -> String {
    let s = s.replace('"', "\"\"");
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{s}\"")
    } else {
        s
    }
}

/// Escape text for XML-based formats (DOCX/XLSX).
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ---------------------------------------------------------------------------
// Minimal PDF writer (no external dependencies)
// ---------------------------------------------------------------------------

fn pdf_literal(s: &str) -> String {
    let ascii_safe = s
        .chars()
        .all(|c| c.is_ascii() && !c.is_control() && !matches!(c, '(' | ')' | '\\'));
    if ascii_safe {
        format!("({s})")
    } else {
        // UTF-16BE hex string with BOM is valid in PDF literal string contexts.
        let mut out = String::from("<FEFF");
        for unit in s.encode_utf16() {
            out.push_str(&format!("{unit:04X}"));
        }
        out.push('>');
        out
    }
}

fn pdf_content_lines(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> String {
    let b = severity_breakdown(findings);
    let (done, total, pct) = checklist_coverage(checklist);
    let mut lines = vec![
        "FableScope Security Assessment".to_string(),
        format!("Project: {project}"),
        format!("Generated: {}", Utc::now().to_rfc3339()),
        format!(
            "Findings: {} (critical {}, high {}, medium {}, low {}, info {})",
            b.total(),
            b.critical,
            b.high,
            b.medium,
            b.low,
            b.info
        ),
        format!("Checklist coverage: {done}/{total} ({pct:.0}%)"),
        String::new(),
        String::from("Findings:"),
    ];
    for f in findings {
        let title = f
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Untitled");
        let severity = f.get("severity").and_then(|v| v.as_str()).unwrap_or("info");
        let description = f.get("description").and_then(|v| v.as_str()).unwrap_or("");
        let short: String = description.chars().take(90).collect();
        lines.push(format!("- [{severity}] {title}"));
        if !short.is_empty() {
            lines.push(format!("  {short}"));
        }
    }
    if findings.is_empty() {
        lines.push("No findings recorded.".into());
    }
    let mut content = String::from("BT /F1 11 Tf 13 TL 48 744 Td\n");
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            content.push_str("T*\n");
        }
        content.push_str(&format!("{} Tj\n", pdf_literal(line)));
    }
    content.push_str("ET\n");
    content
}

/// Render a minimal, valid single-page PDF document.
pub fn render_report_pdf_with(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    options: ExportOptions,
) -> Vec<u8> {
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    let findings = prepared(findings, options);
    let checklist = if options.redact {
        checklist.iter().map(redact_value).collect()
    } else {
        checklist.to_vec()
    };
    let content = pdf_content_lines(&project, &findings, &checklist);
    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>".into(),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        format!("<< /Length {} >>\nstream\n{}endstream", content.len(), content),
    ];

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len() + 1);
    offsets.push(0_usize);
    for (index, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{}\nendobj\n", index + 1, body).as_bytes());
    }
    let xref_offset = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

pub fn render_report_pdf(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> Vec<u8> {
    render_report_pdf_with(project, findings, checklist, ExportOptions::default())
}

// ---------------------------------------------------------------------------
// Minimal OOXML writers (DOCX / XLSX)
// ---------------------------------------------------------------------------

fn zip_add(zip: &mut ZipWriter<Cursor<Vec<u8>>>, path: &str, data: &[u8]) -> Result<()> {
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    zip.start_file(path, options)
        .map_err(|e| ReportError::Invalid(format!("zip {path}: {e}")))?;
    zip.write_all(data)
        .map_err(|e| ReportError::Invalid(format!("zip write {path}: {e}")))?;
    Ok(())
}

fn zip_finish(zip: ZipWriter<Cursor<Vec<u8>>>) -> Result<Vec<u8>> {
    Ok(zip
        .finish()
        .map_err(|e| ReportError::Invalid(format!("zip finish: {e}")))?
        .into_inner())
}

fn word_paragraph(text: &str) -> String {
    format!(
        "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
        xml_escape(text)
    )
}

/// Render a minimal editable Word document (OOXML `.docx`).
pub fn render_report_docx_with(
    project: &str,
    findings: &[serde_json::Value],
    options: ExportOptions,
) -> Result<Vec<u8>> {
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    let findings = prepared(findings, options);
    let b = severity_breakdown(&findings);
    let mut body = String::new();
    body.push_str(&word_paragraph("FableScope Security Assessment"));
    body.push_str(&word_paragraph(&format!("Project: {project}")));
    body.push_str(&word_paragraph(&format!(
        "Generated: {}",
        Utc::now().to_rfc3339()
    )));
    body.push_str(&word_paragraph(&format!("Findings: {}", b.total())));
    for f in findings {
        let title = f
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("Untitled");
        let severity = f.get("severity").and_then(|v| v.as_str()).unwrap_or("info");
        let description = f.get("description").and_then(|v| v.as_str()).unwrap_or("");
        body.push_str(&word_paragraph(&format!("[{severity}] {title}")));
        body.push_str(&word_paragraph(description));
        if let Some(path) = f.get("poc_path").and_then(|v| v.as_str()) {
            body.push_str(&word_paragraph(&format!("PoC: {path}")));
        }
    }
    let document = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>{}<w:sectPr/></w:body></w:document>",
        body
    );
    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
        </Types>";
    let rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
        </Relationships>";

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip_add(&mut zip, "[Content_Types].xml", content_types.as_bytes())?;
    zip_add(&mut zip, "_rels/.rels", rels.as_bytes())?;
    zip_add(&mut zip, "word/document.xml", document.as_bytes())?;
    zip_finish(zip)
}

pub fn render_report_docx(project: &str, findings: &[serde_json::Value]) -> Result<Vec<u8>> {
    render_report_docx_with(project, findings, ExportOptions::default())
}

fn column_name(index: usize) -> String {
    let mut n = index;
    let mut out = Vec::new();
    loop {
        out.push((b'A' + (n % 26) as u8) as char);
        n /= 26;
        if n == 0 {
            break;
        }
        n -= 1;
    }
    out.iter().rev().collect()
}

fn sheet_xml(rows: &[Vec<String>]) -> String {
    let mut sheet = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
         <worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>",
    );
    for (row_index, row) in rows.iter().enumerate() {
        sheet.push_str(&format!("<row r=\"{}\">", row_index + 1));
        for (col_index, value) in row.iter().enumerate() {
            let cell = format!("{}{}", column_name(col_index), row_index + 1);
            sheet.push_str(&format!(
                "<c r=\"{cell}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
                xml_escape(value)
            ));
        }
        sheet.push_str("</row>");
    }
    sheet.push_str("</sheetData></worksheet>");
    sheet
}

/// Render a two-sheet XLSX (findings register + checklist review).
pub fn render_report_xlsx_with(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    options: ExportOptions,
) -> Result<Vec<u8>> {
    let project = if options.redact {
        redact_secrets(project)
    } else {
        project.to_string()
    };
    let findings = prepared(findings, options);
    let checklist = if options.redact {
        checklist.iter().map(redact_value).collect()
    } else {
        checklist.to_vec()
    };
    let mut finding_rows = vec![vec![
        "id".into(),
        "title".into(),
        "severity".into(),
        "status".into(),
        "cvss".into(),
        "source_check_id".into(),
        "description".into(),
        "project".into(),
    ]];
    for f in &findings {
        let str_field = |key: &str| -> String {
            f.get(key)
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default()
        };
        finding_rows.push(vec![
            str_field("id"),
            str_field("title"),
            str_field("severity"),
            str_field("status"),
            str_field("cvss_score"),
            str_field("source_check_id"),
            str_field("description"),
            project.clone(),
        ]);
    }
    let mut checklist_rows = vec![vec![
        "check_id".into(),
        "status".into(),
        "confidence".into(),
        "notes".into(),
    ]];
    for item in &checklist {
        checklist_rows.push(vec![
            item.get("check_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            item.get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
            item.get("confidence")
                .map(|v| v.to_string())
                .unwrap_or_default(),
            item.get("notes")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .into(),
        ]);
    }

    let content_types = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
        <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
        <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
        <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        <Override PartName=\"/xl/worksheets/sheet2.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
        </Types>";
    let root_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>\
        </Relationships>";
    let workbook = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
        xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
        <sheets><sheet name=\"Findings\" sheetId=\"1\" r:id=\"rId1\"/>\
        <sheet name=\"Checklist\" sheetId=\"2\" r:id=\"rId2\"/></sheets></workbook>";
    let workbook_rels = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
        <Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
        <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
        <Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet2.xml\"/>\
        </Relationships>";

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip_add(&mut zip, "[Content_Types].xml", content_types.as_bytes())?;
    zip_add(&mut zip, "_rels/.rels", root_rels.as_bytes())?;
    zip_add(&mut zip, "xl/workbook.xml", workbook.as_bytes())?;
    zip_add(
        &mut zip,
        "xl/_rels/workbook.xml.rels",
        workbook_rels.as_bytes(),
    )?;
    zip_add(
        &mut zip,
        "xl/worksheets/sheet1.xml",
        sheet_xml(&finding_rows).as_bytes(),
    )?;
    zip_add(
        &mut zip,
        "xl/worksheets/sheet2.xml",
        sheet_xml(&checklist_rows).as_bytes(),
    )?;
    zip_finish(zip)
}

pub fn render_report_xlsx(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
) -> Result<Vec<u8>> {
    render_report_xlsx_with(project, findings, checklist, ExportOptions::default())
}

// ---------------------------------------------------------------------------
// Evidence ZIP bundle
// ---------------------------------------------------------------------------

/// A raw artifact to include in an evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceBundleItem {
    pub name: String,
    pub bytes: Vec<u8>,
    pub caption: Option<String>,
}

impl EvidenceBundleItem {
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes,
            caption: None,
        }
    }

    pub fn caption(mut self, caption: impl Into<String>) -> Self {
        self.caption = Some(caption.into());
        self
    }
}

fn artifact_path(name: &str) -> Result<String> {
    let normalized = name.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| *p == ".." || *p == ".") {
        return Err(ReportError::Invalid(format!(
            "unsafe evidence path: {name}"
        )));
    }
    Ok(format!("evidence/{}", parts.join("/")))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Build a ZIP bundle with redacted reports, artifacts and a SHA-256 manifest.
pub fn build_evidence_bundle(
    project: &str,
    findings: &[serde_json::Value],
    checklist: &[serde_json::Value],
    items: &[EvidenceBundleItem],
) -> Result<Vec<u8>> {
    let report_json = serde_json::to_vec_pretty(&render_report_json(project, findings, checklist))
        .map_err(|e| ReportError::Invalid(format!("report json: {e}")))?;
    let report_md = render_report_markdown(project, findings).into_bytes();
    let report_html = crate::render_enterprise_html(project, findings, checklist).into_bytes();
    let checklist_json =
        serde_json::to_vec_pretty(&redact_value(&serde_json::Value::Array(checklist.to_vec())))
            .map_err(|e| ReportError::Invalid(format!("checklist json: {e}")))?;
    let jsonl = render_report_jsonl(findings).into_bytes();

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("report.json".into(), report_json),
        ("report.md".into(), report_md),
        ("report.html".into(), report_html),
        ("checklist.json".into(), checklist_json),
        ("findings.jsonl".into(), jsonl),
    ];
    let mut manifest = serde_json::Map::new();
    manifest.insert("algorithm".into(), serde_json::json!("sha256"));
    manifest.insert(
        "generated_at".into(),
        serde_json::json!(Utc::now().to_rfc3339()),
    );
    manifest.insert("redacted".into(), serde_json::json!(true));
    let mut files = serde_json::Map::new();
    for (path, bytes) in &entries {
        files.insert(
            path.clone(),
            serde_json::json!({
                "sha256": sha256_hex(bytes),
                "size": bytes.len(),
            }),
        );
    }
    for item in items {
        let path = artifact_path(&item.name)?;
        files.insert(
            path.clone(),
            serde_json::json!({
                "sha256": sha256_hex(&item.bytes),
                "size": item.bytes.len(),
                "caption": item.caption,
            }),
        );
        entries.push((path, item.bytes.clone()));
    }
    manifest.insert("files".into(), serde_json::Value::Object(files));
    let manifest_json = serde_json::to_vec_pretty(&serde_json::Value::Object(manifest))
        .map_err(|e| ReportError::Invalid(format!("manifest: {e}")))?;
    let mut manifest_text = String::from("# SHA-256 manifest\n");
    let manifest_value: serde_json::Value = serde_json::from_slice(&manifest_json)
        .map_err(|e| ReportError::Invalid(format!("manifest value: {e}")))?;
    if let Some(files) = manifest_value.get("files").and_then(|v| v.as_object()) {
        for (path, meta) in files {
            manifest_text.push_str(&format!(
                "{}  {}\n",
                meta["sha256"].as_str().unwrap_or(""),
                path
            ));
        }
    }

    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, bytes) in &entries {
        zip_add(&mut zip, path, bytes)?;
    }
    zip_add(&mut zip, "manifest.json", &manifest_json)?;
    zip_add(&mut zip, "MANIFEST.sha256", manifest_text.as_bytes())?;
    zip_finish(zip)
}

/// Verify a bundle's manifest against its contents (useful in tests/consumers).
pub fn verify_evidence_bundle(bytes: &[u8]) -> Result<Vec<String>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| ReportError::Invalid(format!("evidence zip: {e}")))?;
    let manifest: serde_json::Value = {
        let mut file = archive
            .by_name("manifest.json")
            .map_err(|e| ReportError::Invalid(format!("manifest missing: {e}")))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|e| ReportError::Invalid(format!("manifest read: {e}")))?;
        serde_json::from_slice(&data)
            .map_err(|e| ReportError::Invalid(format!("manifest parse: {e}")))?
    };
    let mut mismatches = Vec::new();
    if let Some(files) = manifest.get("files").and_then(|v| v.as_object()) {
        for (path, meta) in files {
            let mut file = archive
                .by_name(path)
                .map_err(|e| ReportError::Invalid(format!("bundle entry {path}: {e}")))?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)
                .map_err(|e| ReportError::Invalid(format!("bundle entry read {path}: {e}")))?;
            if meta["sha256"].as_str() != Some(sha256_hex(&data).as_str()) {
                mismatches.push(path.clone());
            }
        }
    }
    Ok(mismatches)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET_FINDING: &str = r#"{"title":"XSS","severity":"high","description":"token: abc123secret","api_key":"abc123secret"}"#;

    fn findings() -> Vec<serde_json::Value> {
        vec![serde_json::from_str(SECRET_FINDING).unwrap()]
    }

    fn zip_text<'a>(bytes: &'a [u8], path: &str) -> String {
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut file = archive.by_name(path).unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn pdf_is_well_formed_and_redacted() {
        let bytes = render_report_pdf("Acme", &findings(), &[]);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("%PDF-1.4"));
        assert!(text.contains("xref"));
        assert!(text.trim_end().ends_with("%%EOF"));
        assert!(!text.contains("abc123secret"));
    }

    #[test]
    fn docx_has_ooxml_parts_and_escapes_xml() {
        let bytes = render_report_docx("A&B", &findings()).unwrap();
        let document = zip_text(&bytes, "word/document.xml");
        assert!(zip_text(&bytes, "[Content_Types].xml").contains("word/document.xml"));
        assert!(document.contains("A&amp;B"));
        assert!(!document.contains("abc123secret"));
    }

    #[test]
    fn xlsx_has_two_sheets_and_escapes_text() {
        let bytes = render_report_xlsx("A&B", &findings(), &[serde_json::json!({"check_id":"FS-WEB-001","status":"pass","notes":"api_key=abc123secret"})]).unwrap();
        let sheet1 = zip_text(&bytes, "xl/worksheets/sheet1.xml");
        let sheet2 = zip_text(&bytes, "xl/worksheets/sheet2.xml");
        assert!(sheet1.contains("A&amp;B"));
        assert!(sheet1.contains("XSS"));
        assert!(sheet2.contains("FS-WEB-001"));
        assert!(!sheet2.contains("abc123secret"));
    }

    #[test]
    fn jsonl_has_one_line_per_finding_and_redacts() {
        let out = render_report_jsonl(&findings());
        assert_eq!(out.lines().count(), 1);
        assert!(!out.contains("abc123secret"));
        assert!(render_report_jsonl(&[]).is_empty());
    }

    #[test]
    fn legacy_exports_redact_by_default() {
        let f = findings();
        let md = render_report_markdown("P", &f);
        let html = render_report_html("P", &f, &[]);
        let csv = render_report_csv(&f);
        let sarif = render_report_sarif_like("P", &f).to_string();
        for out in [md, html, csv, sarif] {
            assert!(!out.contains("abc123secret"));
        }
    }

    #[test]
    fn evidence_bundle_manifest_hashes_match() {
        let item = EvidenceBundleItem::new("screenshot.png", vec![1, 2, 3]).caption("login page");
        let bytes = build_evidence_bundle(
            "Acme",
            &findings(),
            &[serde_json::json!({"check_id":"FS-WEB-001"})],
            &[item],
        )
        .unwrap();
        let mut archive = ZipArchive::new(Cursor::new(bytes.as_slice())).unwrap();
        assert!(archive.by_name("evidence/screenshot.png").is_ok());
        assert!(archive.by_name("report.html").is_ok());
        assert!(archive.by_name("manifest.json").is_ok());
        assert!(verify_evidence_bundle(&bytes).unwrap().is_empty());
        assert!(
            build_evidence_bundle("P", &[], &[], &[EvidenceBundleItem::new("../evil", vec![])])
                .is_err()
        );
    }
}
