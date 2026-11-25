//! Export helpers for generated credential candidates (TXT/CSV/JSON).
//! Callers remain responsible for redaction/no-store policy on sensitive data.

use crate::password::Candidate;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateExportFormat {
    Txt,
    Csv,
    Json,
}

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub fn export_txt(candidates: &[Candidate]) -> String {
    candidates
        .iter()
        .map(|c| c.value.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn export_csv(candidates: &[Candidate]) -> String {
    let mut out = String::from("value,entropy_bits,provenance\n");
    for c in candidates {
        out.push_str(&csv_field(&c.value));
        out.push(',');
        out.push_str(&format!("{:.4}", c.entropy_bits));
        out.push(',');
        out.push_str(&csv_field(
            &serde_json::to_string(&c.provenance).unwrap_or_default(),
        ));
        out.push('\n');
    }
    out
}

pub fn export_json(candidates: &[Candidate]) -> String {
    serde_json::to_string_pretty(candidates).unwrap_or_else(|_| "[]".into())
}

pub fn export_candidates(candidates: &[Candidate], format: CandidateExportFormat) -> String {
    match format {
        CandidateExportFormat::Txt => export_txt(candidates),
        CandidateExportFormat::Csv => export_csv(candidates),
        CandidateExportFormat::Json => export_json(candidates),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::password::{Provenance, mangle};

    #[test]
    fn txt_is_one_candidate_per_line() {
        let out = export_txt(&mangle("password", Provenance::Algorithmic));
        assert!(out.lines().any(|l| l == "Password"));
        assert!(out.lines().all(|l| !l.is_empty()));
    }

    #[test]
    fn csv_escapes_quotes_commas_and_newlines() {
        let candidates = vec![Candidate {
            value: "a,b\"c\n".into(),
            entropy_bits: 12.5,
            provenance: Provenance::Intel,
        }];
        let csv = export_csv(&candidates);
        assert!(csv.starts_with("value,entropy_bits,provenance\n"));
        assert!(csv.contains("\"a,b\"\"c\n\""));
        assert!(csv.contains("\"intel\""));
    }

    #[test]
    fn json_roundtrips_candidates() {
        let candidates = mangle("harbor", Provenance::Hybrid);
        let json = export_json(&candidates);
        let parsed: Vec<Candidate> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), candidates.len());
        assert_eq!(parsed[0].provenance, Provenance::Hybrid);
        assert_eq!(
            export_candidates(&candidates, CandidateExportFormat::Json),
            json
        );
    }
}
