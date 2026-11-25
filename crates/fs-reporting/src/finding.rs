//! Complete per-finding detail schema (see README "Detailed Finding Schema").

use crate::Result;
use crate::cvss::CvssScore;
use crate::redaction::{REDACTED, redact_value};
use chrono::{DateTime, Utc};
use fs_core::{OwaspRef, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Confirmed,
    High,
    Medium,
    #[default]
    Low,
}

impl ConfidenceLevel {
    pub fn rank(self) -> u8 {
        match self {
            ConfidenceLevel::Confirmed => 4,
            ConfidenceLevel::High => 3,
            ConfidenceLevel::Medium => 2,
            ConfidenceLevel::Low => 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Draft,
    Triaged,
    Confirmed,
    Reported,
    Retest,
    Fixed,
    AcceptedRisk,
    FalsePositive,
}

impl FindingStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingStatus::Draft => "draft",
            FindingStatus::Triaged => "triaged",
            FindingStatus::Confirmed => "confirmed",
            FindingStatus::Reported => "reported",
            FindingStatus::Retest => "retest",
            FindingStatus::Fixed => "fixed",
            FindingStatus::AcceptedRisk => "accepted_risk",
            FindingStatus::FalsePositive => "false_positive",
        }
    }
}

/// Confidence level plus the deterministic validation evidence backing it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FindingConfidence {
    pub level: ConfidenceLevel,
    #[serde(default)]
    pub validation_evidence: Vec<String>,
}

impl FindingConfidence {
    pub fn new(level: ConfidenceLevel) -> Self {
        Self {
            level,
            validation_evidence: Vec::new(),
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.validation_evidence.push(evidence.into());
        self
    }

    pub fn is_confirmed(&self) -> bool {
        self.level == ConfidenceLevel::Confirmed && !self.validation_evidence.is_empty()
    }
}

/// A captioned proof-of-concept with artifact linkage and redaction state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Poc {
    pub caption: String,
    pub artifact_id: String,
    pub content: String,
    pub language: String,
    pub created_at: DateTime<Utc>,
    pub source: String,
    #[serde(default)]
    pub redacted: bool,
    pub relevance: Option<String>,
}

impl Poc {
    pub fn new(
        caption: impl Into<String>,
        artifact_id: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            caption: caption.into(),
            artifact_id: artifact_id.into(),
            content: content.into(),
            language: "http".into(),
            created_at: Utc::now(),
            source: String::new(),
            redacted: false,
            relevance: None,
        }
    }

    pub fn language(mut self, language: impl Into<String>) -> Self {
        self.language = language.into();
        self
    }

    pub fn redacted(mut self, redacted: bool) -> Self {
        self.redacted = redacted;
        self
    }
}

/// A captioned code/config/request block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CodeBlock {
    pub caption: String,
    pub language: String,
    pub content: String,
    pub artifact_id: Option<String>,
}

impl CodeBlock {
    pub fn new(
        caption: impl Into<String>,
        language: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            caption: caption.into(),
            language: language.into(),
            content: content.into(),
            artifact_id: None,
        }
    }
}

/// Linked evidence artifact with integrity metadata and provenance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EvidenceDetail {
    pub id: String,
    pub kind: String,
    pub path: Option<String>,
    pub sha256: Option<String>,
    /// Legacy/generic hash value; prefer `sha256` for new evidence.
    pub hash: Option<String>,
    pub caption: Option<String>,
    pub size_bytes: Option<u64>,
    pub mime_type: Option<String>,
    pub captured_at: DateTime<Utc>,
    pub source_tool: String,
    pub operator: Option<String>,
    pub provenance: Option<String>,
}

impl EvidenceDetail {
    pub fn new(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            path: None,
            sha256: None,
            hash: None,
            caption: None,
            size_bytes: None,
            mime_type: None,
            captured_at: Utc::now(),
            source_tool: String::new(),
            operator: None,
            provenance: None,
        }
    }

    pub fn with_sha256(mut self, hash: impl Into<String>) -> Self {
        let hash = hash.into();
        self.sha256 = Some(hash.clone());
        self.hash = Some(hash);
        self
    }

    pub fn with_provenance(mut self, provenance: impl Into<String>) -> Self {
        self.provenance = Some(provenance.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Remediation {
    pub immediate: String,
    pub long_term: String,
    pub verification: String,
    pub effort: Option<String>,
    pub dependencies: Vec<String>,
}

impl Remediation {
    pub fn immediate(mut self, text: impl Into<String>) -> Self {
        self.immediate = text.into();
        self
    }

    pub fn long_term(mut self, text: impl Into<String>) -> Self {
        self.long_term = text.into();
        self
    }

    pub fn verification(mut self, text: impl Into<String>) -> Self {
        self.verification = text.into();
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SourceRecord {
    pub name: String,
    pub kind: String,
    pub provenance: String,
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Owner {
    pub name: String,
    pub team: Option<String>,
    pub due_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FindingTimeline {
    pub first_seen: DateTime<Utc>,
    pub confirmed: Option<DateTime<Utc>>,
    pub reported: Option<DateTime<Utc>>,
    pub retested: Option<DateTime<Utc>>,
    pub closed: Option<DateTime<Utc>>,
}

/// Audit-ready per-vulnerability record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FindingDetail {
    pub id: String,
    pub title: String,
    pub category: String,
    pub subcategory: Option<String>,
    #[serde(default)]
    pub owasp_refs: Vec<OwaspRef>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub cve: Vec<String>,
    pub cve_score: Option<f32>,
    pub cve_vector: Option<String>,
    pub cvss_v31: Option<CvssScore>,
    pub cvss_v40: Option<CvssScore>,
    pub severity: Severity,
    pub impact_severity: Option<Severity>,
    pub likelihood: Option<String>,
    pub risk_score: Option<f32>,
    pub confidence: FindingConfidence,
    pub status: FindingStatus,
    #[serde(default)]
    pub affected_assets: Vec<String>,
    pub description: String,
    pub impact: String,
    pub root_cause: Option<String>,
    #[serde(default)]
    pub reproduction_steps: Vec<String>,
    #[serde(default)]
    pub pocs: Vec<Poc>,
    #[serde(default)]
    pub code_blocks: Vec<CodeBlock>,
    #[serde(default)]
    pub evidence: Vec<EvidenceDetail>,
    #[serde(default)]
    pub remediation: Remediation,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub sources: Vec<SourceRecord>,
    pub owner: Option<Owner>,
    pub timeline: FindingTimeline,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl FindingDetail {
    pub fn new(id: impl Into<String>, title: impl Into<String>, severity: Severity) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            category: "web".into(),
            subcategory: None,
            owasp_refs: vec![],
            cwe: vec![],
            cve: vec![],
            cve_score: None,
            cve_vector: None,
            cvss_v31: None,
            cvss_v40: None,
            severity,
            impact_severity: None,
            likelihood: None,
            risk_score: None,
            confidence: FindingConfidence::default(),
            status: FindingStatus::Draft,
            affected_assets: vec![],
            description: String::new(),
            impact: String::new(),
            root_cause: None,
            reproduction_steps: vec![],
            pocs: vec![],
            code_blocks: vec![],
            evidence: vec![],
            remediation: Remediation::default(),
            references: vec![],
            sources: vec![],
            owner: None,
            timeline: FindingTimeline {
                first_seen: Utc::now(),
                ..Default::default()
            },
            tags: vec![],
        }
    }

    pub fn category(mut self, category: impl Into<String>) -> Self {
        self.category = category.into();
        self
    }

    pub fn subcategory(mut self, subcategory: impl Into<String>) -> Self {
        self.subcategory = Some(subcategory.into());
        self
    }

    pub fn owasp(mut self, reference: OwaspRef) -> Self {
        self.owasp_refs.push(reference);
        self
    }

    pub fn cwe(mut self, id: impl Into<String>) -> Self {
        self.cwe.push(id.into());
        self
    }

    pub fn cve(mut self, id: impl Into<String>) -> Self {
        self.cve.push(id.into());
        self
    }

    pub fn cvss(mut self, score: CvssScore) -> Self {
        match score.version.as_str() {
            "4.0" => self.cvss_v40 = Some(score),
            _ => self.cvss_v31 = Some(score),
        }
        self
    }

    pub fn confidence(mut self, confidence: FindingConfidence) -> Self {
        self.confidence = confidence;
        self
    }

    pub fn status(mut self, status: FindingStatus) -> Self {
        self.status = status;
        self
    }

    pub fn impact(mut self, severity: Severity, text: impl Into<String>) -> Self {
        self.impact_severity = Some(severity);
        self.impact = text.into();
        self
    }

    pub fn description(mut self, text: impl Into<String>) -> Self {
        self.description = text.into();
        self
    }

    pub fn root_cause(mut self, text: impl Into<String>) -> Self {
        self.root_cause = Some(text.into());
        self
    }

    pub fn asset(mut self, asset: impl Into<String>) -> Self {
        self.affected_assets.push(asset.into());
        self
    }

    pub fn step(mut self, step: impl Into<String>) -> Self {
        self.reproduction_steps.push(step.into());
        self
    }

    pub fn poc(mut self, poc: Poc) -> Self {
        self.pocs.push(poc);
        self
    }

    pub fn code_block(mut self, block: CodeBlock) -> Self {
        self.code_blocks.push(block);
        self
    }

    pub fn evidence(mut self, evidence: EvidenceDetail) -> Self {
        self.evidence.push(evidence);
        self
    }

    pub fn remediation(mut self, remediation: Remediation) -> Self {
        self.remediation = remediation;
        self
    }

    pub fn reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }

    pub fn source(mut self, source: SourceRecord) -> Self {
        self.sources.push(source);
        self
    }

    pub fn owner(mut self, owner: Owner) -> Self {
        self.owner = Some(owner);
        self
    }

    pub fn tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.push(tag.into());
        self
    }

    pub fn likelihood(mut self, likelihood: impl Into<String>) -> Self {
        self.likelihood = Some(likelihood.into());
        self
    }

    pub fn risk_score(mut self, score: f32) -> Self {
        self.risk_score = Some(score.clamp(0.0, 10.0));
        self
    }

    /// Best available CVSS base score (v4.0 preferred, then v3.1).
    pub fn base_score(&self) -> Option<f32> {
        self.cvss_v40
            .as_ref()
            .or(self.cvss_v31.as_ref())
            .map(|s| s.base_score)
    }

    /// Risk score with a transparent context formula: base CVSS, adjusted by
    /// impact severity (+0.5 for High, +1.0 for Critical) and confidence.
    pub fn computed_risk_score(&self) -> f32 {
        let base = self.base_score().unwrap_or(0.0);
        let impact_bonus = match self.impact_severity {
            Some(Severity::Critical) => 1.0,
            Some(Severity::High) => 0.5,
            _ => 0.0,
        };
        let confidence_factor = match self.confidence.level {
            ConfidenceLevel::Confirmed => 1.0,
            ConfidenceLevel::High => 0.9,
            ConfidenceLevel::Medium => 0.75,
            ConfidenceLevel::Low => 0.6,
        };
        (base + impact_bonus)
            .mul_add(confidence_factor, 0.0)
            .min(10.0)
    }

    pub fn is_closed(&self) -> bool {
        matches!(
            self.status,
            FindingStatus::Fixed | FindingStatus::FalsePositive | FindingStatus::AcceptedRisk
        )
    }

    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }

    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        serde_json::from_value(value.clone())
            .map_err(|e| crate::ReportError::Invalid(format!("finding detail: {e}")))
    }

    /// Return a copy with all free-form text redacted for safe export.
    pub fn redacted(&self) -> Self {
        let value = redact_value(&self.to_value());
        Self::from_value(&value).unwrap_or_else(|_| self.clone())
    }

    /// Evidence-backed confirmed state (level + at least one validation item).
    pub fn is_validated(&self) -> bool {
        self.confidence.is_confirmed() && !self.evidence.is_empty()
    }

    /// Mark the finding as redacted in all PoCs and code blocks.
    pub fn mark_redacted(mut self) -> Self {
        for poc in &mut self.pocs {
            poc.redacted = true;
            poc.content = crate::redaction::redact_secrets(&poc.content);
        }
        for block in &mut self.code_blocks {
            block.content = crate::redaction::redact_secrets(&block.content);
        }
        self
    }

    pub fn redaction_notice() -> &'static str {
        REDACTED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cvss::calculate_cvss_v40;

    #[test]
    fn builder_captures_all_schema_sections() {
        let detail = FindingDetail::new("FS-WEB-2026-0001", "SQL injection", Severity::High)
            .category("web")
            .subcategory("SQLi")
            .cwe("CWE-89")
            .cve("CVE-2024-0001")
            .cvss(
                calculate_cvss_v40(
                    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                )
                .unwrap(),
            )
            .confidence(FindingConfidence::new(ConfidenceLevel::Confirmed).with_evidence("replay"))
            .status(FindingStatus::Confirmed)
            .impact(Severity::High, "data disclosure")
            .description("desc")
            .root_cause("missing parameterization")
            .asset("https://example.com/search")
            .step("send payload")
            .poc(Poc::new("request", "art-1", "GET /?q=1"))
            .code_block(CodeBlock::new("HTTP", "http", "GET / HTTP/1.1"))
            .evidence(EvidenceDetail::new("ev-1", "http_exchange").with_sha256("abc"))
            .remediation(
                Remediation::default()
                    .immediate("patch")
                    .verification("retest"),
            )
            .reference("https://owasp.org")
            .tag("bugbounty");
        assert_eq!(detail.cwe, vec!["CWE-89"]);
        assert_eq!(detail.affected_assets.len(), 1);
        assert_eq!(detail.pocs.len(), 1);
        assert_eq!(detail.code_blocks.len(), 1);
        assert_eq!(detail.evidence[0].sha256.as_deref(), Some("abc"));
        assert_eq!(detail.remediation.verification, "retest");
        assert_eq!(detail.tags, vec!["bugbounty"]);
        assert!(detail.is_validated());
        assert!(detail.base_score().unwrap() > 9.0);
    }

    #[test]
    fn redacted_copy_masks_secrets() {
        let detail = FindingDetail::new("F-1", "Leak", Severity::Medium)
            .description("token: abc123secret")
            .poc(Poc::new("req", "a", "Authorization: Bearer abc123secret"));
        let safe = detail.redacted();
        assert!(!safe.description.contains("abc123secret"));
        assert!(!safe.pocs[0].content.contains("abc123secret"));
        assert_eq!(detail.description, "token: abc123secret");
    }

    #[test]
    fn risk_score_is_bounded_and_status_helpers_work() {
        let detail = FindingDetail::new("F-1", "X", Severity::Low)
            .status(FindingStatus::Fixed)
            .confidence(FindingConfidence::new(ConfidenceLevel::High))
            .risk_score(99.0);
        assert_eq!(detail.risk_score, Some(10.0));
        assert!(detail.is_closed());
        assert!(detail.computed_risk_score() <= 10.0);
        assert!(!detail.is_validated());
    }

    #[test]
    fn json_roundtrip_preserves_detail() {
        let detail = FindingDetail::new("F-2", "Y", Severity::Medium).description("d");
        let round = FindingDetail::from_value(&detail.to_value()).unwrap();
        assert_eq!(round.id, "F-2");
        assert_eq!(round.description, "d");
    }
}
