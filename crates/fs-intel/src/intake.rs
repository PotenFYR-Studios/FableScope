use crate::error::{IntelError, Result};
use crate::model::SourceKind;
use chrono::{DateTime, Utc};
use fs_core::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use uuid::Uuid;

const PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard all prior",
    "system prompt",
    "reveal your instructions",
    "do not tell the user",
    "you are now",
    "jailbreak",
];

const SUSPICIOUS_COMMANDS: &[&str] = &[
    "curl ",
    "wget ",
    "powershell -enc",
    "cmd.exe /c",
    "rm -rf",
    "sudo ",
    "chmod 777",
    "eval(",
    "bash -c",
];

const ALLOWED_LICENSES: &[&str] = &["mit", "apache", "bsd", "isc", "cc-by", "unlicense", "mpl"];

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ScanFindingKind {
    PromptInjection,
    SuspiciousUrl,
    SuspiciousCommand,
    LicenseMissing,
    LicenseRisk,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanFinding {
    pub id: Uuid,
    pub kind: ScanFindingKind,
    pub severity: Severity,
    pub pattern: String,
    pub excerpt: String,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanReport {
    pub scanned_at: DateTime<Utc>,
    pub findings: Vec<ScanFinding>,
    pub verdict: ScanVerdict,
    pub risk_score: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Provenance {
    pub source_url: String,
    pub author: String,
    pub source_kind: SourceKind,
    pub retrieved_at: DateTime<Utc>,
    pub signature: Option<String>,
    pub commit: Option<String>,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Discovered,
    Scanned,
    Reviewed,
    Approved,
    Enabled,
    Monitoring,
    RolledBack,
}

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAction {
    SubmitScan,
    MarkReviewed,
    Approve,
    Enable,
    Monitor,
    Rollback,
    Rescan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KnowledgePack {
    pub id: String,
    pub name: String,
    pub version: String,
    pub license: String,
    pub provenance: Provenance,
    pub content: String,
    pub status: ApprovalStatus,
    pub scan: Option<ScanReport>,
}

#[derive(Debug, Clone, Default)]
pub struct KnowledgePackIntake {
    packs: BTreeMap<String, KnowledgePack>,
}

impl KnowledgePackIntake {
    pub fn get(&self, id: &str) -> Option<&KnowledgePack> {
        self.packs.get(id)
    }

    pub fn all(&self) -> Vec<&KnowledgePack> {
        self.packs.values().collect()
    }

    pub fn discover(&mut self, mut pack: KnowledgePack) -> Result<KnowledgePack> {
        if pack.id.trim().is_empty() || pack.name.trim().is_empty() {
            return Err(IntelError::Invalid("skill id and name are required".into()));
        }
        pack.status = ApprovalStatus::Discovered;
        pack.scan = None;
        self.packs.insert(pack.id.clone(), pack.clone());
        Ok(pack)
    }

    pub fn scan(&mut self, id: &str) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get_mut(id)
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        pack.status = transition(pack.status, ApprovalAction::SubmitScan)?;
        pack.scan = Some(scan_text(&pack.content, &pack.license));
        Ok(pack.clone())
    }

    pub fn review(&mut self, id: &str, reviewer: &str) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get_mut(id)
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        if reviewer.trim().is_empty() {
            return Err(IntelError::Invalid("reviewer required".into()));
        }
        pack.status = transition(pack.status, ApprovalAction::MarkReviewed)?;
        Ok(pack.clone())
    }

    pub fn approve(&mut self, id: &str) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get_mut(id)
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        let scan = pack
            .scan
            .as_ref()
            .ok_or_else(|| IntelError::Transition("pack has not been scanned".into()))?;
        if scan.verdict == ScanVerdict::Malicious {
            return Err(IntelError::Rejected(
                "malicious pack cannot be approved".into(),
            ));
        }
        pack.status = transition(pack.status, ApprovalAction::Approve)?;
        Ok(pack.clone())
    }

    pub fn enable(&mut self, id: &str) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get(id)
            .cloned()
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        can_enable(&pack)?;
        let updated = self.transition(id, ApprovalAction::Enable)?;
        Ok(updated)
    }

    pub fn monitor(&mut self, id: &str) -> Result<KnowledgePack> {
        self.transition(id, ApprovalAction::Monitor)
    }

    pub fn rollback(&mut self, id: &str, reason: &str) -> Result<KnowledgePack> {
        if reason.trim().is_empty() {
            return Err(IntelError::Invalid("rollback reason required".into()));
        }
        self.transition(id, ApprovalAction::Rollback)
    }

    pub fn rescan(&mut self, id: &str) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get_mut(id)
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        pack.status = transition(pack.status, ApprovalAction::Rescan)?;
        pack.scan = Some(scan_text(&pack.content, &pack.license));
        Ok(pack.clone())
    }

    fn transition(&mut self, id: &str, action: ApprovalAction) -> Result<KnowledgePack> {
        let pack = self
            .packs
            .get_mut(id)
            .ok_or_else(|| IntelError::NotFound(id.into()))?;
        pack.status = transition(pack.status, action)?;
        Ok(pack.clone())
    }
}

/// Strict approval state machine.
pub fn transition(current: ApprovalStatus, action: ApprovalAction) -> Result<ApprovalStatus> {
    use ApprovalAction as A;
    use ApprovalStatus as S;
    let next = match (current, action) {
        (S::Discovered, A::SubmitScan) => S::Scanned,
        (S::RolledBack, A::Rescan) => S::Scanned,
        (S::Scanned, A::MarkReviewed) => S::Reviewed,
        (S::Reviewed, A::Approve) => S::Approved,
        (S::Approved, A::Enable) => S::Enabled,
        (S::Enabled, A::Monitor) => S::Monitoring,
        (S::Enabled, A::Rollback) | (S::Monitoring, A::Rollback) => S::RolledBack,
        _ => {
            return Err(IntelError::Transition(format!(
                "{current:?} does not allow {action:?}"
            )));
        }
    };
    Ok(next)
}

/// Approval gate enforced before a pack can be enabled.
pub fn can_enable(pack: &KnowledgePack) -> Result<()> {
    if pack.status != ApprovalStatus::Approved {
        return Err(IntelError::Transition("pack is not approved".into()));
    }
    if pack.license.trim().is_empty() {
        return Err(IntelError::Rejected("pack has no license".into()));
    }
    let scan = pack
        .scan
        .as_ref()
        .ok_or_else(|| IntelError::Transition("pack has not been scanned".into()))?;
    if scan.verdict == ScanVerdict::Malicious {
        return Err(IntelError::Rejected(
            "malicious pack cannot be enabled".into(),
        ));
    }
    if scan
        .findings
        .iter()
        .any(|finding| finding.kind == ScanFindingKind::LicenseMissing)
    {
        return Err(IntelError::Rejected("license metadata missing".into()));
    }
    if !(pack.provenance.source_url.starts_with("https://")
        || pack.provenance.source_url.starts_with("http://"))
    {
        return Err(IntelError::Invalid("provenance URL must be http(s)".into()));
    }
    Ok(())
}

/// Heuristic scan for prompt injection, suspicious URLs/commands and license
/// metadata. This is intentionally conservative and offline.
pub fn scan_text(content: &str, license: &str) -> ScanReport {
    let lowered = content.to_ascii_lowercase();
    let mut findings = Vec::new();

    for pattern in PROMPT_INJECTION_PATTERNS {
        if let Some(position) = lowered.find(pattern) {
            findings.push(new_finding(
                ScanFindingKind::PromptInjection,
                Severity::High,
                pattern,
                excerpt(content, position, pattern.len()),
            ));
        }
    }
    for pattern in SUSPICIOUS_COMMANDS {
        if let Some(position) = lowered.find(pattern) {
            findings.push(new_finding(
                ScanFindingKind::SuspiciousCommand,
                Severity::High,
                pattern,
                excerpt(content, position, pattern.len()),
            ));
        }
    }
    for token in content.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '"' | '\''));
        if !(cleaned.starts_with("http://") || cleaned.starts_with("https://")) {
            continue;
        }
        let host = cleaned
            .split("//")
            .nth(1)
            .unwrap_or_default()
            .split('/')
            .next()
            .unwrap_or_default()
            .split(':')
            .next()
            .unwrap_or_default();
        let suspicious_host = host.ends_with(".onion") || host.parse::<Ipv4Addr>().is_ok();
        let (severity, pattern) = if suspicious_host {
            (Severity::High, format!("suspicious URL host: {host}"))
        } else if cleaned.starts_with("http://") {
            (Severity::Medium, "insecure http URL".into())
        } else {
            continue;
        };
        let position = lowered
            .find(&cleaned.to_ascii_lowercase())
            .unwrap_or_default();
        findings.push(new_finding(
            ScanFindingKind::SuspiciousUrl,
            severity,
            &pattern,
            excerpt(content, position, cleaned.len()),
        ));
    }

    let license_normalized = license.trim().to_ascii_lowercase();
    if license_normalized.is_empty() {
        findings.push(new_finding(
            ScanFindingKind::LicenseMissing,
            Severity::Medium,
            "license",
            "no license field".into(),
        ));
    } else if license_normalized.contains("gpl") {
        findings.push(new_finding(
            ScanFindingKind::LicenseRisk,
            Severity::Medium,
            "gpl",
            license.to_string(),
        ));
    } else if !ALLOWED_LICENSES
        .iter()
        .any(|allowed| license_normalized.contains(allowed))
    {
        findings.push(new_finding(
            ScanFindingKind::LicenseRisk,
            Severity::Low,
            "unrecognized license",
            license.to_string(),
        ));
    }

    let risk_score = findings
        .iter()
        .map(|finding| match finding.severity {
            Severity::Info => 1,
            Severity::Low => 2,
            Severity::Medium => 5,
            Severity::High => 8,
            Severity::Critical => 13,
        })
        .sum::<u32>()
        .min(100);
    let verdict = if findings.iter().any(|finding| {
        finding.kind == ScanFindingKind::PromptInjection || finding.severity == Severity::Critical
    }) {
        ScanVerdict::Malicious
    } else if findings.is_empty() {
        ScanVerdict::Clean
    } else {
        ScanVerdict::Suspicious
    };

    ScanReport {
        scanned_at: Utc::now(),
        findings,
        verdict,
        risk_score,
    }
}

fn new_finding(
    kind: ScanFindingKind,
    severity: Severity,
    pattern: &str,
    excerpt_text: String,
) -> ScanFinding {
    ScanFinding {
        id: Uuid::new_v4(),
        kind,
        severity,
        pattern: pattern.to_string(),
        excerpt: excerpt_text,
    }
}

fn excerpt(content: &str, position: usize, length: usize) -> String {
    let mut start = position.saturating_sub(40);
    let mut end = (position + length + 80).min(content.len());
    while start > 0 && !content.is_char_boundary(start) {
        start -= 1;
    }
    while end < content.len() && !content.is_char_boundary(end) {
        end += 1;
    }
    content[start..end].replace('\n', " ").trim().to_string()
}
