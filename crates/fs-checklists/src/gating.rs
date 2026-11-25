//! Coverage counts and warn/block gating for checklist completion.

use crate::{ChecklistTemplate, builtin_templates, critical_check_ids_for};
use chrono::Utc;
use fs_core::{CheckStatus, ChecklistItem};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum GateDecision {
    Pass,
    #[default]
    Warn,
    Block,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GateIssueKind {
    Coverage,
    MissingCritical,
    UnreviewedCritical,
    NotApplicableWithoutReason,
    LowConfidence,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateIssue {
    pub kind: GateIssueKind,
    pub check_id: Option<String>,
    pub message: String,
    pub blocking: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct GateConfig {
    /// Coverage below this percentage produces a warning.
    pub warn_below: f32,
    /// Coverage below this percentage blocks the report/release.
    pub block_below: f32,
    /// Minimum confidence for reviewed checks.
    pub min_confidence: f32,
    /// Require a non-empty reason for `NotApplicable`.
    pub require_na_reason: bool,
    /// Treat missing or unreviewed critical checks as blocking.
    pub block_on_critical: bool,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            warn_below: 80.0,
            block_below: 60.0,
            min_confidence: 0.7,
            require_na_reason: true,
            block_on_critical: true,
        }
    }
}

impl GateConfig {
    pub fn with_thresholds(mut self, warn_below: f32, block_below: f32) -> Self {
        self.warn_below = warn_below;
        self.block_below = block_below;
        self
    }

    pub fn with_min_confidence(mut self, min_confidence: f32) -> Self {
        self.min_confidence = min_confidence.clamp(0.0, 1.0);
        self
    }

    pub fn lenient(mut self) -> Self {
        self.require_na_reason = false;
        self.block_on_critical = false;
        self
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CoverageCounts {
    pub not_started: usize,
    pub in_progress: usize,
    pub pass: usize,
    pub fail: usize,
    pub potential: usize,
    pub false_positive: usize,
    pub not_applicable: usize,
    pub blocked: usize,
}

impl CoverageCounts {
    pub fn from_items(items: &[ChecklistItem]) -> Self {
        let mut counts = Self::default();
        for item in items {
            match &item.status {
                CheckStatus::NotStarted => counts.not_started += 1,
                CheckStatus::InProgress => counts.in_progress += 1,
                CheckStatus::Pass => counts.pass += 1,
                CheckStatus::Fail => counts.fail += 1,
                CheckStatus::Potential => counts.potential += 1,
                CheckStatus::FalsePositive => counts.false_positive += 1,
                CheckStatus::NotApplicable => counts.not_applicable += 1,
                CheckStatus::Blocked => counts.blocked += 1,
            }
        }
        counts
    }

    pub fn total(&self) -> usize {
        self.not_started
            + self.in_progress
            + self.pass
            + self.fail
            + self.potential
            + self.false_positive
            + self.not_applicable
            + self.blocked
    }

    /// Decided checks; `Blocked` is tracked separately as unreviewed.
    pub fn reviewed(&self) -> usize {
        self.pass + self.fail + self.potential + self.false_positive + self.not_applicable
    }

    pub fn percent(&self) -> f32 {
        let total = self.total();
        if total == 0 {
            100.0
        } else {
            (self.reviewed() as f32 / total as f32) * 100.0
        }
    }
}

pub fn coverage_counts(items: &[ChecklistItem]) -> CoverageCounts {
    CoverageCounts::from_items(items)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GateReport {
    pub decision: GateDecision,
    pub counts: CoverageCounts,
    pub coverage_pct: f32,
    pub missing_critical: Vec<String>,
    pub unreviewed_critical: Vec<String>,
    pub na_without_reason: Vec<String>,
    pub low_confidence: Vec<String>,
    pub issues: Vec<GateIssue>,
    pub reasons: Vec<String>,
}

impl GateReport {
    pub fn is_blocked(&self) -> bool {
        self.decision == GateDecision::Block
    }

    pub fn is_warn(&self) -> bool {
        self.decision == GateDecision::Warn
    }
}

fn unreviewed(status: CheckStatus) -> bool {
    matches!(
        status,
        CheckStatus::NotStarted | CheckStatus::InProgress | CheckStatus::Blocked
    )
}

fn needs_confidence(status: CheckStatus) -> bool {
    matches!(
        status,
        CheckStatus::Pass | CheckStatus::Fail | CheckStatus::Potential | CheckStatus::FalsePositive
    )
}

/// Evaluate checklist items against one or more templates.
pub fn evaluate(
    items: &[ChecklistItem],
    templates: &[ChecklistTemplate],
    config: &GateConfig,
) -> GateReport {
    let counts = CoverageCounts::from_items(items);
    let coverage_pct = counts.percent();

    let mut by_id: BTreeMap<&str, &ChecklistItem> = BTreeMap::new();
    for item in items {
        by_id.entry(item.check_id.as_str()).or_insert(item);
    }

    let critical: BTreeSet<String> = critical_check_ids_for(templates).into_iter().collect();
    let missing_critical: Vec<String> = critical
        .iter()
        .filter(|id| !by_id.contains_key(id.as_str()))
        .cloned()
        .collect();
    let unreviewed_critical: Vec<String> = critical
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .filter(|item| unreviewed(item.status.clone()))
        .map(|item| item.check_id.clone())
        .collect();

    let na_without_reason: Vec<String> = if config.require_na_reason {
        items
            .iter()
            .filter(|item| {
                item.status == CheckStatus::NotApplicable
                    && item
                        .notes
                        .as_deref()
                        .map(|n| n.trim().is_empty())
                        .unwrap_or(true)
            })
            .map(|item| item.check_id.clone())
            .collect()
    } else {
        Vec::new()
    };

    let low_confidence: Vec<String> = items
        .iter()
        .filter(|item| needs_confidence(item.status.clone()))
        .filter(|item| match item.confidence {
            Some(value) => value < config.min_confidence,
            None => true,
        })
        .map(|item| item.check_id.clone())
        .collect();

    let mut issues = Vec::new();
    let mut reasons = Vec::new();
    let mut blocking = false;

    if coverage_pct < config.block_below {
        blocking = true;
        issues.push(GateIssue {
            kind: GateIssueKind::Coverage,
            check_id: None,
            message: format!(
                "coverage {coverage_pct:.1}% is below block threshold {:.1}%",
                config.block_below
            ),
            blocking: true,
        });
        reasons.push("coverage below block threshold".into());
    } else if coverage_pct < config.warn_below {
        issues.push(GateIssue {
            kind: GateIssueKind::Coverage,
            check_id: None,
            message: format!(
                "coverage {coverage_pct:.1}% is below warn threshold {:.1}%",
                config.warn_below
            ),
            blocking: false,
        });
        reasons.push("coverage below warn threshold".into());
    }

    if !missing_critical.is_empty() {
        if config.block_on_critical {
            blocking = true;
        }
        issues.push(GateIssue {
            kind: GateIssueKind::MissingCritical,
            check_id: None,
            message: format!("{} critical checks are missing", missing_critical.len()),
            blocking: config.block_on_critical,
        });
        reasons.push("critical checks missing".into());
    }
    if !unreviewed_critical.is_empty() {
        if config.block_on_critical {
            blocking = true;
        }
        issues.push(GateIssue {
            kind: GateIssueKind::UnreviewedCritical,
            check_id: unreviewed_critical.first().cloned(),
            message: format!(
                "{} critical checks are unreviewed",
                unreviewed_critical.len()
            ),
            blocking: config.block_on_critical,
        });
        reasons.push("critical checks unreviewed".into());
    }
    for check_id in &na_without_reason {
        if config.require_na_reason {
            blocking = true;
        }
        issues.push(GateIssue {
            kind: GateIssueKind::NotApplicableWithoutReason,
            check_id: Some(check_id.clone()),
            message: "N/A status requires a justification".into(),
            blocking: config.require_na_reason,
        });
    }
    if !na_without_reason.is_empty() {
        reasons.push("N/A without justification".into());
    }
    for check_id in &low_confidence {
        issues.push(GateIssue {
            kind: GateIssueKind::LowConfidence,
            check_id: Some(check_id.clone()),
            message: format!(
                "reviewed check confidence is below {:.2} or missing",
                config.min_confidence
            ),
            blocking: false,
        });
    }
    if !low_confidence.is_empty() {
        reasons.push("low-confidence reviewed checks".into());
    }

    let decision = if blocking {
        GateDecision::Block
    } else if issues.is_empty() {
        GateDecision::Pass
    } else {
        GateDecision::Warn
    };

    GateReport {
        decision,
        counts,
        coverage_pct,
        missing_critical,
        unreviewed_critical,
        na_without_reason,
        low_confidence,
        issues,
        reasons,
    }
}

/// Evaluate against all built-in templates.
pub fn evaluate_builtin(items: &[ChecklistItem], config: &GateConfig) -> GateReport {
    evaluate(items, &builtin_templates(), config)
}

/// Evaluate against built-in templates with the default gate configuration.
pub fn evaluate_default(items: &[ChecklistItem]) -> GateReport {
    evaluate_builtin(items, &GateConfig::default())
}

/// Mark a check `NotApplicable` with the required reviewer justification.
pub fn mark_not_applicable(item: &mut ChecklistItem, reason: impl Into<String>) {
    item.status = CheckStatus::NotApplicable;
    item.notes = Some(reason.into());
    item.updated_at = Utc::now();
}

/// Set a bounded confidence value on a checklist item.
pub fn set_confidence(item: &mut ChecklistItem, confidence: f32) {
    item.confidence = Some(confidence.clamp(0.0, 1.0));
    item.updated_at = Utc::now();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instantiate;
    use fs_core::CheckStatus;
    use uuid::Uuid;

    fn items(statuses: &[CheckStatus]) -> Vec<ChecklistItem> {
        statuses
            .iter()
            .enumerate()
            .map(|(index, status)| {
                let mut item =
                    ChecklistItem::new(Uuid::new_v4(), format!("TEST-{index:03}"), "test");
                item.status = status.clone();
                item
            })
            .collect()
    }

    fn critical_item(status: CheckStatus, confidence: Option<f32>) -> ChecklistItem {
        let mut item = ChecklistItem::new(Uuid::new_v4(), "FS-WEB-003", "SQL injection");
        item.status = status;
        item.confidence = confidence;
        item
    }

    #[test]
    fn coverage_counts_distinguish_blocked_and_reviewed() {
        let counts = coverage_counts(&items(&[
            CheckStatus::Pass,
            CheckStatus::Fail,
            CheckStatus::NotApplicable,
            CheckStatus::Blocked,
            CheckStatus::NotStarted,
        ]));
        assert_eq!(counts.total(), 5);
        assert_eq!(counts.reviewed(), 3);
        assert_eq!(counts.blocked, 1);
        assert!((counts.percent() - 60.0).abs() < 0.01);
    }

    #[test]
    fn coverage_thresholds_warn_and_block() {
        let checked = items(&[
            CheckStatus::Pass,
            CheckStatus::Fail,
            CheckStatus::NotStarted,
            CheckStatus::NotStarted,
        ]);
        let warn = evaluate(
            &checked,
            &[],
            &GateConfig::default().with_thresholds(80.0, 20.0),
        );
        assert_eq!(warn.decision, GateDecision::Warn);
        let blocked = evaluate(&checked, &[], &GateConfig::default());
        assert_eq!(blocked.decision, GateDecision::Block);
        let templates = builtin_templates();
        let full = instantiate(&templates[0], Uuid::new_v4());
        let pass = evaluate(&full, &[], &GateConfig::default());
        assert_eq!(pass.decision, GateDecision::Block); // no critical checks in scope
        let empty = evaluate(&[], &[], &GateConfig::default());
        assert_eq!(empty.decision, GateDecision::Pass);
    }

    #[test]
    fn critical_missing_and_unreviewed_block() {
        let missing = evaluate(&[], &builtin_templates(), &GateConfig::default());
        assert!(missing.missing_critical.contains(&"FS-WEB-003".to_string()));
        assert!(missing.is_blocked());

        let unreviewed = evaluate(
            &[critical_item(CheckStatus::NotStarted, None)],
            &builtin_templates(),
            &GateConfig::default(),
        );
        assert!(
            unreviewed
                .unreviewed_critical
                .contains(&"FS-WEB-003".to_string())
        );
        assert!(unreviewed.is_blocked());

        let lenient = evaluate(&[], &builtin_templates(), &GateConfig::default().lenient());
        assert_eq!(lenient.decision, GateDecision::Warn);
    }

    #[test]
    fn na_reason_and_confidence_gate() {
        let mut no_reason = critical_item(CheckStatus::NotApplicable, None);
        no_reason.notes = None;
        let report = evaluate(&[no_reason], &[], &GateConfig::default());
        assert!(!report.na_without_reason.is_empty());
        assert!(report.is_blocked());

        let mut justified = critical_item(CheckStatus::NotApplicable, None);
        mark_not_applicable(&mut justified, "target has no login endpoint in scope");
        let report = evaluate(&[justified], &[], &GateConfig::default());
        assert!(report.na_without_reason.is_empty());

        let mut low = critical_item(CheckStatus::Fail, None);
        set_confidence(&mut low, 0.3);
        let report = evaluate(&[low], &[], &GateConfig::default());
        assert_eq!(report.decision, GateDecision::Warn);
        assert_eq!(report.low_confidence, vec!["FS-WEB-003".to_string()]);
    }
}
