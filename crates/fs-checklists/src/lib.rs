//! OWASP-aligned checklist templates, coverage gating and execution exports.
//!
//! This crate does not depend on storage: callers provide checklist items and
//! execution records to the exported helpers.

mod execution;
mod gating;
mod templates;

pub use execution::{
    CheckExecutionDetail, ExecutionExportOptions, ExecutionStep, ExecutionStepState,
    export_execution_json, export_execution_json_with, export_execution_jsonl,
    export_execution_jsonl_with,
};
pub use gating::{
    CoverageCounts, GateConfig, GateDecision, GateIssue, GateIssueKind, GateReport,
    coverage_counts, evaluate, evaluate_builtin, evaluate_default, mark_not_applicable,
    set_confidence,
};
pub use templates::{
    ChecklistTemplate, ChecklistTemplateItem, all_check_ids, builtin_api_minimal,
    builtin_api_top10_2023, builtin_asvs_subset, builtin_mastg_subset, builtin_masvs_subset,
    builtin_templates, builtin_web_minimal, builtin_web_wstg, check_count, critical_check_ids,
    critical_check_ids_for, instantiate, owasp_refs_for_check, template_by_id, template_for_check,
    template_ids,
};

use fs_core::{CheckStatus, ChecklistItem};

/// Legacy coverage helper: items with a decided status (excluding not started
/// and in progress) count as covered. Kept for API compatibility.
pub fn coverage(items: &[ChecklistItem]) -> (usize, usize, f32) {
    let total = items.len();
    let done = items
        .iter()
        .filter(|i| !matches!(i.status, CheckStatus::NotStarted | CheckStatus::InProgress))
        .count();
    let pct = if total == 0 {
        100.0
    } else {
        (done as f32 / total as f32) * 100.0
    };
    (done, total, pct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn legacy_instantiate_and_coverage_remain_compatible() {
        let template = builtin_web_minimal();
        let mut items = instantiate(&template, Uuid::new_v4());
        assert_eq!(items.len(), 4);
        let (done, total, pct) = coverage(&items);
        assert_eq!((done, total), (0, 4));
        assert_eq!(pct, 0.0);
        items[0].status = CheckStatus::Pass;
        let (done, _, pct) = coverage(&items);
        assert_eq!(done, 1);
        assert!((pct - 25.0).abs() < 0.01);
    }

    #[test]
    fn legacy_api_ids_are_discoverable() {
        assert!(template_for_check("FS-API-001").is_some());
        assert!(template_for_check("FS-API-002").is_some());
        assert!(all_check_ids().contains(&"FS-API-001".to_string()));
    }
}
