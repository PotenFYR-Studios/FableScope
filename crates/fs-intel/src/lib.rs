//! Update engine for FableScope checklists, skills, wordlists, tool bundles
//! and CVE feeds, including conditional HTTP checks, immutable staging,
//! rollback, audit logging and knowledge-pack approval gating.

mod attempt;
mod engine;
mod error;
mod http;
mod intake;
mod model;
mod plan;

pub use attempt::{AttemptResult, AuditLog, UpdateAttempt};
pub use engine::UpdateEngine;
pub use error::{IntelError, Result};
pub use http::{
    CheckDecision, CheckResponse, StagedVersion, apply_check_response, if_modified_since,
    stale_warnings, verify_and_stage,
};
pub use intake::{
    ApprovalAction, ApprovalStatus, KnowledgePack, KnowledgePackIntake, Provenance, ScanFinding,
    ScanFindingKind, ScanReport, ScanVerdict, can_enable, scan_text, transition,
};
pub use model::{SourceKind, UpdateSource};
pub use plan::{DueUpdate, PlanPolicy, Trigger, UpdatePlan, backoff_for, jitter_for, plan_updates};

#[cfg(test)]
mod tests;
