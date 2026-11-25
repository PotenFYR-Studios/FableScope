//! `fs-browser`: offline-first, gated browser automation models.
//!
//! This crate records operator-authored flows, resolves variable references,
//! validates them against an fs-core [`fs_core::ScopePolicy`], and returns
//! [`PauseRequest`]s for interactive or secret-bearing steps. It deliberately
//! contains **no browser driver**: [`ReplayEngine`] never executes a step.

pub mod detection;
pub mod model;
pub mod redaction;
pub mod replay;
pub mod session;

pub use detection::{
    DetectionKind, DetectionMatch, DetectionRule, SignalKind, default_rules, detect,
    detect_with_rules, pause_for_detection, recommended_pause,
};
pub use model::{
    ArtifactKind, ArtifactRef, AssertionKind, AssertionOutcome, AssertionRecord, AuditAction,
    AuditEvent, AuthProfileRef, BrowserStep, FlowScope, FlowVariable, PauseKind, PauseRequest,
    PauseState, RecordedFlow, ReplayPlan, ReplayResult, ReplayStatus, SecretRef, VariableKind,
};
pub use replay::{EngineStatus, ReplayEngine, ReplayError, redacted_plan_json};
pub use session::{AuthProfile, SessionCapture, SessionController};
