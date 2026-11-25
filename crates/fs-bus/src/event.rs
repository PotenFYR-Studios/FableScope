use chrono::{DateTime, Utc};
use fs_core::Severity;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Event kind constants used by the bus and job lifecycle.
pub mod kinds {
    pub const JOB_QUEUED: &str = "job.queued";
    pub const JOB_STARTED: &str = "job.started";
    pub const JOB_PROGRESS: &str = "job.progress";
    pub const JOB_COMPLETED: &str = "job.completed";
    pub const JOB_FAILED: &str = "job.failed";
    pub const JOB_CANCELLED: &str = "job.cancelled";
    pub const MODULE: &str = "module.event";
}

/// A typed event published on the bus.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BusEvent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub project_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub module: String,
    pub kind: String,
    pub severity: Severity,
    pub payload: serde_json::Value,
}

impl BusEvent {
    pub fn new(
        project_id: Option<Uuid>,
        job_id: Option<Uuid>,
        module: impl Into<String>,
        kind: impl Into<String>,
        severity: Severity,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            at: Utc::now(),
            project_id,
            job_id,
            module: module.into(),
            kind: kind.into(),
            severity,
            payload,
        }
    }
}

/// Filter used by history queries and event sinks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EventFilter {
    pub project_id: Option<Uuid>,
    pub job_id: Option<Uuid>,
    pub kind: Option<String>,
}

impl EventFilter {
    pub fn matches(&self, event: &BusEvent) -> bool {
        self.project_id
            .is_none_or(|id| event.project_id == Some(id))
            && self.job_id.is_none_or(|id| event.job_id == Some(id))
            && self.kind.as_ref().is_none_or(|kind| kind == &event.kind)
    }
}
