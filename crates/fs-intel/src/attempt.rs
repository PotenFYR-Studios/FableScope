use crate::error::Result;
use crate::plan::Trigger;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum AttemptResult {
    Success,
    NoUpdate,
    Failed,
    RolledBack,
    Skipped,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateAttempt {
    pub id: Uuid,
    pub source_id: String,
    pub trigger: Trigger,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
    pub hash: Option<String>,
    pub size_bytes: Option<u64>,
    pub duration_ms: u64,
    pub result: AttemptResult,
    pub error: Option<String>,
    pub actor: String,
    pub started_at: DateTime<Utc>,
}

impl UpdateAttempt {
    pub fn new(source_id: impl Into<String>, trigger: Trigger, actor: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            source_id: source_id.into(),
            trigger,
            old_version: None,
            new_version: None,
            hash: None,
            size_bytes: None,
            duration_ms: 0,
            result: AttemptResult::Skipped,
            error: None,
            actor: actor.into(),
            started_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuditLog {
    pub attempts: Vec<UpdateAttempt>,
}

impl AuditLog {
    pub fn record(&mut self, attempt: UpdateAttempt) {
        self.attempts.push(attempt);
    }

    pub fn for_source(&self, source_id: &str) -> Vec<UpdateAttempt> {
        self.attempts
            .iter()
            .filter(|attempt| attempt.source_id == source_id)
            .cloned()
            .collect()
    }

    pub fn latest(&self, source_id: &str) -> Option<&UpdateAttempt> {
        self.attempts
            .iter()
            .rev()
            .find(|attempt| attempt.source_id == source_id)
    }

    pub fn failure_count(&self, source_id: &str) -> u32 {
        self.attempts
            .iter()
            .filter(|attempt| {
                attempt.source_id == source_id
                    && matches!(
                        attempt.result,
                        AttemptResult::Failed | AttemptResult::RolledBack
                    )
            })
            .count() as u32
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(raw: &str) -> Result<Self> {
        Ok(serde_json::from_str(raw)?)
    }
}
