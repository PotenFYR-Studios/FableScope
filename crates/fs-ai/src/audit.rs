//! Structured AI audit records: provider, model, feature, scope, redaction,
//! token/cost estimates and outcome for every completion attempt.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

/// Result of a single provider attempt.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    #[default]
    Error,
    Success,
    Denied,
    Disabled,
    NoProvider,
    BudgetExceeded,
    ValidationFailed,
}

/// Fields supplied when creating an audit record.
#[derive(Debug, Clone, Default)]
pub struct AuditInput {
    pub provider: String,
    pub model: String,
    pub feature: String,
    pub scope: String,
    pub agent: String,
    pub prompt_template: Option<String>,
    pub redaction_policy: String,
    pub redacted_fields: usize,
    pub estimated_input_tokens: u32,
    pub estimated_output_tokens: u32,
    pub estimated_cost_usd: f64,
    pub outcome: AuditOutcome,
    pub error: Option<String>,
    pub attempts: u32,
    pub duration_ms: u64,
}

/// One immutable audit entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiAuditRecord {
    pub id: String,
    pub timestamp: String,
    pub provider: String,
    pub model: String,
    pub feature: String,
    pub scope: String,
    pub agent: String,
    pub prompt_template: Option<String>,
    pub redaction_policy: String,
    pub redacted_fields: usize,
    pub estimated_input_tokens: u32,
    pub estimated_output_tokens: u32,
    pub estimated_cost_usd: f64,
    pub outcome: AuditOutcome,
    pub error: Option<String>,
    pub attempts: u32,
    pub duration_ms: u64,
}

impl AiAuditRecord {
    /// Build a record with a deterministic id derived from its stable fields.
    pub fn new(input: AuditInput) -> Self {
        let timestamp = chrono::Utc::now().to_rfc3339();
        let digest_source = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            input.provider,
            input.model,
            input.feature,
            input.scope,
            input.agent,
            timestamp,
            input.error.as_deref().unwrap_or("")
        );
        let hash = Sha256::digest(digest_source.as_bytes());
        let id = format!(
            "ai-{}-{}",
            timestamp.replace(|c| matches!(c, ':' | '-' | '.' | '+' | 'T' | 'Z'), "",),
            &hex_encode(&hash)[..12]
        );
        Self {
            id,
            timestamp,
            provider: input.provider,
            model: input.model,
            feature: input.feature,
            scope: input.scope,
            agent: input.agent,
            prompt_template: input.prompt_template,
            redaction_policy: input.redaction_policy,
            redacted_fields: input.redacted_fields,
            estimated_input_tokens: input.estimated_input_tokens,
            estimated_output_tokens: input.estimated_output_tokens,
            estimated_cost_usd: input.estimated_cost_usd,
            outcome: input.outcome,
            error: input.error,
            attempts: input.attempts,
            duration_ms: input.duration_ms,
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Cloneable, in-memory audit sink shared by runtimes and agents.
#[derive(Debug, Clone, Default)]
pub struct AiAuditLog {
    records: Arc<Mutex<Vec<AiAuditRecord>>>,
}

impl AiAuditLog {
    pub fn record(&self, record: AiAuditRecord) {
        if let Ok(mut records) = self.records.lock() {
            records.push(record);
        }
    }

    pub fn records(&self) -> Vec<AiAuditRecord> {
        self.records.lock().map(|r| r.clone()).unwrap_or_default()
    }

    pub fn last(&self) -> Option<AiAuditRecord> {
        self.records.lock().ok().and_then(|r| r.last().cloned())
    }

    pub fn len(&self) -> usize {
        self.records.lock().map(|r| r.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut records) = self.records.lock() {
            records.clear();
        }
    }

    pub fn to_json(&self) -> serde_json::Result<String> {
        serde_json::to_string_pretty(&self.records())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_record_contains_required_fields_and_unique_id() {
        let log = AiAuditLog::default();
        let input = AuditInput {
            provider: "local".into(),
            model: "deterministic".into(),
            feature: "suggest_filter".into(),
            scope: "project:p1".into(),
            redaction_policy: "fs-ai/deterministic:v1".into(),
            redacted_fields: 2,
            estimated_input_tokens: 10,
            estimated_output_tokens: 20,
            estimated_cost_usd: 0.0,
            outcome: AuditOutcome::Success,
            attempts: 1,
            ..Default::default()
        };
        log.record(AiAuditRecord::new(input.clone()));
        log.record(AiAuditRecord::new(input));
        let records = log.records();
        assert_eq!(records.len(), 2);
        assert_ne!(records[0].id, records[1].id);
        assert_eq!(records[0].feature, "suggest_filter");
        assert_eq!(records[0].scope, "project:p1");
        assert_eq!(records[0].redacted_fields, 2);
        assert_eq!(records[0].outcome, AuditOutcome::Success);
        assert!(log.to_json().unwrap().contains("redaction_policy"));
    }
}
