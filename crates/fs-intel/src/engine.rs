use crate::attempt::{AttemptResult, AuditLog, UpdateAttempt};
use crate::http::{
    CheckDecision, CheckResponse, StagedVersion, apply_check_response, verify_and_stage,
};
use crate::model::UpdateSource;
use crate::plan::Trigger;
use chrono::Utc;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct UpdateEngine {
    active: BTreeMap<String, StagedVersion>,
    last_good: BTreeMap<String, StagedVersion>,
    audit: AuditLog,
}

impl UpdateEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_version(&self, source_id: &str) -> Option<&StagedVersion> {
        self.active.get(source_id)
    }

    pub fn last_good(&self, source_id: &str) -> Option<&StagedVersion> {
        self.last_good.get(source_id)
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Downloads are represented by already-fetched bytes; this helper only
    /// verifies, stages, activates and records the attempt.
    pub fn apply_download(
        &mut self,
        source: &UpdateSource,
        trigger: Trigger,
        bytes: &[u8],
        expected_hash: Option<&str>,
        actor: &str,
    ) -> UpdateAttempt {
        let mut attempt = UpdateAttempt::new(&source.id, trigger, actor);
        attempt.old_version = self
            .active
            .get(&source.id)
            .map(|version| version.version.clone());
        attempt.size_bytes = Some(bytes.len() as u64);

        match verify_and_stage(source, bytes, expected_hash) {
            Ok(staged) => {
                attempt.hash = Some(staged.sha256.clone());
                attempt.new_version = Some(staged.version.clone());
                attempt.result = AttemptResult::Success;
                self.active.insert(source.id.clone(), staged.clone());
                self.last_good.insert(source.id.clone(), staged);
            }
            Err(error) => {
                attempt.result = AttemptResult::RolledBack;
                attempt.error = Some(error.to_string());
                self.restore_last_good(&source.id);
            }
        }
        self.finish(attempt)
    }

    /// Full conditional-check flow: decide, download when needed, audit.
    pub fn check_and_apply(
        &mut self,
        source: &UpdateSource,
        response: &CheckResponse,
        trigger: Trigger,
        actor: &str,
    ) -> (CheckDecision, UpdateAttempt) {
        let decision = apply_check_response(source, response);
        let attempt = match &decision {
            CheckDecision::Download => self.apply_download(
                source,
                trigger,
                &response.body,
                response.body_hash.as_deref(),
                actor,
            ),
            CheckDecision::NotModified | CheckDecision::UnchangedByHash => {
                let mut attempt = UpdateAttempt::new(&source.id, trigger, actor);
                attempt.result = AttemptResult::NoUpdate;
                self.finish(attempt)
            }
            CheckDecision::NeedFullFetch => {
                let mut attempt = UpdateAttempt::new(&source.id, trigger, actor);
                attempt.result = AttemptResult::Skipped;
                attempt.error =
                    Some("conditional headers insufficient; full fetch required".into());
                self.finish(attempt)
            }
            CheckDecision::Rejected(reason) => {
                let mut attempt = UpdateAttempt::new(&source.id, trigger, actor);
                attempt.result = AttemptResult::Rejected;
                attempt.error = Some(reason.clone());
                self.finish(attempt)
            }
        };
        (decision, attempt)
    }

    pub fn rollback(
        &mut self,
        source_id: &str,
        trigger: Trigger,
        actor: &str,
        reason: &str,
    ) -> UpdateAttempt {
        let mut attempt = UpdateAttempt::new(source_id, trigger, actor);
        attempt.old_version = self
            .active
            .get(source_id)
            .map(|version| version.version.clone());
        attempt.result = AttemptResult::RolledBack;
        attempt.error = Some(reason.to_string());
        match self.last_good.get(source_id).cloned() {
            Some(good) => {
                attempt.hash = Some(good.sha256.clone());
                attempt.new_version = Some(good.version.clone());
                self.active.insert(source_id.to_string(), good);
            }
            None => {
                self.active.remove(source_id);
                if attempt.error.as_deref() == Some(reason) {
                    attempt.error = Some(format!("{reason}; no last-known-good version available"));
                }
            }
        }
        self.finish(attempt)
    }

    fn restore_last_good(&mut self, source_id: &str) {
        match self.last_good.get(source_id).cloned() {
            Some(good) => {
                self.active.insert(source_id.to_string(), good);
            }
            None => {
                self.active.remove(source_id);
            }
        }
    }

    fn finish(&mut self, mut attempt: UpdateAttempt) -> UpdateAttempt {
        let elapsed = Utc::now()
            .signed_duration_since(attempt.started_at)
            .num_milliseconds()
            .max(0) as u64;
        attempt.duration_ms = elapsed;
        self.audit.record(attempt.clone());
        attempt
    }
}
