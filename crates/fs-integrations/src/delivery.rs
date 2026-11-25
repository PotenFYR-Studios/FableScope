//! Deterministic delivery policies and a review state machine for failures.
//!
//! These types are additive: existing webhook dispatch and retry behaviour is
//! unchanged. They give callers an integer-only backoff schedule that can be
//! serialized and replayed, plus an auditable workflow for failed deliveries.

use crate::error::{IntegrationError, Result};
use crate::webhook::{DeliveryRecord, DeliveryState, RetryPolicy, WebhookEvent};
use chrono::{DateTime, Duration, Utc};
use fs_config::redact_value;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Upper bound on generated retry delays. Schedules are buffered in memory,
/// so an operator-supplied attempt count must stay bounded.
pub const MAX_RETRY_ATTEMPTS: u32 = 100;
const MAX_FAILURE_REASON_CHARS: usize = 256;

/// An integer-only delivery policy with a deterministic backoff curve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryPolicy {
    pub max_attempts: u32,
    pub base_backoff_ms: u64,
    pub multiplier: u32,
    pub max_backoff_ms: u64,
}

impl Default for DeliveryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff_ms: 250,
            multiplier: 2,
            max_backoff_ms: 30_000,
        }
    }
}

impl DeliveryPolicy {
    pub fn new(max_attempts: u32, base_backoff_ms: u64) -> Self {
        Self {
            max_attempts,
            base_backoff_ms,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_attempts == 0 {
            return Err(IntegrationError::Invalid(
                "max_attempts must be at least 1".into(),
            ));
        }
        if self.multiplier == 0 {
            return Err(IntegrationError::Invalid(
                "backoff multiplier must be at least 1".into(),
            ));
        }
        if self.base_backoff_ms > self.max_backoff_ms {
            return Err(IntegrationError::Invalid(
                "base_backoff_ms cannot exceed max_backoff_ms".into(),
            ));
        }
        if self.max_attempts > MAX_RETRY_ATTEMPTS {
            return Err(IntegrationError::Invalid(format!(
                "max_attempts cannot exceed {MAX_RETRY_ATTEMPTS}"
            )));
        }
        Ok(())
    }

    /// Delay before attempt `n`; attempt 1 is immediate.
    ///
    /// Uses saturating integer arithmetic only, so identical policies always
    /// produce identical schedules without floating-point rounding.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        if attempt <= 1 {
            return 0;
        }
        let mut delay = self.base_backoff_ms.min(self.max_backoff_ms);
        if self.multiplier <= 1 {
            return delay;
        }
        for _ in 2..attempt {
            delay = delay
                .saturating_mul(u64::from(self.multiplier))
                .min(self.max_backoff_ms);
            if delay == self.max_backoff_ms {
                break;
            }
        }
        delay
    }

    pub fn schedule(&self) -> RetrySchedule {
        RetrySchedule::from_policy(self)
    }

    /// Converts the legacy float-based webhook policy without changing it.
    pub fn from_retry_policy(policy: &RetryPolicy) -> Self {
        Self {
            max_attempts: policy.max_attempts,
            base_backoff_ms: policy.initial_backoff_ms,
            multiplier: (policy.multiplier.max(1.0).round() as u32).max(1),
            max_backoff_ms: policy.max_backoff_ms.max(policy.initial_backoff_ms),
        }
    }
}

/// The concrete delays produced by a [`DeliveryPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrySchedule {
    /// `delays_ms[n - 1]` is the wait before attempt `n`.
    pub delays_ms: Vec<u64>,
}

impl RetrySchedule {
    pub fn new(delays_ms: Vec<u64>) -> Self {
        Self { delays_ms }
    }

    pub fn from_policy(policy: &DeliveryPolicy) -> Self {
        if policy.max_attempts <= 1 {
            return Self::default();
        }
        Self {
            delays_ms: (1..policy.max_attempts.min(MAX_RETRY_ATTEMPTS))
                .map(|attempt| policy.backoff_ms(attempt))
                .collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.delays_ms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.delays_ms.is_empty()
    }

    /// Delay before attempt `n`, or zero when no retry is scheduled.
    pub fn delay_ms(&self, attempt: u32) -> u64 {
        if attempt == 0 {
            return 0;
        }
        self.delays_ms
            .get((attempt - 1) as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Absolute time of the next attempt, measured from `after`.
    pub fn next_attempt_at(&self, after: DateTime<Utc>, attempt: u32) -> Option<DateTime<Utc>> {
        if attempt == 0 || attempt > self.len() as u32 {
            return None;
        }
        let delta =
            Duration::try_milliseconds(i64::try_from(self.delay_ms(attempt)).unwrap_or(i64::MAX))?;
        after.checked_add_signed(delta)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Pending,
    Investigating,
    Escalated,
    Resolved,
    Waived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewAction {
    Open,
    Claim,
    Escalate,
    Resolve,
    Reopen,
    Waive,
}

/// One immutable audit entry in a [`DeliveryReview`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewEvent {
    pub at: DateTime<Utc>,
    pub action: ReviewAction,
    pub from: Option<ReviewState>,
    pub to: ReviewState,
    pub actor: String,
    pub note: Option<String>,
}

/// Auditable review workflow for a failed webhook delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReview {
    pub delivery_id: Uuid,
    pub target_id: String,
    pub event: WebhookEvent,
    pub state: ReviewState,
    pub failure_reason: String,
    pub attempts: u32,
    pub opened_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub policy: DeliveryPolicy,
    pub history: Vec<ReviewEvent>,
}

impl DeliveryReview {
    /// Starts a review from a failed or dead-lettered delivery record.
    pub fn from_record(record: &DeliveryRecord, policy: &DeliveryPolicy) -> Result<Self> {
        if !matches!(
            record.state,
            DeliveryState::Failed | DeliveryState::DeadLettered
        ) {
            return Err(IntegrationError::Invalid(
                "only failed or dead-lettered deliveries can be reviewed".into(),
            ));
        }
        policy.validate()?;
        let now = Utc::now();
        let failure_reason = sanitize_failure_reason(&record.error.clone().unwrap_or_else(|| {
            record
                .response_code
                .map(|code| format!("HTTP {code}"))
                .unwrap_or_else(|| "delivery failed".into())
        }));
        Ok(Self {
            delivery_id: record.id,
            target_id: record.target_id.clone(),
            event: record.event.clone(),
            state: ReviewState::Pending,
            failure_reason,
            attempts: record.attempts,
            opened_at: now,
            updated_at: now,
            policy: policy.clone(),
            history: vec![ReviewEvent {
                at: now,
                action: ReviewAction::Open,
                from: None,
                to: ReviewState::Pending,
                actor: "system".into(),
                note: Some(format!("{:?} delivery", record.state)),
            }],
        })
    }

    /// Applies a legal state transition and appends an audit event.
    pub fn apply(
        &mut self,
        action: ReviewAction,
        actor: impl Into<String>,
        note: Option<String>,
    ) -> Result<()> {
        let actor = actor.into();
        if actor.trim().is_empty() {
            return Err(IntegrationError::Invalid(
                "review actor cannot be empty".into(),
            ));
        }
        let next = transition(self.state, action).ok_or_else(|| {
            IntegrationError::Invalid(format!(
                "invalid review action {action:?} from state {:?}",
                self.state
            ))
        })?;
        let now = Utc::now();
        self.history.push(ReviewEvent {
            at: now,
            action,
            from: Some(self.state),
            to: next,
            actor,
            note,
        });
        self.state = next;
        self.updated_at = now;
        Ok(())
    }

    /// A resolved review may retry only while attempts remain in the policy.
    pub fn can_retry(&self) -> bool {
        self.state == ReviewState::Resolved && self.attempts < self.policy.max_attempts
    }

    pub fn next_retry_at(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if !self.can_retry() {
            return None;
        }
        self.policy
            .schedule()
            .next_attempt_at(after, self.attempts.saturating_add(1))
    }

    pub fn is_terminal(&self) -> bool {
        self.state == ReviewState::Waived
    }
}

fn sanitize_failure_reason(reason: &str) -> String {
    let mut value = serde_json::json!({ "error": reason });
    redact_value(&mut value);
    let safe = value["error"].as_str().unwrap_or("[REDACTED]");
    safe.chars().take(MAX_FAILURE_REASON_CHARS).collect()
}

fn transition(state: ReviewState, action: ReviewAction) -> Option<ReviewState> {
    match (state, action) {
        (ReviewState::Pending, ReviewAction::Claim) => Some(ReviewState::Investigating),
        (ReviewState::Investigating, ReviewAction::Escalate) => Some(ReviewState::Escalated),
        (ReviewState::Investigating, ReviewAction::Resolve)
        | (ReviewState::Escalated, ReviewAction::Resolve) => Some(ReviewState::Resolved),
        (ReviewState::Resolved, ReviewAction::Reopen) => Some(ReviewState::Investigating),
        (
            ReviewState::Pending | ReviewState::Investigating | ReviewState::Escalated,
            ReviewAction::Waive,
        ) => Some(ReviewState::Waived),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::{DeliveryOutcome, WebhookTarget};
    use serde_json::json;

    fn failed_record(state: DeliveryState) -> DeliveryRecord {
        let target = WebhookTarget::new("target", "https://example.com/hook", "secret");
        let mut record = target
            .dispatch(&WebhookEvent::FindingCreated, json!({}), false)
            .unwrap();
        target
            .advance(
                &mut record,
                DeliveryOutcome::Failure {
                    status: Some(503),
                    error: "upstream unavailable".into(),
                },
            )
            .unwrap();
        record.state = state;
        record
    }

    #[test]
    fn delivery_policy_backoff_is_deterministic_and_capped() {
        let policy = DeliveryPolicy {
            max_attempts: 6,
            base_backoff_ms: 100,
            multiplier: 3,
            max_backoff_ms: 1_000,
        };
        policy.validate().unwrap();
        assert_eq!(policy.backoff_ms(0), 0);
        assert_eq!(policy.backoff_ms(1), 0);
        assert_eq!(policy.backoff_ms(2), 100);
        assert_eq!(policy.backoff_ms(3), 300);
        assert_eq!(policy.backoff_ms(4), 900);
        assert_eq!(policy.backoff_ms(5), 1_000);
        assert_eq!(policy.backoff_ms(6), 1_000);

        let schedule = policy.schedule();
        assert_eq!(schedule.len(), 5);
        assert_eq!(schedule.delays_ms, vec![0, 100, 300, 900, 1_000]);
        assert_eq!(schedule.delay_ms(3), 300);
        assert_eq!(schedule.delay_ms(99), 0);
        let base = Utc::now();
        assert_eq!(schedule.next_attempt_at(base, 0), None);
        assert_eq!(schedule.next_attempt_at(base, 1), Some(base));
        assert_eq!(
            schedule.next_attempt_at(base, 3),
            Some(base + Duration::milliseconds(300))
        );
        assert_eq!(schedule.next_attempt_at(base, 99), None);

        let legacy = RetryPolicy {
            max_attempts: 4,
            initial_backoff_ms: 50,
            multiplier: 2.5,
            max_backoff_ms: 500,
        };
        let converted = DeliveryPolicy::from_retry_policy(&legacy);
        assert_eq!(converted.base_backoff_ms, 50);
        assert_eq!(converted.multiplier, 3);
        assert_eq!(converted.schedule().delays_ms, vec![0, 50, 150]);
    }

    #[test]
    fn delivery_policy_validation_rejects_bad_inputs() {
        assert!(DeliveryPolicy::new(0, 10).validate().is_err());
        let mut policy = DeliveryPolicy::new(2, 100);
        policy.multiplier = 0;
        assert!(policy.validate().is_err());
        policy.multiplier = 2;
        policy.max_backoff_ms = 10;
        assert!(policy.validate().is_err());
        assert!(
            DeliveryPolicy::new(MAX_RETRY_ATTEMPTS + 1, 10)
                .validate()
                .is_err()
        );
    }

    #[test]
    fn oversized_schedule_never_overflows_chrono() {
        let schedule = RetrySchedule::new(vec![u64::MAX]);
        assert_eq!(schedule.next_attempt_at(Utc::now(), 1), None);
    }

    #[test]
    fn review_reason_is_redacted_and_bounded() {
        let mut record = failed_record(DeliveryState::Failed);
        record.error = Some(format!("Authorization: Bearer {}", "a".repeat(300)));
        let review = DeliveryReview::from_record(&record, &DeliveryPolicy::default()).unwrap();
        assert!(!review.failure_reason.contains("Bearer"));
        assert!(review.failure_reason.chars().count() <= MAX_FAILURE_REASON_CHARS);
    }

    #[test]
    fn review_state_machine_records_transitions() {
        let record = failed_record(DeliveryState::Failed);
        let policy = DeliveryPolicy::new(4, 100);
        let mut review = DeliveryReview::from_record(&record, &policy).unwrap();
        assert_eq!(review.state, ReviewState::Pending);
        assert_eq!(review.failure_reason, "upstream unavailable");
        assert_eq!(review.attempts, 1);
        assert_eq!(review.history.len(), 1);
        assert_eq!(review.history[0].action, ReviewAction::Open);

        review.apply(ReviewAction::Claim, "alice", None).unwrap();
        assert_eq!(review.state, ReviewState::Investigating);
        review
            .apply(ReviewAction::Escalate, "bob", Some("repeat failure".into()))
            .unwrap();
        assert_eq!(review.state, ReviewState::Escalated);
        review.apply(ReviewAction::Resolve, "carol", None).unwrap();
        assert_eq!(review.state, ReviewState::Resolved);
        review.apply(ReviewAction::Reopen, "dave", None).unwrap();
        assert_eq!(review.state, ReviewState::Investigating);
        review
            .apply(ReviewAction::Waive, "eve", Some("known issue".into()))
            .unwrap();
        assert_eq!(review.state, ReviewState::Waived);
        assert!(review.is_terminal());

        let last = review.history.last().unwrap();
        assert_eq!(last.from, Some(ReviewState::Investigating));
        assert_eq!(last.to, ReviewState::Waived);
        assert_eq!(last.actor, "eve");
        assert_eq!(last.note.as_deref(), Some("known issue"));
        assert_eq!(review.history.len(), 6);
        assert!(
            review
                .history
                .iter()
                .all(|event| event.at >= review.opened_at)
        );
        assert!(review.updated_at >= review.opened_at);

        assert!(review.apply(ReviewAction::Resolve, "alice", None).is_err());
        assert!(review.apply(ReviewAction::Claim, "", None).is_err());
    }

    #[test]
    fn review_only_opens_failed_deliveries_and_respects_retry_budget() {
        let target = WebhookTarget::new("target", "https://example.com/hook", "secret");
        let pending = target
            .dispatch(&WebhookEvent::JobCompleted, json!({}), false)
            .unwrap();
        assert!(DeliveryReview::from_record(&pending, &DeliveryPolicy::default()).is_err());

        let mut policy = DeliveryPolicy::new(1, 200);
        let mut review =
            DeliveryReview::from_record(&failed_record(DeliveryState::DeadLettered), &policy)
                .unwrap();
        review.apply(ReviewAction::Claim, "alice", None).unwrap();
        review.apply(ReviewAction::Resolve, "alice", None).unwrap();
        assert!(!review.can_retry());
        assert_eq!(review.next_retry_at(Utc::now()), None);

        policy.max_attempts = 5;
        let mut review =
            DeliveryReview::from_record(&failed_record(DeliveryState::DeadLettered), &policy)
                .unwrap();
        review.apply(ReviewAction::Claim, "alice", None).unwrap();
        review.apply(ReviewAction::Resolve, "alice", None).unwrap();
        assert!(review.can_retry());
        let base = Utc::now();
        assert_eq!(
            review.next_retry_at(base),
            Some(base + Duration::milliseconds(200))
        );

        let json = serde_json::to_string(&review).unwrap();
        let restored: DeliveryReview = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, review);
    }
}
