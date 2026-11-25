//! Update decision helper for the wordlist refresh scheduler.
//!
//! Pure/offline: given a source cadence, last successful check, the current
//! time, offline state and an ETag/commit response, decide whether a fetch is
//! worth doing. Immutable version staging lives in [`crate::registry`]; this
//! module only gates network work (and avoids downloads when nothing changed).

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateDecision {
    /// Perform the network fetch and stage the bytes as a new immutable version.
    Fetch,
    /// Cadence has not elapsed yet.
    SkipNotDue,
    /// Offline: use the cached last-known-good version.
    SkipOffline,
    /// Server reports the same ETag/commit as the cached version.
    SkipUnchanged,
    /// Source is manual-only (cadence 0) and no force was requested.
    SkipManual,
}

impl UpdateDecision {
    pub fn should_fetch(self) -> bool {
        self == Self::Fetch
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheck {
    pub source_id: String,
    /// Cadence hint in minutes; 0 means manual-only.
    pub cadence_minutes: u32,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub now: DateTime<Utc>,
    pub offline: bool,
    /// Operator requested "check now" / "update now".
    pub force: bool,
    /// ETag returned by a cheap HEAD/condition check, if available.
    pub response_etag: Option<String>,
    /// ETag recorded with the cached version.
    pub last_seen_etag: Option<String>,
    /// Commit SHA returned by the source API, if available.
    pub response_commit: Option<String>,
    /// Commit SHA recorded with the cached version.
    pub last_seen_commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateDecisionResult {
    pub source_id: String,
    pub decision: UpdateDecision,
    pub due_at: Option<DateTime<Utc>>,
    pub reason: String,
}

/// Decide whether to fetch a source. Offline state always wins, then an
/// explicit force, then manual-only cadence, then scheduling, then the
/// unchanged checks (ETag / commit hash).
pub fn decide_update(check: &UpdateCheck) -> UpdateDecisionResult {
    let result = |decision: UpdateDecision, reason: &str| UpdateDecisionResult {
        source_id: check.source_id.clone(),
        decision,
        due_at: due_at(check),
        reason: reason.to_string(),
    };

    if check.offline {
        return result(
            UpdateDecision::SkipOffline,
            "offline: using cached last-known-good version",
        );
    }
    if check.force {
        return result(UpdateDecision::Fetch, "manual check requested");
    }
    if check.cadence_minutes == 0 {
        return result(
            UpdateDecision::SkipManual,
            "source is manual-only (cadence 0)",
        );
    }
    if let Some(due) = due_at(check) {
        if check.now < due {
            return result(UpdateDecision::SkipNotDue, "cadence has not elapsed");
        }
    }
    let etag_unchanged = match (&check.response_etag, &check.last_seen_etag) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let commit_unchanged = match (&check.response_commit, &check.last_seen_commit) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    if etag_unchanged || commit_unchanged {
        return result(
            UpdateDecision::SkipUnchanged,
            "source reports no changes (ETag/commit unchanged)",
        );
    }
    result(
        UpdateDecision::Fetch,
        "due for update and source may have changed",
    )
}

fn due_at(check: &UpdateCheck) -> Option<DateTime<Utc>> {
    let last = check.last_checked_at?;
    Some(last + Duration::minutes(check.cadence_minutes as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check() -> UpdateCheck {
        UpdateCheck {
            source_id: "seclists".into(),
            cadence_minutes: 60,
            last_checked_at: Some(DateTime::from_timestamp(1_700_000_000, 0).unwrap()),
            now: DateTime::from_timestamp(1_700_004_000, 0).unwrap(), // ~66 minutes later
            offline: false,
            force: false,
            response_etag: None,
            last_seen_etag: None,
            response_commit: None,
            last_seen_commit: None,
        }
    }

    #[test]
    fn due_source_should_fetch() {
        let decision = decide_update(&check());
        assert_eq!(decision.decision, UpdateDecision::Fetch);
        assert!(decision.decision.should_fetch());
        assert!(decision.due_at.is_some());
    }

    #[test]
    fn not_due_source_is_skipped() {
        let mut c = check();
        c.now = c.last_checked_at.unwrap() + Duration::minutes(10);
        assert_eq!(decide_update(&c).decision, UpdateDecision::SkipNotDue);
    }

    #[test]
    fn offline_source_is_skipped_even_when_forced() {
        let mut c = check();
        c.offline = true;
        c.force = true;
        assert_eq!(decide_update(&c).decision, UpdateDecision::SkipOffline);
    }

    #[test]
    fn unchanged_etag_or_commit_is_skipped() {
        let mut c = check();
        c.response_etag = Some("v1".into());
        c.last_seen_etag = Some("v1".into());
        assert_eq!(decide_update(&c).decision, UpdateDecision::SkipUnchanged);

        let mut c2 = check();
        c2.response_commit = Some("abc123".into());
        c2.last_seen_commit = Some("abc123".into());
        assert_eq!(decide_update(&c2).decision, UpdateDecision::SkipUnchanged);
    }

    #[test]
    fn changed_etag_fetches_and_force_overrides_not_due() {
        let mut c = check();
        c.response_etag = Some("v2".into());
        c.last_seen_etag = Some("v1".into());
        assert_eq!(decide_update(&c).decision, UpdateDecision::Fetch);

        let mut c2 = check();
        c2.now = c2.last_checked_at.unwrap() + Duration::minutes(1);
        c2.force = true;
        assert_eq!(decide_update(&c2).decision, UpdateDecision::Fetch);
    }

    #[test]
    fn manual_only_source_and_never_checked() {
        let mut c = check();
        c.cadence_minutes = 0;
        assert_eq!(decide_update(&c).decision, UpdateDecision::SkipManual);
        let mut c2 = check();
        c2.last_checked_at = None;
        assert_eq!(decide_update(&c2).decision, UpdateDecision::Fetch);
        assert_eq!(decide_update(&c2).due_at, None);
    }
}
