use crate::model::{SourceKind, UpdateSource};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Startup,
    Scheduled,
    Manual,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DueUpdate {
    pub source_id: String,
    pub trigger: Trigger,
    /// Deterministic delay before the check to avoid thundering herds.
    pub jitter_seconds: u64,
    pub backoff_seconds: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatePlan {
    pub due: Vec<DueUpdate>,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanPolicy {
    pub startup_check: bool,
    pub startup_done: bool,
    pub jitter_max_seconds: u64,
    pub backoff_base_seconds: u64,
    pub backoff_cap_seconds: u64,
    pub manual_source_ids: Vec<String>,
    pub failure_counts: BTreeMap<String, u32>,
    pub offline: bool,
    pub stale_after_cadences: u64,
}

impl Default for PlanPolicy {
    fn default() -> Self {
        Self {
            startup_check: true,
            startup_done: false,
            jitter_max_seconds: 300,
            backoff_base_seconds: 60,
            backoff_cap_seconds: 3_600,
            manual_source_ids: Vec::new(),
            failure_counts: BTreeMap::new(),
            offline: false,
            stale_after_cadences: 7,
        }
    }
}

impl PlanPolicy {
    /// Bridges workspace update preferences into the planner.
    pub fn from_workspace(
        workspace: &fs_config::WorkspaceConfig,
        kind: SourceKind,
        startup_done: bool,
    ) -> Self {
        let mut policy = Self::default();
        policy.startup_done = startup_done;
        if let Some(configured) = workspace.updates.get(kind.as_str()) {
            policy.startup_check = configured.startup_check;
            policy.jitter_max_seconds = (configured.periodic_minutes as u64)
                .saturating_mul(60)
                .min(policy.jitter_max_seconds);
        }
        policy
    }
}

/// Deterministic jitter derived from the source id (no RNG dependency).
pub fn jitter_for(source_id: &str, max_seconds: u64) -> u64 {
    if max_seconds == 0 {
        return 0;
    }
    let digest = Sha256::digest(source_id.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes) % (max_seconds + 1)
}

/// Exponential delay `base * 2^(failures-1)` capped at `cap`.
pub fn backoff_for(failures: u32, base_seconds: u64, cap_seconds: u64) -> u64 {
    if failures == 0 || base_seconds == 0 {
        return 0;
    }
    let mut value = base_seconds;
    for _ in 1..failures {
        value = value.saturating_mul(2);
        if value >= cap_seconds {
            return cap_seconds;
        }
    }
    value.min(cap_seconds)
}

/// Computes which sources should be checked at `now`.
pub fn plan_updates(
    sources: &[UpdateSource],
    now: DateTime<Utc>,
    policy: &PlanPolicy,
) -> UpdatePlan {
    let mut plan = UpdatePlan::default();
    if policy.offline {
        plan.warnings.push("offline: update checks deferred".into());
        plan.skipped
            .extend(sources.iter().map(|source| source.id.clone()));
        return plan;
    }

    for source in sources {
        let manual = policy.manual_source_ids.contains(&source.id);
        if manual {
            plan.due.push(DueUpdate {
                source_id: source.id.clone(),
                trigger: Trigger::Manual,
                jitter_seconds: 0,
                backoff_seconds: 0,
            });
            continue;
        }
        if !source.enabled {
            plan.skipped.push(source.id.clone());
            continue;
        }
        if source.pinned_version.is_some() {
            plan.skipped.push(source.id.clone());
            plan.warnings.push(format!(
                "{}: pinned version prevents automatic updates",
                source.id
            ));
            continue;
        }

        add_staleness_warning(source, now, policy, &mut plan.warnings);

        let failures = policy
            .failure_counts
            .get(&source.id)
            .copied()
            .unwrap_or_default();
        let backoff = backoff_for(
            failures,
            policy.backoff_base_seconds,
            policy.backoff_cap_seconds,
        );
        let jitter = jitter_for(&source.id, policy.jitter_max_seconds);

        if policy.startup_check && !policy.startup_done {
            plan.due.push(DueUpdate {
                source_id: source.id.clone(),
                trigger: Trigger::Startup,
                jitter_seconds: jitter,
                backoff_seconds: backoff,
            });
            continue;
        }

        let Some(last_check) = source.last_check else {
            plan.due.push(DueUpdate {
                source_id: source.id.clone(),
                trigger: Trigger::Scheduled,
                jitter_seconds: jitter,
                backoff_seconds: backoff,
            });
            continue;
        };
        let interval = source.cadence_minutes.saturating_mul(60).max(backoff);
        let elapsed = now.signed_duration_since(last_check).num_seconds().max(0) as u64;
        if elapsed >= interval {
            plan.due.push(DueUpdate {
                source_id: source.id.clone(),
                trigger: Trigger::Scheduled,
                jitter_seconds: jitter,
                backoff_seconds: backoff,
            });
        } else {
            plan.skipped.push(source.id.clone());
        }
    }
    plan
}

fn add_staleness_warning(
    source: &UpdateSource,
    now: DateTime<Utc>,
    policy: &PlanPolicy,
    warnings: &mut Vec<String>,
) {
    let threshold = source
        .cadence_minutes
        .saturating_mul(60)
        .saturating_mul(policy.stale_after_cadences);
    match source.last_success {
        None => warnings.push(format!(
            "{}: source has never completed successfully",
            source.id
        )),
        Some(success) => {
            let age = now.signed_duration_since(success).num_seconds().max(0) as u64;
            if age > threshold {
                warnings.push(format!(
                    "{}: stale content, no successful update for {}s",
                    source.id, age
                ));
            }
        }
    }
}
