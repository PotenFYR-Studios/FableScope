//! Attribution/license export, changelog export, and per-project pin audit
//! records. Keeps source licensing and version provenance visible in reports
//! and makes every pin/rollback/unpin traceable to an actor and reason.

use crate::registry::{RegistryError, WordlistDiff, WordlistRegistry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use thiserror::Error;

/// One source/version attribution record for an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionRecord {
    pub source_id: String,
    pub source_name: String,
    pub url: Option<String>,
    pub license: Option<String>,
    pub attribution: Option<String>,
    pub signature_url: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub source_commit: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    /// True when this source is pinned rather than following the newest version.
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributionReport {
    pub generated_at: DateTime<Utc>,
    pub project_id: Option<String>,
    pub records: Vec<AttributionRecord>,
}

impl WordlistRegistry {
    /// Build an attribution/license report for all registered sources, using
    /// each source's active (pinned) version when one is available.
    pub fn attribution_report(&self, project_id: Option<&str>) -> AttributionReport {
        let records = self
            .sources()
            .into_iter()
            .map(|source| {
                let active = self.active_version(&source.id).ok();
                AttributionRecord {
                    source_id: source.id.clone(),
                    source_name: source.name,
                    url: source.url,
                    license: source.license,
                    attribution: source.attribution,
                    signature_url: source.signature_url,
                    version: active.as_ref().map(|v| v.version.clone()),
                    sha256: active.as_ref().map(|v| v.sha256.clone()),
                    source_commit: active.as_ref().and_then(|v| v.source_commit.clone()),
                    fetched_at: active.as_ref().map(|v| v.fetched_at),
                    pinned: active.is_some(),
                }
            })
            .collect();
        AttributionReport {
            generated_at: Utc::now(),
            project_id: project_id.map(str::to_string),
            records,
        }
    }
}

/// Serialize an attribution report as indented JSON.
pub fn export_attribution_json(report: &AttributionReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

/// Render an attribution report as markdown (suitable for report appendices).
pub fn export_attribution_markdown(report: &AttributionReport) -> String {
    let mut md = String::from("# Wordlist attribution & licensing\n\n");
    if let Some(project) = &report.project_id {
        let _ = writeln!(md, "Project: `{project}`\n");
    }
    let _ = writeln!(md, "Generated: {}\n", report.generated_at);
    for record in &report.records {
        let _ = writeln!(md, "## {} (`{}`)\n", record.source_name, record.source_id);
        let _ = writeln!(
            md,
            "- License: {}",
            record.license.as_deref().unwrap_or("unspecified")
        );
        let _ = writeln!(
            md,
            "- Attribution: {}",
            record.attribution.as_deref().unwrap_or("unspecified")
        );
        if let Some(url) = &record.url {
            let _ = writeln!(md, "- Source: {url}");
        }
        if let Some(sig) = &record.signature_url {
            let _ = writeln!(md, "- Signature: {sig}");
        }
        match (&record.version, &record.sha256) {
            (Some(v), Some(sha)) => {
                let _ = writeln!(
                    md,
                    "- Version: {v} (SHA-256 `{sha}`{})",
                    if record.pinned { ", pinned" } else { "" }
                );
            }
            _ => md.push_str("- Version: no cached version\n"),
        }
        md.push('\n');
    }
    md
}

/// A changelog/diff between two versions of one source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogRecord {
    pub generated_at: DateTime<Utc>,
    pub source_id: String,
    pub from_sha256: String,
    pub to_sha256: String,
    pub diff: WordlistDiff,
}

/// Compute a changelog from caller-supplied bytes for two versions.
pub fn changelog(
    registry: &WordlistRegistry,
    source_id: &str,
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> std::result::Result<ChangelogRecord, RegistryError> {
    registry.versions(source_id)?;
    Ok(ChangelogRecord {
        generated_at: Utc::now(),
        source_id: source_id.to_string(),
        from_sha256: crate::hash_bytes(old_bytes),
        to_sha256: crate::hash_bytes(new_bytes),
        diff: WordlistRegistry::diff(old_bytes, new_bytes),
    })
}

pub fn export_changelog_json(record: &ChangelogRecord) -> String {
    serde_json::to_string_pretty(record).unwrap_or_else(|_| "{}".into())
}

pub fn export_changelog_markdown(record: &ChangelogRecord) -> String {
    let mut md = String::new();
    let _ = writeln!(md, "# Changelog: {}\n", record.source_id);
    let _ = writeln!(
        md,
        "From `{}` to `{}`\n",
        record.from_sha256, record.to_sha256
    );
    let _ = writeln!(md, "- Added: {} entry/entries", record.diff.added_count);
    let _ = writeln!(
        md,
        "- Removed: {} entry/entries\n",
        record.diff.removed_count
    );
    if !record.diff.added.is_empty() {
        let _ = writeln!(md, "## Added\n");
        for entry in &record.diff.added {
            let _ = writeln!(md, "- `{entry}`");
        }
        md.push('\n');
    }
    if !record.diff.removed.is_empty() {
        let _ = writeln!(md, "## Removed\n");
        for entry in &record.diff.removed {
            let _ = writeln!(md, "- `{entry}`");
        }
        md.push('\n');
    }
    md
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PinError {
    #[error("source not found: {0}")]
    SourceNotFound(String),
    #[error("version not found: {0}")]
    VersionNotFound(String),
    #[error("no previous pin for {project}/{source_id}")]
    NoPreviousPin { project: String, source_id: String },
    #[error("nothing pinned for {project}/{source_id}")]
    NotPinned { project: String, source_id: String },
}

pub type PinResult<T> = std::result::Result<T, PinError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinAction {
    Pin,
    Rollback,
    Unpin,
}

/// Immutable audit record for a pin operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinAuditRecord {
    pub id: usize,
    pub at: DateTime<Utc>,
    pub action: PinAction,
    pub project_id: String,
    pub source_id: String,
    pub from_sha256: Option<String>,
    pub to_sha256: Option<String>,
    pub actor: String,
    pub reason: String,
}

fn history_key(project_id: &str, source_id: &str) -> String {
    format!("{project_id}\u{1f}{source_id}")
}

/// Per-project pin model: `(project_id -> source_id -> sha256)` with history
/// for rollback and an append-only audit log. Independent of `WordlistRegistry`
/// pins so several projects can hold different versions of the same source.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectPinBook {
    pins: BTreeMap<String, BTreeMap<String, String>>,
    history: BTreeMap<String, Vec<String>>,
    audit: Vec<PinAuditRecord>,
}

impl ProjectPinBook {
    pub fn new() -> Self {
        Self::default()
    }

    fn record(
        &mut self,
        action: PinAction,
        project_id: &str,
        source_id: &str,
        from: Option<String>,
        to: Option<String>,
        actor: &str,
        reason: &str,
    ) {
        let id = self.audit.len() + 1;
        self.audit.push(PinAuditRecord {
            id,
            at: Utc::now(),
            action,
            project_id: project_id.to_string(),
            source_id: source_id.to_string(),
            from_sha256: from,
            to_sha256: to,
            actor: actor.to_string(),
            reason: reason.to_string(),
        });
    }

    pub fn pin(
        &mut self,
        registry: &WordlistRegistry,
        project_id: impl Into<String>,
        source_id: impl Into<String>,
        sha256: impl Into<String>,
        actor: &str,
        reason: &str,
    ) -> PinResult<()> {
        let project_id = project_id.into();
        let source_id = source_id.into();
        let sha256 = sha256.into();
        let versions = registry
            .versions(&source_id)
            .map_err(|_| PinError::SourceNotFound(source_id.clone()))?;
        if !versions.iter().any(|v| v.sha256 == sha256) {
            return Err(PinError::VersionNotFound(sha256));
        }
        let from = self
            .pins
            .get(&project_id)
            .and_then(|m| m.get(&source_id))
            .cloned();
        self.pins
            .entry(project_id.clone())
            .or_default()
            .insert(source_id.clone(), sha256.clone());
        let history = self
            .history
            .entry(history_key(&project_id, &source_id))
            .or_default();
        if history.last() != Some(&sha256) {
            history.push(sha256.clone());
        }
        self.record(
            PinAction::Pin,
            &project_id,
            &source_id,
            from,
            Some(sha256),
            actor,
            reason,
        );
        Ok(())
    }

    pub fn rollback(
        &mut self,
        project_id: &str,
        source_id: &str,
        actor: &str,
        reason: &str,
    ) -> PinResult<String> {
        let key = history_key(project_id, source_id);
        let history = self
            .history
            .get_mut(&key)
            .ok_or_else(|| PinError::NoPreviousPin {
                project: project_id.to_string(),
                source_id: source_id.to_string(),
            })?;
        if history.len() < 2 {
            return Err(PinError::NoPreviousPin {
                project: project_id.to_string(),
                source_id: source_id.to_string(),
            });
        }
        let previous = history[history.len() - 2].clone();
        let from = history.last().cloned();
        history.pop();
        if let Some(m) = self.pins.get_mut(project_id) {
            m.insert(source_id.to_string(), previous.clone());
        }
        self.record(
            PinAction::Rollback,
            project_id,
            source_id,
            from,
            Some(previous.clone()),
            actor,
            reason,
        );
        Ok(previous)
    }

    pub fn unpin(
        &mut self,
        project_id: &str,
        source_id: &str,
        actor: &str,
        reason: &str,
    ) -> PinResult<()> {
        let from = self
            .pins
            .get_mut(project_id)
            .and_then(|m| m.remove(source_id))
            .ok_or_else(|| PinError::NotPinned {
                project: project_id.to_string(),
                source_id: source_id.to_string(),
            })?;
        self.history.remove(&history_key(project_id, source_id));
        self.record(
            PinAction::Unpin,
            project_id,
            source_id,
            Some(from),
            None,
            actor,
            reason,
        );
        Ok(())
    }

    pub fn active_sha(&self, project_id: &str, source_id: &str) -> Option<&str> {
        self.pins
            .get(project_id)
            .and_then(|m| m.get(source_id))
            .map(String::as_str)
    }

    pub fn projects(&self) -> Vec<String> {
        self.pins.keys().cloned().collect()
    }

    pub fn audit_records(&self) -> &[PinAuditRecord] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::WordlistRegistry;

    fn reg_with_two_versions() -> WordlistRegistry {
        let mut reg = WordlistRegistry::with_builtin_sources();
        reg.add_version("seclists", "v1", b"admin\n", None).unwrap();
        reg.add_version("seclists", "v2", b"admin\napi\n", Some("commit-2".into()))
            .unwrap();
        reg
    }

    #[test]
    fn attribution_json_and_markdown_include_license_and_signature() {
        let reg = reg_with_two_versions();
        let report = reg.attribution_report(Some("project-1"));
        let json = export_attribution_json(&report);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["project_id"], "project-1");
        let seclists = value["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["source_id"] == "seclists")
            .unwrap();
        assert_eq!(seclists["license"], "MIT");
        assert_eq!(
            seclists["attribution"],
            "Daniel Miessler, g0tmi1k, and SecLists contributors"
        );
        assert!(
            seclists["signature_url"]
                .as_str()
                .unwrap()
                .contains("SecLists")
        );
        assert_eq!(seclists["version"], "v1");

        let md = export_attribution_markdown(&report);
        assert!(md.contains("MIT"));
        assert!(md.contains("Daniel Miessler"));
        assert!(md.contains("Signature:"));
    }

    #[test]
    fn changelog_export_reports_added_and_removed() {
        let reg = reg_with_two_versions();
        let record = changelog(&reg, "seclists", b"admin\nold\n", b"admin\nnew\n").unwrap();
        assert_eq!(record.diff.added_count, 1);
        assert_eq!(record.diff.removed_count, 1);
        let json: serde_json::Value =
            serde_json::from_str(&export_changelog_json(&record)).unwrap();
        assert_eq!(json["source_id"], "seclists");
        let md = export_changelog_markdown(&record);
        assert!(md.contains("## Added"));
        assert!(md.contains("`new`"));
        assert!(md.contains("`old`"));
        assert!(changelog(&reg, "missing", b"", b"").is_err());
    }

    #[test]
    fn project_pins_are_isolated_and_audited() {
        let reg = reg_with_two_versions();
        let v1 = reg.active_version("seclists").unwrap().sha256;
        let v2 = reg.versions("seclists").unwrap()[1].sha256.clone();
        let mut book = ProjectPinBook::new();

        book.pin(&reg, "alpha", "seclists", &v1, "alice", "baseline")
            .unwrap();
        book.pin(
            &reg,
            "alpha",
            "seclists",
            &v2,
            "alice",
            "validated new list",
        )
        .unwrap();
        book.pin(&reg, "beta", "seclists", &v1, "bob", "conservative")
            .unwrap();

        assert_eq!(book.active_sha("alpha", "seclists"), Some(v2.as_str()));
        assert_eq!(book.active_sha("beta", "seclists"), Some(v1.as_str()));
        let rolled = book
            .rollback("alpha", "seclists", "carol", "new list caused noise")
            .unwrap();
        assert_eq!(rolled, v1);
        assert_eq!(book.active_sha("beta", "seclists"), Some(v1.as_str()));

        book.unpin("beta", "seclists", "bob", "project archived")
            .unwrap();
        assert_eq!(book.active_sha("beta", "seclists"), None);
        assert_eq!(book.audit_records().len(), 5);
        assert_eq!(book.audit_records()[1].action, PinAction::Pin);
        assert_eq!(book.audit_records()[3].actor, "carol");
        assert_eq!(
            book.audit_records()[3].from_sha256.as_deref(),
            Some(v2.as_str())
        );
        assert_eq!(
            book.audit_records()[3].to_sha256.as_deref(),
            Some(v1.as_str())
        );
        assert_eq!(book.audit_records()[4].action, PinAction::Unpin);
        let serialized = serde_json::to_string(&book).unwrap();
        let restored: ProjectPinBook = serde_json::from_str(&serialized).unwrap();
        assert_eq!(restored.active_sha("alpha", "seclists"), Some(v1.as_str()));
    }

    #[test]
    fn pin_rejects_unknown_version_and_unpin_without_pin() {
        let reg = reg_with_two_versions();
        let mut book = ProjectPinBook::new();
        assert_eq!(
            book.pin(&reg, "alpha", "seclists", "bogus", "alice", "x"),
            Err(PinError::VersionNotFound("bogus".into()))
        );
        assert_eq!(
            book.unpin("alpha", "seclists", "alice", "x"),
            Err(PinError::NotPinned {
                project: "alpha".into(),
                source_id: "seclists".into()
            })
        );
        assert_eq!(
            book.rollback("alpha", "seclists", "alice", "x"),
            Err(PinError::NoPreviousPin {
                project: "alpha".into(),
                source_id: "seclists".into()
            })
        );
    }
}
