//! Versioned tool templates/profiles with checklist mappings, integrity hashes
//! and activate/rollback audit records. Templates convert into the existing
//! `ToolProfile` type used by `ToolManifest`, so no downstream struct changes.

use crate::ToolProfile;
use crate::safety::{RiskTier, sha256_hex};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TemplateError {
    #[error("template not found: {0}")]
    NotFound(String),
    #[error("template version already exists: {0}@{1}")]
    Duplicate(String, String),
    #[error("invalid template: {0}")]
    Invalid(String),
    #[error("integrity mismatch for {0}@{1}")]
    Integrity(String, String),
    #[error("no previous version for {0}")]
    NoPrevious(String),
}

pub type Result<T> = std::result::Result<T, TemplateError>;

/// A versioned, integrity-checked template. `integrity_hash` covers the args,
/// checklist mapping, risk tier and template IDs so silent drift is detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTemplate {
    pub id: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub args: Vec<String>,
    pub checklist_ids: Vec<String>,
    pub risk_tier: String,
    pub template_ids: Vec<String>,
    pub integrity_hash: String,
}

impl ToolTemplate {
    pub fn new(
        id: impl Into<String>,
        version: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        args: Vec<String>,
        checklist_ids: Vec<String>,
        risk_tier: RiskTier,
        template_ids: Vec<String>,
    ) -> Self {
        let mut template = Self {
            id: id.into(),
            version: version.into(),
            name: name.into(),
            description: description.into(),
            args,
            checklist_ids,
            risk_tier: risk_tier.as_str().into(),
            template_ids,
            integrity_hash: String::new(),
        };
        template.integrity_hash = template.compute_hash();
        template
    }

    /// Build a template from an existing manifest profile.
    pub fn from_profile(profile: &ToolProfile, version: impl Into<String>) -> Result<Self> {
        let tier = RiskTier::parse(&profile.risk_tier).ok_or_else(|| {
            TemplateError::Invalid(format!("invalid risk tier: {}", profile.risk_tier))
        })?;
        Ok(Self::new(
            profile.id.clone(),
            version,
            profile.name.clone(),
            profile.description.clone(),
            profile.args.clone(),
            profile.checklist_ids.clone(),
            tier,
            profile.template_ids.clone(),
        ))
    }

    fn payload(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.id,
            self.version,
            self.name,
            self.description,
            self.args.join("\u{1f}"),
            self.checklist_ids.join(","),
            self.risk_tier,
            self.template_ids.join(",")
        )
    }

    pub fn compute_hash(&self) -> String {
        sha256_hex(self.payload().as_bytes())
    }

    pub fn verify_integrity(&self) -> bool {
        self.compute_hash() == self.integrity_hash
    }

    /// Convert to the manifest-facing profile type.
    pub fn to_profile(&self) -> ToolProfile {
        ToolProfile {
            id: self.id.clone(),
            name: self.name.clone(),
            description: self.description.clone(),
            args: self.args.clone(),
            checklist_ids: self.checklist_ids.clone(),
            risk_tier: self.risk_tier.clone(),
            template_ids: self.template_ids.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateAction {
    Add,
    Activate,
    Rollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateAuditRecord {
    pub at: DateTime<Utc>,
    pub action: TemplateAction,
    pub template_id: String,
    pub version: String,
    pub actor: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TemplateManager {
    versions: BTreeMap<String, Vec<ToolTemplate>>,
    active: BTreeMap<String, String>,
    audit: Vec<TemplateAuditRecord>,
}

impl TemplateManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, template: ToolTemplate, actor: &str) -> Result<()> {
        if template.id.trim().is_empty() || template.version.trim().is_empty() {
            return Err(TemplateError::Invalid("id and version are required".into()));
        }
        if !template.verify_integrity() {
            return Err(TemplateError::Integrity(
                template.id.clone(),
                template.version.clone(),
            ));
        }
        let versions = self.versions.entry(template.id.clone()).or_default();
        if versions.iter().any(|v| v.version == template.version) {
            return Err(TemplateError::Duplicate(
                template.id.clone(),
                template.version.clone(),
            ));
        }
        let version = template.version.clone();
        let id = template.id.clone();
        versions.push(template);
        self.active.entry(id.clone()).or_insert(version.clone());
        self.audit.push(TemplateAuditRecord {
            at: Utc::now(),
            action: TemplateAction::Add,
            template_id: id,
            version,
            actor: actor.to_string(),
        });
        Ok(())
    }

    /// Currently active templates, one per template ID.
    pub fn list(&self) -> Vec<ToolTemplate> {
        self.active
            .iter()
            .filter_map(|(id, version)| self.get(id, version).cloned())
            .collect()
    }

    pub fn list_all(&self, id: &str) -> Vec<ToolTemplate> {
        self.versions.get(id).cloned().unwrap_or_default()
    }

    pub fn list_ids(&self) -> Vec<String> {
        self.versions.keys().cloned().collect()
    }

    pub fn get(&self, id: &str, version: &str) -> Option<&ToolTemplate> {
        self.versions
            .get(id)
            .and_then(|v| v.iter().find(|t| t.version == version))
    }

    pub fn active(&self, id: &str) -> Result<&ToolTemplate> {
        let version = self
            .active
            .get(id)
            .ok_or_else(|| TemplateError::NotFound(id.into()))?;
        self.get(id, version)
            .ok_or_else(|| TemplateError::NotFound(format!("{id}@{version}")))
    }

    pub fn activate(&mut self, id: &str, version: &str, actor: &str) -> Result<ToolTemplate> {
        let template = self
            .get(id, version)
            .cloned()
            .ok_or_else(|| TemplateError::NotFound(format!("{id}@{version}")))?;
        if !template.verify_integrity() {
            return Err(TemplateError::Integrity(id.into(), version.into()));
        }
        self.active.insert(id.into(), version.into());
        self.audit.push(TemplateAuditRecord {
            at: Utc::now(),
            action: TemplateAction::Activate,
            template_id: id.into(),
            version: version.into(),
            actor: actor.into(),
        });
        Ok(template)
    }

    /// Activate the version immediately preceding the active one.
    pub fn rollback(&mut self, id: &str, actor: &str) -> Result<ToolTemplate> {
        let versions = self
            .versions
            .get(id)
            .ok_or_else(|| TemplateError::NotFound(id.into()))?;
        let current = self
            .active
            .get(id)
            .ok_or_else(|| TemplateError::NotFound(id.into()))?;
        let idx = versions
            .iter()
            .position(|v| &v.version == current)
            .ok_or_else(|| TemplateError::NotFound(current.clone()))?;
        if idx == 0 {
            return Err(TemplateError::NoPrevious(id.into()));
        }
        let previous = versions[idx - 1].clone();
        self.active.insert(id.into(), previous.version.clone());
        self.audit.push(TemplateAuditRecord {
            at: Utc::now(),
            action: TemplateAction::Rollback,
            template_id: id.into(),
            version: previous.version.clone(),
            actor: actor.into(),
        });
        Ok(previous)
    }

    pub fn verify(&self, id: &str, version: &str) -> Result<bool> {
        let template = self
            .get(id, version)
            .ok_or_else(|| TemplateError::NotFound(format!("{id}@{version}")))?;
        Ok(template.verify_integrity())
    }

    pub fn audit_records(&self) -> &[TemplateAuditRecord] {
        &self.audit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(version: &str, args: &[&str]) -> ToolTemplate {
        ToolTemplate::new(
            "nuclei-safe",
            version,
            "Safe templates",
            "Checklist-mapped safe scans",
            args.iter().map(|s| (*s).to_string()).collect(),
            vec!["FS-WEB-002".into()],
            RiskTier::Low,
            vec![],
        )
    }

    #[test]
    fn add_list_activate_and_rollback() {
        let mut mgr = TemplateManager::new();
        mgr.add(template("1.0.0", &["-severity", "low"]), "alice")
            .unwrap();
        mgr.add(template("1.1.0", &["-severity", "medium"]), "alice")
            .unwrap();
        assert_eq!(mgr.list_all("nuclei-safe").len(), 2);
        assert_eq!(mgr.active("nuclei-safe").unwrap().version, "1.0.0");

        mgr.activate("nuclei-safe", "1.1.0", "bob").unwrap();
        assert_eq!(mgr.active("nuclei-safe").unwrap().version, "1.1.0");
        let back = mgr.rollback("nuclei-safe", "carol").unwrap();
        assert_eq!(back.version, "1.0.0");
        assert_eq!(mgr.list().len(), 1);
        assert_eq!(mgr.audit_records().len(), 4);
        assert_eq!(mgr.audit_records()[3].action, TemplateAction::Rollback);
    }

    #[test]
    fn rollback_without_previous_version_errors() {
        let mut mgr = TemplateManager::new();
        mgr.add(template("1.0.0", &[]), "alice").unwrap();
        assert_eq!(
            mgr.rollback("nuclei-safe", "alice"),
            Err(TemplateError::NoPrevious("nuclei-safe".into()))
        );
    }

    #[test]
    fn duplicate_and_unknown_versions_are_rejected() {
        let mut mgr = TemplateManager::new();
        mgr.add(template("1.0.0", &[]), "alice").unwrap();
        assert_eq!(
            mgr.add(template("1.0.0", &[]), "alice"),
            Err(TemplateError::Duplicate(
                "nuclei-safe".into(),
                "1.0.0".into()
            ))
        );
        assert!(matches!(
            mgr.activate("nuclei-safe", "9.9.9", "alice"),
            Err(TemplateError::NotFound(_))
        ));
    }

    #[test]
    fn integrity_hash_detects_tampering() {
        let mut tampered = template("1.0.0", &["-severity", "low"]);
        assert!(tampered.verify_integrity());
        tampered.args.push("-unsafe".into());
        assert!(!tampered.verify_integrity());

        let mut mgr = TemplateManager::new();
        assert_eq!(
            mgr.add(tampered, "alice"),
            Err(TemplateError::Integrity(
                "nuclei-safe".into(),
                "1.0.0".into()
            ))
        );
        mgr.add(template("1.0.0", &[]), "alice").unwrap();
        assert!(mgr.verify("nuclei-safe", "1.0.0").unwrap());
    }

    #[test]
    fn converts_to_existing_tool_profile() {
        let profile = ToolProfile {
            id: "sqlmap-safe".into(),
            name: "SQLMap safe".into(),
            description: "Read-only checks".into(),
            args: vec!["--batch".into()],
            checklist_ids: vec!["FS-WEB-007".into()],
            risk_tier: "medium".into(),
            template_ids: vec!["sqli-basic".into()],
        };
        let template = ToolTemplate::from_profile(&profile, "2.0.0").unwrap();
        assert_eq!(template.to_profile(), profile);
        assert_eq!(template.risk_tier, "medium");
    }
}
