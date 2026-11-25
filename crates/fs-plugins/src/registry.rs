//! Manifest registry with verification, enable/disable control, and auditing.
//!
//! Registration is declarative only: this module never loads a library, spawns
//! a process, or executes plugin code.

use crate::error::{PluginError, Result};
use crate::manifest::{
    Capability, CompatibilityReport, HostContext, PluginManifest, verify_manifest,
};
use crate::plan::{PlannedPlugin, PluginLoadPlan, SkippedPlugin};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A registered plugin manifest plus its current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredPlugin {
    pub manifest: PluginManifest,
    pub enabled: bool,
    pub last_report: CompatibilityReport,
}

/// Compact row returned by [`PluginRegistry::list`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub compatible: bool,
    pub granted_capabilities: Vec<Capability>,
}

/// In-memory registry of signed plugin manifests for a single host context.
#[derive(Debug, Clone)]
pub struct PluginRegistry {
    host: HostContext,
    key: Vec<u8>,
    plugins: BTreeMap<String, RegisteredPlugin>,
    audit_log: Vec<String>,
}

impl PluginRegistry {
    pub fn new(host: HostContext, key: impl Into<Vec<u8>>) -> Self {
        Self {
            host,
            key: key.into(),
            plugins: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    pub fn host(&self) -> &HostContext {
        &self.host
    }

    pub fn audit_log(&self) -> &[String] {
        &self.audit_log
    }

    /// Verify and register a manifest. Incompatible or unsigned manifests are
    /// rejected; the compatibility report is recorded for later auditing.
    pub fn register(&mut self, manifest: PluginManifest) -> Result<CompatibilityReport> {
        if self.plugins.contains_key(&manifest.id) {
            return Err(PluginError::Duplicate(manifest.id.clone()));
        }
        let report = verify_manifest(&manifest, &self.host, &self.key)?;
        if !report.compatible {
            return Err(PluginError::Incompatible(manifest.id.clone()));
        }
        let entry = RegisteredPlugin {
            manifest,
            enabled: false,
            last_report: report.clone(),
        };
        self.audit_log
            .push(format!("registered {}", report.to_audit_line()));
        self.plugins.insert(entry.manifest.id.clone(), entry);
        Ok(report)
    }

    /// Re-verify a registered plugin against the current host context and key.
    pub fn verify(&self, id: &str) -> Result<CompatibilityReport> {
        let entry = self
            .plugins
            .get(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        verify_manifest(&entry.manifest, &self.host, &self.key)
    }

    /// Verify every registered plugin, returning id/report pairs in id order.
    pub fn verify_all(&self) -> Result<Vec<(String, CompatibilityReport)>> {
        self.plugins
            .keys()
            .map(|id| self.verify(id).map(|report| (id.clone(), report)))
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<&RegisteredPlugin> {
        self.plugins.get(id)
    }

    pub fn enable(&mut self, id: &str) -> Result<()> {
        let entry = self
            .plugins
            .get(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        let report = verify_manifest(&entry.manifest, &self.host, &self.key)?;
        if !report.compatible {
            return Err(PluginError::Incompatible(id.to_string()));
        }
        self.plugins
            .get_mut(id)
            .expect("entry was just checked")
            .enabled = true;
        self.audit_log.push(format!("enabled {id}"));
        Ok(())
    }

    pub fn disable(&mut self, id: &str) -> Result<()> {
        let entry = self
            .plugins
            .get_mut(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?;
        entry.enabled = false;
        self.audit_log.push(format!("disabled {id}"));
        Ok(())
    }

    pub fn is_enabled(&self, id: &str) -> Result<bool> {
        Ok(self
            .plugins
            .get(id)
            .ok_or_else(|| PluginError::NotFound(id.to_string()))?
            .enabled)
    }

    /// Sorted summaries of all registered plugins, enabled or not.
    pub fn list(&self) -> Vec<PluginSummary> {
        self.plugins
            .values()
            .map(|entry| PluginSummary {
                id: entry.manifest.id.clone(),
                name: entry.manifest.name.clone(),
                version: entry.manifest.version.clone(),
                enabled: entry.enabled,
                compatible: entry.last_report.compatible,
                granted_capabilities: entry.last_report.granted_capabilities.clone(),
            })
            .collect()
    }

    /// Human-readable audit of every registered plugin and audit event.
    pub fn audit(&self) -> String {
        let mut lines = vec![format!(
            "plugin audit: host={} registered={} loaded_modules=0",
            self.host.version,
            self.plugins.len()
        )];
        for entry in self.plugins.values() {
            lines.push(format!(
                "{}\tenabled={}",
                entry.last_report.to_audit_line(),
                entry.enabled
            ));
        }
        lines.extend(self.audit_log.iter().cloned());
        lines.join("\n")
    }

    /// Build a planning-only load plan. Nothing is loaded or executed.
    pub fn build_plan(&self) -> PluginLoadPlan {
        let mut planned = Vec::new();
        let mut skipped = Vec::new();

        for entry in self.plugins.values() {
            let id = entry.manifest.id.clone();
            if !entry.enabled {
                skipped.push(SkippedPlugin {
                    id,
                    reason: "plugin disabled".into(),
                });
                continue;
            }
            match self.verify(&id) {
                Ok(report) if report.compatible => planned.push(PlannedPlugin {
                    id,
                    name: entry.manifest.name.clone(),
                    version: entry.manifest.version.clone(),
                    granted_capabilities: report.granted_capabilities.clone(),
                }),
                Ok(report) => skipped.push(SkippedPlugin {
                    id,
                    reason: format!(
                        "incompatible: {}",
                        if report.reasons.is_empty() {
                            "unknown reason".into()
                        } else {
                            report.reasons.join("; ")
                        }
                    ),
                }),
                Err(error) => skipped.push(SkippedPlugin {
                    id,
                    reason: format!("verification failed: {error}"),
                }),
            }
        }

        PluginLoadPlan::new(self.host.version.clone(), planned, skipped)
    }
}
