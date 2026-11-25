use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ConfigError>;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    OpenCode,
    OpenCodeGo,
    Zai,
    ZaiCoding,
    OpenAiCompatible,
    Anthropic,
    Gemini,
    AzureOpenAi,
    OpenRouter,
    Ollama,
    LocalCompatible,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiProviderProfile {
    pub id: String,
    pub kind: AiProviderKind,
    pub name: String,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub enabled: bool,
    pub local_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BugBountyProfile {
    pub program_name: Option<String>,
    pub in_scope: Vec<String>,
    pub out_of_scope: Vec<String>,
    pub excluded_vuln_types: Vec<String>,
    pub safe_mode: bool,
    pub requests_per_second: Option<u32>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanDefaults {
    pub concurrency: u32,
    pub rps: u32,
    pub timeout_ms: u64,
    pub safe_mode: bool,
}

impl Default for ScanDefaults {
    fn default() -> Self {
        Self {
            concurrency: 10,
            rps: 5,
            timeout_ms: 10_000,
            safe_mode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatePolicy {
    pub startup_check: bool,
    pub periodic_minutes: u32,
    pub auto_download: bool,
}

impl Default for UpdatePolicy {
    fn default() -> Self {
        Self {
            startup_check: true,
            periodic_minutes: 60,
            auto_download: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiSettings {
    pub theme: String,
    pub density: String,
    pub reduced_motion: bool,
    pub command_palette: bool,
    pub table_columns: Vec<String>,
    pub keybindings: BTreeMap<String, String>,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            density: "comfortable".into(),
            reduced_motion: false,
            command_palette: true,
            table_columns: vec![
                "status".into(),
                "url".into(),
                "title".into(),
                "length".into(),
            ],
            keybindings: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct StorageSettings {
    pub backend: String,
    pub connection_ref: Option<String>,
    pub retention_days: Option<u32>,
    pub backup_on_export: bool,
}

impl StorageSettings {
    pub fn local_sqlite() -> Self {
        Self {
            backend: "sqlite".into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretRef {
    pub id: String,
    pub label: String,
    pub vault: String,
    pub reference: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RequestTemplate {
    pub id: String,
    pub name: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub auth_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChecklistProfile {
    pub standards: Vec<String>,
    pub disabled_checks: Vec<String>,
    pub na_reasons: BTreeMap<String, String>,
    pub coverage_gate_percent: u8,
    pub block_on_critical_unreviewed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ReportDefaults {
    pub template: String,
    pub tone: String,
    pub redact_by_default: bool,
    pub include_appendices: bool,
    pub cvss_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ToolPolicy {
    pub portable_first: bool,
    pub auto_validate: bool,
    pub allow_high_risk: bool,
    pub allowed_env_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceConfig {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub scan_defaults: ScanDefaults,
    pub bug_bounty: BugBountyProfile,
    pub ai_providers: Vec<AiProviderProfile>,
    pub updates: BTreeMap<String, UpdatePolicy>, // source type -> policy
    #[serde(default)]
    pub ui: UiSettings,
    #[serde(default)]
    pub storage: StorageSettings,
    #[serde(default)]
    pub secrets: Vec<SecretRef>,
    #[serde(default)]
    pub request_templates: Vec<RequestTemplate>,
    #[serde(default)]
    pub checklist_profile: ChecklistProfile,
    #[serde(default)]
    pub report_defaults: ReportDefaults,
    #[serde(default)]
    pub tool_policy: ToolPolicy,
    pub custom: BTreeMap<String, serde_json::Value>,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        let mut updates = BTreeMap::new();
        updates.insert(
            "checklists".into(),
            UpdatePolicy {
                startup_check: true,
                periodic_minutes: 360,
                auto_download: true,
            },
        );
        updates.insert(
            "skills".into(),
            UpdatePolicy {
                startup_check: true,
                periodic_minutes: 60,
                auto_download: true,
            },
        );
        updates.insert(
            "wordlists".into(),
            UpdatePolicy {
                startup_check: true,
                periodic_minutes: 60,
                auto_download: true,
            },
        );
        updates.insert(
            "tool_bundles".into(),
            UpdatePolicy {
                startup_check: true,
                periodic_minutes: 360,
                auto_download: true,
            },
        );
        Self {
            version: 1,
            created_at: Utc::now(),
            scan_defaults: ScanDefaults::default(),
            bug_bounty: BugBountyProfile {
                safe_mode: true,
                ..Default::default()
            },
            ai_providers: vec![],
            updates,
            ui: UiSettings::default(),
            storage: StorageSettings::local_sqlite(),
            secrets: vec![],
            request_templates: vec![],
            checklist_profile: ChecklistProfile {
                standards: vec!["WSTG".into(), "API_TOP10".into()],
                coverage_gate_percent: 80,
                block_on_critical_unreviewed: true,
                ..Default::default()
            },
            report_defaults: ReportDefaults {
                template: "enterprise".into(),
                tone: "technical".into(),
                redact_by_default: true,
                include_appendices: true,
                cvss_version: "3.1".into(),
            },
            tool_policy: ToolPolicy {
                portable_first: true,
                auto_validate: true,
                allow_high_risk: false,
                allowed_env_keys: vec!["PATH".into(), "HOME".into(), "TEMP".into()],
            },
            custom: BTreeMap::new(),
        }
    }
}

impl WorkspaceConfig {
    pub fn validate(&self) -> Result<()> {
        if self.scan_defaults.concurrency == 0 || self.scan_defaults.rps == 0 {
            return Err(ConfigError::Invalid("concurrency/rps must be > 0".into()));
        }
        if self.checklist_profile.coverage_gate_percent > 100 {
            return Err(ConfigError::Invalid("coverage gate must be 0-100".into()));
        }
        for (key, policy) in &self.updates {
            if policy.periodic_minutes != 0 && policy.periodic_minutes < 5 {
                return Err(ConfigError::Invalid(format!(
                    "{key}: periodic_minutes must be 0 or >= 5"
                )));
            }
        }
        Ok(())
    }
    pub fn to_json_pretty(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
    pub fn from_json(s: &str) -> Result<Self> {
        let c: Self = serde_json::from_str(s)?;
        c.validate()?;
        Ok(c)
    }

    /// Workspace -> project -> profile inheritance. Known scalar sections are replaced by
    /// overrides; `custom` maps are deep-merged so projects only declare differences.
    pub fn resolve_profile(&self, overrides: &serde_json::Value) -> Result<Self> {
        let mut value = serde_json::to_value(self)?;
        merge_json_objects(&mut value, overrides);
        let resolved: Self = serde_json::from_value(value)?;
        resolved.validate()?;
        Ok(resolved)
    }

    /// Export a redaction-aware workspace bundle (settings/profiles/AI routes/policies).
    pub fn export_bundle(&self, redact: bool) -> Result<String> {
        let mut value = serde_json::json!({
            "bundle_version": 1,
            "exported_at": Utc::now().to_rfc3339(),
            "config": self,
        });
        if redact {
            redact_value(&mut value);
        }
        Ok(serde_json::to_string_pretty(&value)?)
    }

    pub fn import_bundle(text: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(text)?;
        let config = value
            .get("config")
            .ok_or_else(|| ConfigError::Invalid("bundle has no config".into()))?;
        let cfg: Self = serde_json::from_value(config.clone())?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn effective_standards(&self) -> Vec<String> {
        self.checklist_profile.standards.clone()
    }
}

fn merge_json_objects(base: &mut serde_json::Value, overlay: &serde_json::Value) {
    match (base, overlay) {
        (serde_json::Value::Object(b), serde_json::Value::Object(o)) => {
            for (key, value) in o {
                if let Some(existing) = b.get_mut(key) {
                    merge_json_objects(existing, value);
                } else {
                    b.insert(key.clone(), value.clone());
                }
            }
        }
        (base, overlay) => {
            if !overlay.is_null() {
                *base = overlay.clone();
            }
        }
    }
}

/// Replaces values that look like secrets/tokens with `[REDACTED]` before export or egress.
pub fn redact_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let lower = key.to_lowercase();
                if [
                    "token",
                    "password",
                    "api_key",
                    "apikey",
                    "authorization",
                    "cookie",
                    "secret_value",
                ]
                .iter()
                .any(|needle| lower.contains(needle))
                {
                    *child = serde_json::Value::String("[REDACTED]".into());
                } else {
                    redact_value(child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_value(item);
            }
        }
        serde_json::Value::String(s) => {
            if looks_like_secret(s) {
                *s = "[REDACTED]".into();
            }
        }
        _ => {}
    }
}

fn looks_like_secret(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("sk-")
        || s.starts_with("ghp_")
        || s.starts_with("xox")
        || s.len() > 40
            && s.chars().filter(|c| c.is_ascii_alphanumeric()).count() as f64 / s.len() as f64 > 0.9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrip() {
        let c = WorkspaceConfig::default();
        c.validate().unwrap();
        let j = c.to_json_pretty().unwrap();
        let c2 = WorkspaceConfig::from_json(&j).unwrap();
        assert_eq!(c.scan_defaults, c2.scan_defaults);
        assert_eq!(c.bug_bounty.safe_mode, true);
    }

    #[test]
    fn invalid_scan_defaults() {
        let mut c = WorkspaceConfig::default();
        c.scan_defaults.rps = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn profile_inheritance_merges_custom_only() {
        let c = WorkspaceConfig::default();
        let override_json = serde_json::json!({
            "scan_defaults": {"rps": 2},
            "custom": {"project_note": "acme"}
        });
        let resolved = c.resolve_profile(&override_json).unwrap();
        assert_eq!(resolved.scan_defaults.rps, 2);
        assert_eq!(
            resolved.scan_defaults.concurrency,
            c.scan_defaults.concurrency
        );
        assert_eq!(resolved.custom["project_note"], "acme");
    }

    #[test]
    fn bundle_export_redacts_secrets() {
        let mut c = WorkspaceConfig::default();
        c.custom.insert(
            "api_key".into(),
            serde_json::json!("sk-abcdefghijklmnopqrstuvwxyz123456"),
        );
        let plain = c.export_bundle(false).unwrap();
        assert!(plain.contains("sk-"));
        let redacted = c.export_bundle(true).unwrap();
        assert!(!redacted.contains("sk-"));
        let imported = WorkspaceConfig::import_bundle(&redacted).unwrap();
        assert_eq!(imported.custom["api_key"], "[REDACTED]");
    }

    #[test]
    fn update_policy_validation_rejects_too_frequent() {
        let mut c = WorkspaceConfig::default();
        c.updates.insert(
            "wordlists".into(),
            UpdatePolicy {
                periodic_minutes: 1,
                ..UpdatePolicy::default()
            },
        );
        assert!(c.validate().is_err());
    }
}
