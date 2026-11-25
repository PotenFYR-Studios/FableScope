//! Planning-only output for enabled plugins.

use crate::manifest::Capability;
use serde::{Deserialize, Serialize};

/// A plugin that *would* be loaded; no module is actually loaded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedPlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    pub granted_capabilities: Vec<Capability>,
}

/// A registered plugin excluded from the plan, with the reason why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedPlugin {
    pub id: String,
    pub reason: String,
}

/// The result of capability negotiation and enable-state planning.
///
/// This type is deliberately inert: `loaded_modules` is always `0` and
/// `execution_enabled` is always `false`. Dynamic loading and plugin execution
/// are out of scope for this crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLoadPlan {
    pub host_version: String,
    pub planned: Vec<PlannedPlugin>,
    pub skipped: Vec<SkippedPlugin>,
    /// Always zero: planning never loads a module. Deserialization cannot set it.
    #[serde(skip_deserializing)]
    loaded_modules: usize,
    /// Always false: planning never executes plugin code. Deserialization cannot set it.
    #[serde(skip_deserializing)]
    execution_enabled: bool,
    pub note: String,
}

impl Default for PluginLoadPlan {
    fn default() -> Self {
        Self {
            host_version: String::new(),
            planned: Vec::new(),
            skipped: Vec::new(),
            loaded_modules: 0,
            execution_enabled: false,
            note: "Planning only: no dynamic loading or execution is performed.".into(),
        }
    }
}

impl PluginLoadPlan {
    /// Builds an inert plan. The inert fields are always set internally.
    pub fn new(
        host_version: impl Into<String>,
        planned: Vec<PlannedPlugin>,
        skipped: Vec<SkippedPlugin>,
    ) -> Self {
        Self {
            host_version: host_version.into(),
            planned,
            skipped,
            loaded_modules: 0,
            execution_enabled: false,
            ..Self::default()
        }
    }

    /// Always returns zero; kept as an explicit invariant check for callers.
    pub fn loaded_module_count(&self) -> usize {
        self.loaded_modules
    }

    /// Always returns `false`; planning never executes plugin code.
    pub fn execution_enabled(&self) -> bool {
        self.execution_enabled
    }

    pub fn is_empty(&self) -> bool {
        self.planned.is_empty() && self.skipped.is_empty()
    }

    /// Human-readable plan summary.
    pub fn audit(&self) -> String {
        let mut lines = vec![format!(
            "plugin load plan: host={} planned={} skipped={} loaded_modules={} execution_enabled={}",
            self.host_version,
            self.planned.len(),
            self.skipped.len(),
            self.loaded_modules,
            self.execution_enabled
        )];
        for plugin in &self.planned {
            let caps = plugin
                .granted_capabilities
                .iter()
                .map(Capability::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!(
                "  plan: {} v{} granted=[{caps}]",
                plugin.id, plugin.version
            ));
        }
        for skipped in &self.skipped {
            lines.push(format!("  skip: {} ({})", skipped.id, skipped.reason));
        }
        lines.push(format!("  note: {}", self.note));
        lines.join("\n")
    }
}
