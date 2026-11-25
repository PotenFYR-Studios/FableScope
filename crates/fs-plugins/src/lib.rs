//! Signed plugin manifests and capability negotiation.
//!
//! This crate verifies declarative manifests, negotiates capabilities against
//! a host context, and produces **planning-only** load plans. It deliberately
//! does not implement dynamic loading or execution: every plan reports zero
//! loaded modules.

mod error;
mod manifest;
mod plan;
mod registry;

pub use error::{PluginError, Result};
pub use manifest::{
    Capability, CompatibilityReport, HostContext, PluginManifest, Signature, Version, sign_bytes,
    verify_manifest,
};
pub use plan::{PlannedPlugin, PluginLoadPlan, SkippedPlugin};
pub use registry::{PluginRegistry, PluginSummary, RegisteredPlugin};

#[cfg(test)]
mod tests;
