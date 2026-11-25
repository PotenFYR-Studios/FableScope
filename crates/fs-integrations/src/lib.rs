//! Webhooks, issue-tracker adapters and import/export helpers for FableScope.
//!
//! Everything in this crate is pure: dispatch builds signed requests and
//! delivery records, tracker adapters produce previews, and exports render
//! strings. No network client is required, so tests stay deterministic.

mod delivery;
mod error;
mod export;
mod import;
mod redaction;
mod tracker;
mod webhook;

pub use delivery::{
    DeliveryPolicy, DeliveryReview, RetrySchedule, ReviewAction, ReviewEvent, ReviewState,
};
pub use error::{IntegrationError, Result};
pub use export::{EvidenceBundleManifest, EvidenceFile, SiemFormat, build_manifest, siem_export};
pub use import::{
    ImportFormat, ImportOptions, enrichment_summary, import_findings, parse_severity,
};
pub use redaction::Redaction;
pub use tracker::{
    TrackerConfig, TrackerFields, TrackerKind, TrackerPayload, TrackerPreview, cvss_from_finding,
    cwe_from_finding, map_finding, owasp_from_finding, preview_finding, render_template,
    sign_request,
};
pub use webhook::{
    DeliveryOutcome, DeliveryRecord, DeliveryState, RetryPolicy, SignedRequest, WebhookDispatcher,
    WebhookEvent, WebhookTarget, hmac_sha256, sign_payload,
};

#[cfg(test)]
mod tests;
