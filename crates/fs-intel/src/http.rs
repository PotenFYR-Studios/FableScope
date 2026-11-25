use crate::error::{IntelError, Result};
use crate::model::UpdateSource;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckResponse {
    pub status_code: u16,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub commit_hash: Option<String>,
    pub body_hash: Option<String>,
    pub content_length: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckDecision {
    Download,
    NotModified,
    NeedFullFetch,
    UnchangedByHash,
    Rejected(String),
}

/// HTTP date matching the `If-Modified-Since` header shape.
pub fn if_modified_since(source: &UpdateSource) -> Option<String> {
    source
        .last_check
        .map(|at| at.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// Decides whether a conditional check warrants a download.
pub fn apply_check_response(source: &UpdateSource, response: &CheckResponse) -> CheckDecision {
    if response.status_code == 304 {
        return CheckDecision::NotModified;
    }
    if !(200..300).contains(&response.status_code) {
        return CheckDecision::Rejected(format!("unexpected status {}", response.status_code));
    }

    if let Some(pinned) = &source.pinned_version {
        let offered = response
            .commit_hash
            .as_ref()
            .or(response.etag.as_ref())
            .or(response.body_hash.as_ref());
        return match offered {
            Some(version) if version == pinned => CheckDecision::NotModified,
            Some(_) => CheckDecision::Rejected("pinned version mismatch".into()),
            None => CheckDecision::NeedFullFetch,
        };
    }

    if let (Some(current), Some(offered)) = (&source.etag, &response.etag) {
        if current == offered {
            return CheckDecision::NotModified;
        }
    }
    if let (Some(current), Some(offered)) = (&source.last_commit, &response.commit_hash) {
        if current == offered {
            return CheckDecision::NotModified;
        }
    }
    if let (Some(since), Some(modified)) = (if_modified_since(source), &response.last_modified) {
        if &since == modified {
            return CheckDecision::NotModified;
        }
    }
    if let (Some(current), Some(offered)) = (&source.last_commit, &response.body_hash) {
        if current == offered {
            return CheckDecision::UnchangedByHash;
        }
    }
    CheckDecision::Download
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StagedVersion {
    pub source_id: String,
    /// Content hash; also used as the immutable version identifier.
    pub version: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub staged_at: DateTime<Utc>,
    pub immutable: bool,
}

impl StagedVersion {
    fn new(source_id: &str, hash: &str, size: u64) -> Self {
        Self {
            source_id: source_id.to_string(),
            version: hash.to_string(),
            path: format!("staging/{source_id}/{hash}"),
            sha256: hash.to_string(),
            size,
            staged_at: Utc::now(),
            immutable: true,
        }
    }

    pub fn is_immutable(&self) -> bool {
        self.immutable && self.path.ends_with(&self.version)
    }
}

/// Verifies a SHA-256 digest and creates an immutable, hash-addressed stage.
pub fn verify_and_stage(
    source: &UpdateSource,
    bytes: &[u8],
    expected_hash: Option<&str>,
) -> Result<StagedVersion> {
    source.validate()?;
    let hash = hex::encode(Sha256::digest(bytes));
    if let Some(expected) = expected_hash {
        if !hash.eq_ignore_ascii_case(expected.trim()) {
            return Err(IntelError::Verification(format!(
                "expected {expected}, got {hash}"
            )));
        }
    }
    Ok(StagedVersion::new(&source.id, &hash, bytes.len() as u64))
}

pub fn stale_warnings(source: &UpdateSource, now: DateTime<Utc>, offline: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if offline {
        warnings.push(format!("{}: offline, serving cached content", source.id));
    }
    let max_age = source.cadence_minutes.saturating_mul(60).saturating_mul(7);
    match source.last_success {
        None => warnings.push(format!("{}: no successful update recorded", source.id)),
        Some(success) => {
            let age = now.signed_duration_since(success).num_seconds().max(0) as u64;
            if age > max_age {
                warnings.push(format!("{}: cached content may be stale", source.id));
            }
        }
    }
    warnings
}
