use crate::error::{IntelError, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Checklists,
    Skills,
    Wordlists,
    ToolBundles,
    CveFeeds,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Checklists => "checklists",
            Self::Skills => "skills",
            Self::Wordlists => "wordlists",
            Self::ToolBundles => "tool_bundles",
            Self::CveFeeds => "cve_feeds",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateSource {
    pub id: String,
    pub kind: SourceKind,
    pub url: String,
    pub cadence_minutes: u64,
    pub enabled: bool,
    pub etag: Option<String>,
    pub last_commit: Option<String>,
    pub last_check: Option<DateTime<Utc>>,
    pub last_success: Option<DateTime<Utc>>,
    pub pinned_version: Option<String>,
}

impl UpdateSource {
    pub fn new(
        id: impl Into<String>,
        kind: SourceKind,
        url: impl Into<String>,
        cadence_minutes: u64,
    ) -> Self {
        Self {
            id: id.into(),
            kind,
            url: url.into(),
            cadence_minutes,
            enabled: true,
            etag: None,
            last_commit: None,
            last_check: None,
            last_success: None,
            pinned_version: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(IntelError::Invalid("source id cannot be empty".into()));
        }
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err(IntelError::Invalid("source URL must be http(s)".into()));
        }
        if self.cadence_minutes == 0 {
            return Err(IntelError::Invalid("cadence must be > 0".into()));
        }
        Ok(())
    }
}
