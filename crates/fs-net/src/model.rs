//! Normalized service records, scan plans/reports and finding promotion.

use crate::error::{Result, ScanError};
use chrono::{DateTime, Utc};
use fs_core::{Finding, ScopePolicy, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("udp") {
            Self::Udp
        } else {
            Self::Tcp
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    Unknown,
}

impl PortState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Filtered => "filtered",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Self {
        let v = value.to_ascii_lowercase();
        if v.starts_with("open") {
            Self::Open
        } else if v == "closed" {
            Self::Closed
        } else if v.contains("filtered") {
            Self::Filtered
        } else {
            Self::Unknown
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self> {
        if start == 0 || end == 0 || start > end {
            return Err(ScanError::InvalidPortRange(start, end));
        }
        Ok(Self { start, end })
    }

    pub fn ports(&self) -> Vec<u16> {
        (self.start..=self.end).collect()
    }
}

/// Commonly observed service ports (safe connect checks only).
pub const COMMON_PORTS: [u16; 24] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521,
    3306, 3389, 5432, 8080, 8443,
];

/// Ordered nmap-style popular TCP ports; `Top100` uses the first 100.
pub const TOP_PORTS: &[u16] = &[
    1, 7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 82, 83, 84, 85, 88, 89, 90, 99, 110, 111,
    113, 119, 123, 135, 137, 138, 139, 143, 161, 179, 199, 389, 427, 443, 445, 465, 512, 513, 514,
    515, 526, 530, 531, 532, 540, 548, 554, 555, 587, 593, 623, 626, 631, 636, 873, 902, 989, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1433, 1434, 1720, 1723, 1883, 1900, 2000, 2001, 2049,
    2121, 2181, 2375, 3128, 3268, 3306, 3389, 4443, 4444, 5060, 5432, 5601, 5631, 5632, 5900, 5901,
    5984, 6000, 6379, 6443, 6666, 7000, 7070, 8000, 8008, 8069, 8080, 8081, 8443, 8888, 9000, 9090,
    9200, 10000, 11211, 27017,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PortSelection {
    Top100,
    Common,
    Custom(Vec<u16>),
    Ranges(Vec<PortRange>),
}

impl Default for PortSelection {
    fn default() -> Self {
        Self::Common
    }
}

impl PortSelection {
    /// Expand to a sorted, deduplicated list of unique ports.
    pub fn expand(&self) -> Vec<u16> {
        let mut ports = match self {
            Self::Top100 => TOP_PORTS.iter().copied().take(100).collect(),
            Self::Common => COMMON_PORTS.to_vec(),
            Self::Custom(ports) => ports.clone(),
            Self::Ranges(ranges) => ranges.iter().flat_map(|r| r.ports()).collect(),
        };
        ports.retain(|p| *p > 0);
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub concurrency: usize,
    pub tokens_per_second: u32,
    pub jitter_ms: u64,
    pub connect_timeout_ms: u64,
    pub probe_http: bool,
    pub http_timeout_ms: u64,
    pub user_agent: String,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            concurrency: 10,
            tokens_per_second: 5,
            jitter_ms: 25,
            connect_timeout_ms: 1_500,
            probe_http: false,
            http_timeout_ms: 2_000,
            user_agent: "FableScope/0.1 (safe connect scan)".into(),
        }
    }
}

impl ScanOptions {
    pub fn validate(&self) -> Result<()> {
        if self.concurrency == 0 {
            return Err(ScanError::InvalidOptions("concurrency must be > 0".into()));
        }
        if self.tokens_per_second == 0 {
            return Err(ScanError::InvalidOptions(
                "tokens_per_second must be > 0".into(),
            ));
        }
        if self.connect_timeout_ms == 0 || self.http_timeout_ms == 0 {
            return Err(ScanError::InvalidOptions("timeouts must be > 0".into()));
        }
        Ok(())
    }

    /// Derive conservative defaults from workspace scan settings. Safe mode
    /// disables banner probing; no setting can enable raw sockets or payloads.
    pub fn from_scan_defaults(defaults: &fs_config::ScanDefaults) -> Self {
        Self {
            concurrency: defaults.concurrency.max(1) as usize,
            tokens_per_second: defaults.rps.max(1),
            connect_timeout_ms: defaults.timeout_ms.max(1),
            probe_http: !defaults.safe_mode,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanPlan {
    pub id: Uuid,
    pub project_id: Uuid,
    pub scope: ScopePolicy,
    pub targets: Vec<String>,
    pub ports: PortSelection,
    pub options: ScanOptions,
    pub created_at: DateTime<Utc>,
}

impl ScanPlan {
    pub fn new(project_id: Uuid, scope: ScopePolicy, targets: Vec<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            project_id,
            scope,
            targets,
            ports: PortSelection::default(),
            options: ScanOptions::default(),
            created_at: Utc::now(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.targets.is_empty() {
            return Err(ScanError::InvalidOptions("no targets configured".into()));
        }
        self.options.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Provenance {
    pub tool: String,
    pub source_ref: Option<String>,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub id: Uuid,
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    /// Redacted, single-line banner only.
    pub banner: Option<String>,
    pub source: String,
    pub provenance: Provenance,
    pub correlation_id: String,
    pub confidence: f32,
    pub observed_at: DateTime<Utc>,
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl ServiceRecord {
    pub fn new(host: impl Into<String>, port: u16, source: impl Into<String>) -> Self {
        let host = host.into();
        let source = source.into();
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            correlation_id: format!("fs-net:{host}:{port}"),
            host,
            port,
            protocol: Protocol::Tcp,
            state: PortState::Unknown,
            service: None,
            product: None,
            version: None,
            banner: None,
            provenance: Provenance {
                tool: source.clone(),
                source_ref: None,
                observed_at: now,
            },
            source,
            confidence: 0.6,
            observed_at: now,
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_state(mut self, state: PortState) -> Self {
        self.state = state;
        self
    }

    pub fn with_service(mut self, service: Option<String>) -> Self {
        self.service = service;
        self
    }

    pub fn with_banner(mut self, banner: Option<String>) -> Self {
        self.banner = banner.map(|b| crate::redaction::redact_banner(&b));
        self
    }

    /// Stable hash for correlation across tools without exposing raw evidence.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!(
            "{}|{}|{}|{}",
            self.host.to_ascii_lowercase(),
            self.port,
            self.protocol.as_str(),
            self.service.as_deref().unwrap_or("")
        ));
        hex::encode(hasher.finalize())
    }

    /// Promote an observed service to an fs-core finding candidate with evidence.
    pub fn promote_to_finding(&self, project_id: Uuid) -> Result<Finding> {
        let mut finding = Finding::new(
            project_id,
            format!(
                "Open {} port {}:{}",
                self.protocol.as_str(),
                self.host,
                self.port
            ),
            Severity::Info,
        )?;
        finding.description = format!(
            "Scope-guarded discovery observed {} on {}:{} via {}.",
            self.service.as_deref().unwrap_or("unknown service"),
            self.host,
            self.port,
            self.source
        );
        finding
            .evidence
            .insert("host".into(), serde_json::json!(self.host));
        finding
            .evidence
            .insert("port".into(), serde_json::json!(self.port));
        finding
            .evidence
            .insert("protocol".into(), serde_json::json!(self.protocol.as_str()));
        finding
            .evidence
            .insert("state".into(), serde_json::json!(self.state.as_str()));
        finding
            .evidence
            .insert("source".into(), serde_json::json!(self.source));
        finding.evidence.insert(
            "source_tool".into(),
            serde_json::json!(self.provenance.tool),
        );
        finding.evidence.insert(
            "observed_at".into(),
            serde_json::json!(self.observed_at.to_rfc3339()),
        );
        finding.evidence.insert(
            "correlation_id".into(),
            serde_json::json!(self.correlation_id),
        );
        finding
            .evidence
            .insert("fingerprint".into(), serde_json::json!(self.fingerprint()));
        if let Some(banner) = &self.banner {
            finding
                .evidence
                .insert("banner".into(), serde_json::json!(banner));
        }
        finding.confidence = Some(self.confidence);
        finding.correlation_id = Some(self.correlation_id.clone());
        Ok(finding)
    }
}

/// Deduplicate by host + port, retaining the most confident/latest record and
/// noting the other tools that observed it.
pub fn dedup_records(records: Vec<ServiceRecord>) -> Vec<ServiceRecord> {
    let mut by_key: BTreeMap<(String, u16), ServiceRecord> = BTreeMap::new();
    let mut sources: BTreeMap<(String, u16), Vec<String>> = BTreeMap::new();
    for record in records {
        let key = (record.host.to_ascii_lowercase(), record.port);
        let source = record.provenance.tool.clone();
        let seen = sources.entry(key.clone()).or_default();
        if !seen.contains(&source) {
            seen.push(source);
        }
        match by_key.get_mut(&key) {
            Some(existing) => {
                let replace = record.confidence > existing.confidence
                    || (record.confidence == existing.confidence
                        && record.observed_at > existing.observed_at);
                if replace {
                    *existing = record;
                }
            }
            None => {
                by_key.insert(key, record);
            }
        }
    }
    by_key
        .into_iter()
        .map(|(key, mut record)| {
            let other_sources: Vec<serde_json::Value> = sources
                .get(&key)
                .map(|all| {
                    all.iter()
                        .filter(|s| **s != record.provenance.tool)
                        .map(|s| serde_json::json!(s))
                        .collect()
                })
                .unwrap_or_default();
            record
                .metadata
                .insert("also_seen_by".into(), serde_json::json!(other_sources));
            record
        })
        .collect()
}

pub fn promote_findings(records: &[ServiceRecord], project_id: Uuid) -> Result<Vec<Finding>> {
    records
        .iter()
        .filter(|r| r.state == PortState::Open)
        .map(|r| r.promote_to_finding(project_id))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub id: Uuid,
    pub plan_id: Uuid,
    pub records: Vec<ServiceRecord>,
    pub errors: Vec<String>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub cancelled: bool,
}

impl ScanReport {
    pub fn open_ports(&self) -> Vec<(String, u16)> {
        self.records
            .iter()
            .filter(|r| r.state == PortState::Open)
            .map(|r| (r.host.clone(), r.port))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_selection_expands_and_dedups() {
        assert_eq!(PortSelection::Top100.expand().len(), 100);
        assert_eq!(PortSelection::Common.expand(), COMMON_PORTS);
        assert_eq!(
            PortSelection::Custom(vec![443, 80, 443]).expand(),
            vec![80, 443]
        );
        let ranges = PortSelection::Ranges(vec![
            PortRange::new(80, 82).unwrap(),
            PortRange::new(81, 83).unwrap(),
        ]);
        assert_eq!(ranges.expand(), vec![80, 81, 82, 83]);
        assert!(PortRange::new(100, 50).is_err());
    }

    #[test]
    fn scan_options_validate_and_derive_from_config() {
        assert!(ScanOptions::default().validate().is_ok());
        let mut options = ScanOptions::default();
        options.tokens_per_second = 0;
        assert!(options.validate().is_err());
        let mut defaults = fs_config::ScanDefaults::default();
        defaults.concurrency = 3;
        defaults.rps = 7;
        defaults.safe_mode = true;
        let derived = ScanOptions::from_scan_defaults(&defaults);
        assert_eq!(derived.concurrency, 3);
        assert_eq!(derived.tokens_per_second, 7);
        assert!(!derived.probe_http);
    }

    #[test]
    fn dedup_prefers_confidence_and_records_provenance() {
        let mut first = ServiceRecord::new("192.0.2.1", 80, "masscan");
        first.confidence = 0.7;
        let mut second = ServiceRecord::new("192.0.2.1", 80, "nmap_xml");
        second.confidence = 0.95;
        let deduped = dedup_records(vec![first, second]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].source, "nmap_xml");
        let also = deduped[0].metadata["also_seen_by"].as_array().unwrap();
        assert!(also.iter().any(|v| v == "masscan"));
    }

    #[test]
    fn finding_promotion_carries_evidence() {
        let mut record = ServiceRecord::new("192.0.2.1", 443, "nmap_xml");
        record.state = PortState::Open;
        record.service = Some("https".into());
        record.banner = Some("HTTP/1.1 200 OK".into());
        let finding = record.promote_to_finding(Uuid::new_v4()).unwrap();
        assert_eq!(finding.severity, Severity::Info);
        assert_eq!(finding.evidence["port"], 443);
        assert_eq!(
            finding.correlation_id.as_deref(),
            Some(record.correlation_id.as_str())
        );
        assert!(finding.evidence.contains_key("fingerprint"));

        let findings = promote_findings(&[record], Uuid::new_v4()).unwrap();
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn scan_plan_requires_targets() {
        let plan = ScanPlan::new(Uuid::new_v4(), ScopePolicy::default(), Vec::new());
        assert!(plan.validate().is_err());
    }

    #[test]
    fn plan_and_report_roundtrip_through_json() {
        let plan = ScanPlan::new(
            Uuid::new_v4(),
            ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec![],
            },
            vec!["example.com".into()],
        );
        let json = serde_json::to_string(&plan).unwrap();
        let restored: ScanPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.targets, plan.targets);
        assert_eq!(restored.ports, plan.ports);
    }

    #[test]
    fn protocol_and_state_parse() {
        assert_eq!(Protocol::parse("UDP"), Protocol::Udp);
        assert_eq!(PortState::parse("open|filtered"), PortState::Open);
        assert_eq!(PortState::parse("filtered"), PortState::Filtered);
        assert_eq!(PortState::parse("weird"), PortState::Unknown);
    }
}
