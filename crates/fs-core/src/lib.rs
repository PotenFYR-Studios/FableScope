use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, FsError>;

#[derive(Debug, Error)]
pub enum FsError {
    #[error("invalid scope: {0}")]
    InvalidScope(String),
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    pub id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

impl Project {
    pub fn new(name: impl Into<String>) -> Result<Self> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(FsError::Validation("project name cannot be empty".into()));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            name,
            created_at: Utc::now(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Url,
    Host,
    Domain,
    Cidr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Target {
    pub kind: TargetKind,
    pub value: String,
}

impl Target {
    pub fn new(kind: TargetKind, value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(FsError::Validation("target value cannot be empty".into()));
        }
        Ok(Self { kind, value })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScopePolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl ScopePolicy {
    pub fn is_allowed(&self, value: &str) -> bool {
        let allowed =
            self.allow.is_empty() || self.allow.iter().any(|a| scope_entry_matches(a, value));
        let denied = self.deny.iter().any(|d| scope_entry_matches(d, value));
        allowed && !denied
    }

    pub fn assert_allowed(&self, value: &str) -> Result<()> {
        if self.is_allowed(value) {
            Ok(())
        } else {
            Err(FsError::InvalidScope(value.to_string()))
        }
    }

    /// Parses text/CSV/comma-separated program scope into a policy.
    pub fn from_program_scope(text: &str) -> Self {
        let mut policy = Self::default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lower = line.to_lowercase();
            let (target, rest) =
                if lower.starts_with("out-of-scope:") || lower.starts_with("exclude:") {
                    (
                        &mut policy.deny,
                        line.split_once(':').map(|(_, r)| r).unwrap_or("").trim(),
                    )
                } else if lower.starts_with("in-scope:")
                    || lower.starts_with("allow:")
                    || lower.starts_with("deny:")
                {
                    let is_deny = lower.starts_with("deny:");
                    let rest = line.split_once(':').map(|(_, r)| r).unwrap_or("").trim();
                    if is_deny {
                        (&mut policy.deny, rest)
                    } else {
                        (&mut policy.allow, rest)
                    }
                } else {
                    (&mut policy.allow, line)
                };
            target.extend(
                rest.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        }
        policy.allow.sort();
        policy.allow.dedup();
        policy.deny.sort();
        policy.deny.dedup();
        policy
    }

    pub fn summary(&self) -> serde_json::Value {
        serde_json::json!({"allow": self.allow, "deny": self.deny})
    }
}

/// Scope entries accept hosts, exact URLs, `*.example.com` suffixes, and IPv4 CIDRs.
fn scope_entry_matches(entry: &str, value: &str) -> bool {
    let entry = entry.trim().to_lowercase();
    let value_l = value.trim().to_lowercase();
    if entry.is_empty() {
        return false;
    }
    if let Some((base, bits)) = entry.split_once('/') {
        if let (Ok(network), Ok(prefix), Ok(ip)) = (
            parse_ipv4(base),
            bits.parse::<u8>(),
            parse_host_ip(&value_l),
        ) {
            if prefix <= 32 {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                return network & mask == ip & mask;
            }
        }
    }
    if entry.starts_with("*.") {
        let suffix = &entry[2..];
        let host = host_of(&value_l);
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    if entry.starts_with("http://") || entry.starts_with("https://") {
        return value_l.starts_with(&entry) || host_of(&value_l) == host_of(&entry);
    }
    let host = host_of(&value_l);
    host == entry
        || value_l == entry
        || value_l.contains(&entry)
        || host.ends_with(&format!(".{entry}"))
}

fn host_of(value: &str) -> String {
    let stripped = value.split_once("://").map(|(_, r)| r).unwrap_or(value);
    let authority = stripped.split('/').next().unwrap_or(stripped);
    authority
        .split('@')
        .last()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or(authority)
        .to_string()
}

fn parse_ipv4(s: &str) -> std::result::Result<u32, ()> {
    let parts: Vec<u8> = s
        .split('.')
        .map(|p| p.parse::<u8>().map_err(|_| ()))
        .collect::<std::result::Result<_, _>>()?;
    if parts.len() != 4 {
        return Err(());
    }
    Ok(u32::from_be_bytes([parts[0], parts[1], parts[2], parts[3]]))
}

fn parse_host_ip(value: &str) -> std::result::Result<u32, ()> {
    parse_ipv4(&host_of(value))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModuleKind {
    Dashboard,
    Recon,
    Web,
    Api,
    Cloud,
    Ad,
    Wifi,
    RedTeam,
    Mobile,
    Passwords,
    Reporting,
    Settings,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModuleDescriptor {
    pub id: String,
    pub kind: ModuleKind,
    pub name: String,
    pub status: String, // planned, scaffolded, implemented
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppEvent {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub kind: String,
    pub project_id: Option<Uuid>,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Domain,
    Subdomain,
    Url,
    Host,
    Ip,
    Service,
    CloudResource,
    MobileApp,
    AdObject,
    WifiNetwork,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Asset {
    pub id: Uuid,
    pub project_id: Uuid,
    pub kind: AssetKind,
    pub value: String,
    pub source: String,
    pub meta: BTreeMap<String, serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdapterRecord {
    pub id: String,
    pub module: String,
    pub name: String,
    pub kind: String,   // cli, api, import, mcp
    pub status: String, // planned, configured, available, disabled
    pub executable: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Job {
    pub id: Uuid,
    pub project_id: Uuid,
    pub kind: String,
    pub state: JobState,
    pub created_at: DateTime<Utc>,
}

impl Job {
    pub fn new(project_id: Uuid, kind: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            project_id,
            kind: kind.into(),
            state: JobState::Queued,
            created_at: Utc::now(),
        }
    }
}

pub fn builtin_modules() -> Vec<ModuleDescriptor> {
    vec![
        ModuleDescriptor { id:"dashboard".into(), kind:ModuleKind::Dashboard, name:"Dashboard".into(), status:"implemented".into(), description:"Overview, jobs, findings, stats, modules".into() },
        ModuleDescriptor { id:"recon".into(), kind:ModuleKind::Recon, name:"Recon".into(), status:"implemented".into(), description:"Scoped probe/fuzz, recon persistence, dedup, asset capture".into() },
        ModuleDescriptor { id:"web".into(), kind:ModuleKind::Web, name:"Web".into(), status:"implemented".into(), description:"Web checklist/tool execution, evidence, findings".into() },
        ModuleDescriptor { id:"api".into(), kind:ModuleKind::Api, name:"API".into(), status:"implemented".into(), description:"API checklist/template seeding and run flow".into() },
        ModuleDescriptor { id:"cloud".into(), kind:ModuleKind::Cloud, name:"Cloud".into(), status:"adapter".into(), description:"Cloud adapter registry/import/export; execution gated by external tools/credentials".into() },
        ModuleDescriptor { id:"ad".into(), kind:ModuleKind::Ad, name:"AD".into(), status:"adapter".into(), description:"AD adapter registry/import/export; execution gated by authorized lab/tools".into() },
        ModuleDescriptor { id:"wifi".into(), kind:ModuleKind::Wifi, name:"WiFi".into(), status:"adapter".into(), description:"WiFi adapter registry/import/export; execution gated by hardware/authorization".into() },
        ModuleDescriptor { id:"redteam".into(), kind:ModuleKind::RedTeam, name:"Red Team".into(), status:"adapter".into(), description:"Red team adapter/planning registry; execution gated by explicit authorization".into() },
        ModuleDescriptor { id:"mobile".into(), kind:ModuleKind::Mobile, name:"Mobile".into(), status:"adapter".into(), description:"Mobile artifact/import adapter registry; execution gated by external tooling".into() },
        ModuleDescriptor { id:"passwords".into(), kind:ModuleKind::Passwords, name:"Passwords".into(), status:"implemented".into(), description:"Hash identification and password policy/audit helpers (non-cracking by default)".into() },
        ModuleDescriptor { id:"reporting".into(), kind:ModuleKind::Reporting, name:"Reporting".into(), status:"implemented".into(), description:"JSON/MD/HTML/CSV/SARIF exports, CVSS, checklist/finding exports".into() },
        ModuleDescriptor { id:"settings".into(), kind:ModuleKind::Settings, name:"Settings".into(), status:"implemented".into(), description:"Config/scope/tool manifests/wordlists/audit".into() },
    ]
}

pub fn builtin_adapters() -> Vec<AdapterRecord> {
    vec![
        AdapterRecord {
            id: "cloud.prowler".into(),
            module: "cloud".into(),
            name: "Prowler".into(),
            kind: "cli".into(),
            status: "planned".into(),
            executable: Some("prowler".into()),
            notes: Some("Authorized cloud posture scan adapter".into()),
        },
        AdapterRecord {
            id: "ad.bloodhound".into(),
            module: "ad".into(),
            name: "BloodHound/SharpHound".into(),
            kind: "import".into(),
            status: "planned".into(),
            executable: None,
            notes: Some(
                "Import AD graph artifacts; collection requires authorized environment".into(),
            ),
        },
        AdapterRecord {
            id: "wifi.aircrack".into(),
            module: "wifi".into(),
            name: "aircrack-ng suite".into(),
            kind: "cli".into(),
            status: "planned".into(),
            executable: Some("aircrack-ng".into()),
            notes: Some("Requires hardware and explicit authorization".into()),
        },
        AdapterRecord {
            id: "redteam.caldera".into(),
            module: "redteam".into(),
            name: "MITRE Caldera".into(),
            kind: "api".into(),
            status: "planned".into(),
            executable: None,
            notes: Some("External orchestrator adapter; gated".into()),
        },
        AdapterRecord {
            id: "mobile.mobsf".into(),
            module: "mobile".into(),
            name: "MobSF".into(),
            kind: "api".into(),
            status: "planned".into(),
            executable: None,
            notes: Some("Import/report adapter".into()),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    NotStarted,
    InProgress,
    Pass,
    Fail,
    Potential,
    FalsePositive,
    NotApplicable,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct OwaspRef {
    pub standard: String, // WSTG, ASVS, API_TOP10, MASTG, MASVS
    pub id: String,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceRef {
    pub id: Uuid,
    pub kind: String, // http_exchange, screenshot, log, oob, command_output
    pub path: Option<String>,
    pub hash: Option<String>,
    pub caption: Option<String>,
    pub created_at: DateTime<Utc>,
    pub metadata: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChecklistItem {
    pub id: Uuid,
    pub project_id: Uuid,
    pub check_id: String, // FS-WEB-001
    pub title: String,
    pub owasp: Vec<OwaspRef>,
    pub status: CheckStatus,
    pub confidence: Option<f32>,
    pub evidence: Vec<EvidenceRef>,
    pub finding_id: Option<Uuid>,
    pub notes: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl ChecklistItem {
    pub fn new(project_id: Uuid, check_id: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            project_id,
            check_id: check_id.into(),
            title: title.into(),
            owasp: vec![],
            status: CheckStatus::NotStarted,
            confidence: None,
            evidence: vec![],
            finding_id: None,
            notes: None,
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: Uuid,
    pub project_id: Uuid,
    pub title: String,
    pub severity: Severity,
    pub description: String,
    pub evidence: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub confidence: Option<f32>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub source_check_id: Option<String>,
    #[serde(default)]
    pub source_tool_run_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl Finding {
    pub fn new(project_id: Uuid, title: impl Into<String>, severity: Severity) -> Result<Self> {
        let title = title.into();
        if title.trim().is_empty() {
            return Err(FsError::Validation("finding title cannot be empty".into()));
        }
        Ok(Self {
            id: Uuid::new_v4(),
            project_id,
            title,
            severity,
            description: String::new(),
            evidence: BTreeMap::new(),
            confidence: None,
            status: Some("candidate".into()),
            correlation_id: None,
            source_check_id: None,
            source_tool_run_id: None,
            created_at: Utc::now(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Auditor,
    Operator,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    JobsView,
    JobsStart,
    JobsStop,
    FindingsView,
    FindingsWrite,
    ReportsExport,
    ToolsRun,
    SettingsWrite,
    AuditView,
    ApiManage,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::JobsView => "jobs:view",
            Self::JobsStart => "jobs:start",
            Self::JobsStop => "jobs:stop",
            Self::FindingsView => "findings:view",
            Self::FindingsWrite => "findings:write",
            Self::ReportsExport => "reports:export",
            Self::ToolsRun => "tools:run",
            Self::SettingsWrite => "settings:write",
            Self::AuditView => "audit:view",
            Self::ApiManage => "api:manage",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Actor {
    pub id: String,
    pub name: String,
    pub roles: Vec<Role>,
}

impl Actor {
    pub fn new(id: impl Into<String>, name: impl Into<String>, roles: Vec<Role>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            roles,
        }
    }

    pub fn local_admin() -> Self {
        Self::new("local", "local-operator", vec![Role::Admin])
    }

    pub fn has_permission(&self, permission: Permission) -> bool {
        self.roles.iter().any(|role| role_allows(*role, permission))
    }

    pub fn require(&self, permission: Permission) -> Result<()> {
        if self.has_permission(permission) {
            Ok(())
        } else {
            Err(FsError::Forbidden(format!(
                "{} lacks {}",
                self.name,
                permission.as_str()
            )))
        }
    }
}

fn role_allows(role: Role, permission: Permission) -> bool {
    match role {
        Role::Admin => true,
        Role::Operator => matches!(
            permission,
            Permission::JobsView
                | Permission::JobsStart
                | Permission::JobsStop
                | Permission::FindingsView
                | Permission::FindingsWrite
                | Permission::ReportsExport
                | Permission::ToolsRun
        ),
        Role::Auditor => matches!(
            permission,
            Permission::JobsView
                | Permission::FindingsView
                | Permission::ReportsExport
                | Permission::AuditView
        ),
        Role::Viewer => matches!(permission, Permission::JobsView | Permission::FindingsView),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuthorizationRecord {
    pub id: Uuid,
    pub project_id: Uuid,
    pub scope: ScopePolicy,
    pub authorized_by: String,
    pub authorization_ref: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub constraints: BTreeMap<String, serde_json::Value>,
    pub revoked: bool,
}

impl AuthorizationRecord {
    pub fn new(
        project_id: Uuid,
        authorized_by: impl Into<String>,
        authorization_ref: impl Into<String>,
        scope: ScopePolicy,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            project_id,
            scope,
            authorized_by: authorized_by.into(),
            authorization_ref: authorization_ref.into(),
            created_at: Utc::now(),
            expires_at: None,
            constraints: BTreeMap::new(),
            revoked: false,
        }
    }

    pub fn is_active(&self) -> bool {
        !self.revoked && self.expires_at.map(|at| at > Utc::now()).unwrap_or(true)
    }

    /// Validate that a record is usable for a live action. An empty allow list
    /// is normally interpreted as "allow everything" by `ScopePolicy`, so live
    /// callers must reject it explicitly.
    pub fn validate_for_live_use(&self) -> Result<()> {
        if self.authorized_by.trim().is_empty() {
            return Err(FsError::Validation("authorized_by is required".into()));
        }
        if self.authorization_ref.trim().is_empty() {
            return Err(FsError::Validation("authorization_ref is required".into()));
        }
        if self.scope.allow.is_empty() {
            return Err(FsError::Validation(
                "at least one explicit allow scope entry is required".into(),
            ));
        }
        if self
            .scope
            .allow
            .iter()
            .chain(self.scope.deny.iter())
            .any(|entry| entry.trim().is_empty())
        {
            return Err(FsError::Validation("scope entries cannot be empty".into()));
        }
        Ok(())
    }

    pub fn assert_active(&self, target: &str) -> Result<()> {
        if !self.is_active() {
            return Err(FsError::Unauthorized(
                "authorization is expired or revoked".into(),
            ));
        }
        self.scope.assert_allowed(target)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RetestRecord {
    pub id: Uuid,
    pub finding_id: Uuid,
    pub project_id: Uuid,
    pub status: String,
    pub notes: Option<String>,
    pub evidence_ids: Vec<Uuid>,
    pub retested_by: String,
    pub created_at: DateTime<Utc>,
}

impl RetestRecord {
    pub fn new(
        finding_id: Uuid,
        project_id: Uuid,
        status: impl Into<String>,
        retested_by: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            finding_id,
            project_id,
            status: status.into(),
            notes: None,
            evidence_ids: vec![],
            retested_by: retested_by.into(),
            created_at: Utc::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_policy_allows_and_denies() {
        let scope = ScopePolicy {
            allow: vec!["example.com".into()],
            deny: vec!["admin.example.com".into()],
        };
        assert!(scope.is_allowed("https://api.example.com"));
        assert!(!scope.is_allowed("https://admin.example.com"));
        assert!(!scope.is_allowed("https://other.com"));
    }

    #[test]
    fn project_requires_name() {
        let err = Project::new("  ").unwrap_err();
        assert!(matches!(err, FsError::Validation(_)));
    }

    #[test]
    fn scope_handles_wildcards_cidrs_and_urls() {
        let scope = ScopePolicy {
            allow: vec!["*.example.com".into(), "10.0.0.0/24".into()],
            deny: vec!["admin.example.com".into()],
        };
        assert!(scope.is_allowed("https://api.example.com/path"));
        assert!(scope.is_allowed("http://10.0.0.42:8080"));
        assert!(!scope.is_allowed("https://admin.example.com"));
        assert!(!scope.is_allowed("http://10.1.0.1"));
        assert!(!scope.is_allowed("https://example.org"));
    }

    #[test]
    fn program_scope_parser_splits_sections() {
        let scope = ScopePolicy::from_program_scope(
            "# program\nIn-Scope: example.com, *.example.net\nOut-of-Scope: admin.example.com\n10.0.0.0/24\n",
        );
        assert!(scope.is_allowed("https://www.example.net"));
        assert!(!scope.is_allowed("https://admin.example.com"));
        assert!(scope.is_allowed("http://10.0.0.9"));
    }

    #[test]
    fn roles_enforce_permissions() {
        let viewer = Actor::new("v", "viewer", vec![Role::Viewer]);
        assert!(viewer.require(Permission::FindingsView).is_ok());
        assert!(matches!(
            viewer.require(Permission::ToolsRun),
            Err(FsError::Forbidden(_))
        ));
        let admin = Actor::local_admin();
        assert!(admin.require(Permission::ApiManage).is_ok());
    }

    #[test]
    fn authorization_record_blocks_expired_or_revoked() {
        let pid = uuid::Uuid::new_v4();
        let mut record = AuthorizationRecord::new(
            pid,
            "client",
            "ROE-1",
            ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec![],
            },
        );
        assert!(record.assert_active("https://example.com").is_ok());
        record.revoked = true;
        assert!(matches!(
            record.assert_active("https://example.com"),
            Err(FsError::Unauthorized(_))
        ));
    }
}
