use crate::auth::{AuthContext, Permission};
use crate::error::{ApiError, Result};
use chrono::{DateTime, Utc};
use fs_core::{
    AppEvent, CheckStatus, ChecklistItem, Finding, Job, JobState, ModuleDescriptor, Severity,
    builtin_modules,
};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Health {
    pub status: String,
    pub service: String,
    pub version: String,
    pub uptime_seconds: u64,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Stats {
    pub jobs_total: usize,
    pub jobs_running: usize,
    pub findings_total: usize,
    pub checklist_total: usize,
    pub modules_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateJobRequest {
    pub project_id: Uuid,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChecklistUpdate {
    pub status: CheckStatus,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ReportFormat {
    Json,
    Markdown,
    Csv,
}

impl ReportFormat {
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "json" | "" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "csv" => Ok(Self::Csv),
            other => Err(ApiError::BadRequest(format!(
                "unsupported report format: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "markdown",
            Self::Csv => "csv",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
            Self::Csv => "csv",
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ReportExport {
    pub format: String,
    pub file_name: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct WordlistInfo {
    pub id: String,
    pub name: String,
    pub entries: u64,
    pub source: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub limit: usize,
}

/// Operations exposed by the local management API. Implementations are
/// responsible for calling `auth.require(...)` so that RBAC is enforced even
/// when a service is used without the HTTP router.
pub trait Service: Send + Sync {
    fn health(&self, auth: &AuthContext) -> Result<Health>;
    fn modules(&self, auth: &AuthContext) -> Result<Vec<ModuleDescriptor>>;
    fn list_jobs(&self, auth: &AuthContext) -> Result<Vec<Job>>;
    fn create_job(&self, auth: &AuthContext, request: CreateJobRequest) -> Result<Job>;
    fn cancel_job(&self, auth: &AuthContext, id: Uuid) -> Result<Job>;
    fn stats(&self, auth: &AuthContext) -> Result<Stats>;
    fn list_findings(&self, auth: &AuthContext) -> Result<Vec<Finding>>;
    fn list_checklist(&self, auth: &AuthContext) -> Result<Vec<ChecklistItem>>;
    fn update_checklist(
        &self,
        auth: &AuthContext,
        id: Uuid,
        update: ChecklistUpdate,
    ) -> Result<ChecklistItem>;
    fn export_report(&self, auth: &AuthContext, format: ReportFormat) -> Result<ReportExport>;
    fn list_wordlists(&self, auth: &AuthContext) -> Result<Vec<WordlistInfo>>;
    fn list_audit(&self, auth: &AuthContext, filter: AuditFilter) -> Result<Vec<AuditEntry>>;
    fn events(&self, auth: &AuthContext) -> Result<Vec<AppEvent>>;
}

#[derive(Default)]
struct DemoState {
    jobs: Vec<Job>,
    findings: Vec<Finding>,
    checklist: Vec<ChecklistItem>,
    wordlists: Vec<WordlistInfo>,
    audit: Vec<AuditEntry>,
    events: Vec<AppEvent>,
    started_at: DateTime<Utc>,
}

/// In-memory service used by tests and desktop previews.
pub struct DemoService {
    state: Mutex<DemoState>,
}

impl Default for DemoService {
    fn default() -> Self {
        Self::new()
    }
}

impl DemoService {
    pub fn new() -> Self {
        let project_id =
            Uuid::parse_str("11111111-1111-4111-8111-111111111111").expect("static project uuid");
        let mut finding = Finding::new(project_id, "Reflected XSS in search", Severity::High)
            .expect("static finding");
        finding.description = "User input is reflected without encoding.".into();
        finding
            .evidence
            .insert("cwe".into(), serde_json::json!("CWE-79"));
        finding
            .evidence
            .insert("owasp".into(), serde_json::json!("WSTG-INPV-05"));

        let mut second = Finding::new(project_id, "Missing security header", Severity::Low)
            .expect("static finding");
        second.description = "X-Content-Type-Options is absent.".into();

        let mut check = ChecklistItem::new(project_id, "FS-WEB-001", "Input validation");
        check.status = CheckStatus::InProgress;
        check.notes = Some("Review search endpoint".into());

        let state = DemoState {
            jobs: Vec::new(),
            findings: vec![finding, second],
            checklist: vec![check],
            wordlists: vec![
                WordlistInfo {
                    id: "common-paths".into(),
                    name: "Common paths".into(),
                    entries: 4_288,
                    source: "bundled".into(),
                    enabled: true,
                },
                WordlistInfo {
                    id: "api-routes".into(),
                    name: "API routes".into(),
                    entries: 1_024,
                    source: "community".into(),
                    enabled: true,
                },
            ],
            audit: Vec::new(),
            events: Vec::new(),
            started_at: Utc::now(),
        };
        Self {
            state: Mutex::new(state),
        }
    }

    fn record(
        &self,
        state: &mut DemoState,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
    ) {
        let now = Utc::now();
        state.audit.push(AuditEntry {
            id: Uuid::new_v4(),
            at: now,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            outcome: outcome.to_string(),
        });
        state.events.push(AppEvent {
            id: Uuid::new_v4(),
            at: now,
            kind: action.to_string(),
            project_id: None,
            payload: serde_json::json!({
                "actor": actor,
                "target": target,
                "outcome": outcome,
            }),
        });
    }

    fn render_report(state: &DemoState, format: ReportFormat) -> String {
        match format {
            ReportFormat::Json => serde_json::to_string_pretty(&serde_json::json!({
                "generated_at": Utc::now().to_rfc3339(),
                "summary": {
                    "finding_count": state.findings.len(),
                    "checklist_count": state.checklist.len(),
                },
                "findings": state.findings,
                "checklist": state.checklist,
            }))
            .unwrap_or_else(|_| "{}".into()),
            ReportFormat::Markdown => {
                let mut out = String::from("# FableScope Report\n\n## Findings\n\n");
                for finding in &state.findings {
                    out.push_str(&format!(
                        "- **{}** ({:?}) — {}\n",
                        finding.title, finding.severity, finding.description
                    ));
                }
                out.push_str("\n## Checklist\n\n");
                for item in &state.checklist {
                    out.push_str(&format!("- {} — {:?}\n", item.check_id, item.status));
                }
                out
            }
            ReportFormat::Csv => {
                let mut out = String::from("id,title,severity,description\n");
                for finding in &state.findings {
                    let clean = |value: &str| value.replace('"', "\"\"").replace('\n', " ");
                    out.push_str(&format!(
                        "\"{}\",\"{}\",\"{:?}\",\"{}\"\n",
                        finding.id,
                        clean(&finding.title),
                        finding.severity,
                        clean(&finding.description)
                    ));
                }
                out
            }
        }
    }
}

impl Service for DemoService {
    fn health(&self, _auth: &AuthContext) -> Result<Health> {
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(Health {
            status: "ok".into(),
            service: "fs-api".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_seconds: Utc::now()
                .signed_duration_since(state.started_at)
                .num_seconds()
                .max(0) as u64,
            checked_at: Utc::now(),
        })
    }

    fn modules(&self, auth: &AuthContext) -> Result<Vec<ModuleDescriptor>> {
        auth.require(Permission::JobsView)?;
        Ok(builtin_modules())
    }

    fn list_jobs(&self, auth: &AuthContext) -> Result<Vec<Job>> {
        auth.require(Permission::JobsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(state.jobs.clone())
    }

    fn create_job(&self, auth: &AuthContext, request: CreateJobRequest) -> Result<Job> {
        auth.require(Permission::JobsStart)?;
        if request.kind.trim().is_empty() {
            return Err(ApiError::BadRequest("job kind cannot be empty".into()));
        }
        if request.project_id.is_nil() {
            return Err(ApiError::BadRequest("project_id cannot be nil".into()));
        }
        let job = Job::new(request.project_id, request.kind);
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        self.record(
            &mut state,
            &auth.subject,
            "job.create",
            &job.id.to_string(),
            "created",
        );
        state.jobs.push(job.clone());
        Ok(job)
    }

    fn cancel_job(&self, auth: &AuthContext, id: Uuid) -> Result<Job> {
        auth.require(Permission::JobsStop)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        let job = state
            .jobs
            .iter_mut()
            .find(|job| job.id == id)
            .ok_or_else(|| ApiError::NotFound(format!("job {id}")))?;
        if matches!(
            job.state,
            JobState::Completed | JobState::Failed | JobState::Cancelled
        ) {
            return Err(ApiError::BadRequest(
                "job is already in a terminal state".into(),
            ));
        }
        job.state = JobState::Cancelled;
        let cancelled = job.clone();
        self.record(
            &mut state,
            &auth.subject,
            "job.cancel",
            &id.to_string(),
            "cancelled",
        );
        Ok(cancelled)
    }

    fn stats(&self, auth: &AuthContext) -> Result<Stats> {
        auth.require(Permission::JobsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(Stats {
            jobs_total: state.jobs.len(),
            jobs_running: state
                .jobs
                .iter()
                .filter(|job| job.state == JobState::Running)
                .count(),
            findings_total: state.findings.len(),
            checklist_total: state.checklist.len(),
            modules_total: builtin_modules().len(),
        })
    }

    fn list_findings(&self, auth: &AuthContext) -> Result<Vec<Finding>> {
        auth.require(Permission::FindingsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(state.findings.clone())
    }

    fn list_checklist(&self, auth: &AuthContext) -> Result<Vec<ChecklistItem>> {
        auth.require(Permission::FindingsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(state.checklist.clone())
    }

    fn update_checklist(
        &self,
        auth: &AuthContext,
        id: Uuid,
        update: ChecklistUpdate,
    ) -> Result<ChecklistItem> {
        auth.require(Permission::FindingsWrite)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        let item = state
            .checklist
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| ApiError::NotFound(format!("checklist item {id}")))?;
        item.status = update.status;
        item.notes = update.notes;
        item.updated_at = Utc::now();
        let updated = item.clone();
        self.record(
            &mut state,
            &auth.subject,
            "checklist.update",
            &id.to_string(),
            "updated",
        );
        Ok(updated)
    }

    fn export_report(&self, auth: &AuthContext, format: ReportFormat) -> Result<ReportExport> {
        auth.require(Permission::ReportsExport)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        self.record(
            &mut state,
            &auth.subject,
            "report.export",
            "all",
            "exported",
        );
        Ok(ReportExport {
            format: format.as_str().to_string(),
            file_name: format!("fablescope-report.{}", format.extension()),
            content: Self::render_report(&state, format),
        })
    }

    fn list_wordlists(&self, auth: &AuthContext) -> Result<Vec<WordlistInfo>> {
        auth.require(Permission::JobsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(state.wordlists.clone())
    }

    fn list_audit(&self, auth: &AuthContext, filter: AuditFilter) -> Result<Vec<AuditEntry>> {
        auth.require(Permission::AuditView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        let limit = if filter.limit == 0 { 100 } else { filter.limit };
        Ok(state
            .audit
            .iter()
            .filter(|entry| {
                filter
                    .actor
                    .as_ref()
                    .map(|actor| entry.actor == *actor)
                    .unwrap_or(true)
                    && filter
                        .action
                        .as_ref()
                        .map(|action| entry.action == *action)
                        .unwrap_or(true)
            })
            .rev()
            .take(limit)
            .cloned()
            .collect())
    }

    fn events(&self, auth: &AuthContext) -> Result<Vec<AppEvent>> {
        auth.require(Permission::JobsView)?;
        let state = self
            .state
            .lock()
            .map_err(|_| ApiError::Service("state poisoned".into()))?;
        Ok(state.events.clone())
    }
}
