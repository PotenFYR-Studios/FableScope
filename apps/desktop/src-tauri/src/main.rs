#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use fs_adapters::AdapterRegistry;
use fs_ai::{
    AiRequest, AiRuntime, CompletionContext, EgressPolicy, RoutingConfig, Scope,
    provider_from_config,
};
use fs_api::{ApiConfig, ApiResponse, ApiRouter, DemoService};
use fs_browser::{RecordedFlow, ReplayEngine, ReplayPlan};
use fs_bus::{BusEvent, EventBus, EventFilter, JobHandle, JobManager};
use fs_checklists::{builtin_templates, builtin_web_minimal, instantiate};
use fs_config::{AiProviderKind, AiProviderProfile, WorkspaceConfig};
use fs_core::{JobState, Project, ScopePolicy, Severity, builtin_adapters, builtin_modules};
use fs_http::{HttpClient, HttpPolicy, HttpRequestSpec};
use fs_integrations::{TrackerConfig, WebhookDispatcher, WebhookEvent, WebhookTarget};
use fs_intel::{PlanPolicy, UpdateSource};
use fs_ml::anomaly::{AnomalyConfig, Observation, score as anomaly_score};
use fs_ml::ranking::{Candidate, rank_top};
use fs_net::{ImportFormat, ScanOptions, ScanPlan};
use fs_oob::{OobClass, OobEngine, StaticProvider};
use fs_recon::{
    Filter, GroupBy, ReconConfig, apply_filters, cloud, enrich_results, generate_fuzz_targets,
    generate_smart_fuzz_targets, group, mutators, probe_urls, subdomain,
};
use fs_reporting::{
    calculate_cvss_v31, render_enterprise_html, render_report_csv, render_report_html,
    render_report_json, render_report_markdown, render_report_sarif_like,
};
use fs_secrets::SecretStore;
use fs_storage::{SqliteEventSink, Storage};
use fs_tools::{
    RunAuthorization, ToolBundleSource, ToolKind, ToolManager, ToolManifest, ToolRunRequest, codec,
    credential_audit, hashid, password,
};
use fs_wordlists::{WordlistRegistry, builtin_packs};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager, State};

struct AppState {
    db_path: PathBuf,
    bus: EventBus,
    jobs: JobManager,
    handles: Mutex<BTreeMap<uuid::Uuid, JobHandle>>,
    api_server: Mutex<Option<fs_api::ServerHandle>>,
}

impl AppState {
    fn storage(&self) -> Result<Storage, String> {
        Storage::open(&self.db_path).map_err(|e| e.to_string())
    }
}

/// Fail-closed gate for live host commands. An active project authorization
/// must cover every target before any network action is attempted.
fn require_authorized_targets(
    storage: &Storage,
    project_id: Option<&str>,
    targets: &[String],
) -> Result<(), String> {
    let project_id = project_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "authorization required: project_id is missing".to_string())?;
    storage
        .assert_authorized_targets(project_id, targets)
        .map_err(|e| format!("authorization required: {e}"))
}

fn require_authorized_targets_in_state(
    state: &Mutex<AppState>,
    project_id: Option<&str>,
    targets: &[String],
) -> Result<(), String> {
    let guard = state.lock().map_err(|_| "state lock")?;
    let storage = guard.storage()?;
    require_authorized_targets(&storage, project_id, targets)
}

/// Validate authorization input before persisting it. An empty allow list
/// would otherwise be read as blanket permission by `ScopePolicy`.
fn validate_authorization_input(
    authorized_by: &str,
    authorization_ref: &str,
    allow: &[String],
    deny: &[String],
) -> Result<(), String> {
    if authorized_by.trim().is_empty() {
        return Err("authorized_by is required".into());
    }
    if authorization_ref.trim().is_empty() {
        return Err("authorization_ref is required".into());
    }
    if allow.is_empty() {
        return Err("at least one explicit allow scope entry is required".into());
    }
    if allow
        .iter()
        .chain(deny.iter())
        .any(|entry| entry.trim().is_empty())
    {
        return Err("scope entries cannot be empty".into());
    }
    Ok(())
}

/// Tool execution requires an explicit, auditable operator authorization.
/// There is deliberately no implicit fallback for live process runs.
fn parse_tool_authorization(json: Option<&str>) -> Result<RunAuthorization, String> {
    let raw = json
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            "tool execution requires authorization JSON: {\"tier\":\"low\",\"authorized\":true,\"reason\":\"...\",\"actor\":\"...\"}".to_string()
        })?;
    let auth: RunAuthorization =
        serde_json::from_str(raw).map_err(|e| format!("invalid tool authorization JSON: {e}"))?;
    if !auth.authorized {
        return Err("tool authorization must set authorized=true".into());
    }
    if auth.reason.trim().is_empty() || auth.actor.trim().is_empty() {
        return Err("tool authorization requires a reason and actor".into());
    }
    Ok(auth)
}

#[tauri::command]
fn get_default_config() -> WorkspaceConfig {
    WorkspaceConfig::default()
}

#[tauri::command]
fn health() -> &'static str {
    "ok"
}

#[tauri::command]
fn app_info(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    Ok(serde_json::json!({
        "db_path": st.db_path,
        "modules": builtin_modules(),
        "product": "FableScope",
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
    }))
}

#[tauri::command]
fn dashboard_stats(
    project_id: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let pid = project_id.as_deref();
    Ok(serde_json::json!({
        "projects": s.count_table("projects", None).map_err(|e| e.to_string())?,
        "jobs": s.count_table("jobs", pid).map_err(|e| e.to_string())?,
        "findings": s.count_table("findings", pid).map_err(|e| e.to_string())?,
        "checklist_items": s.count_table("checklist_items", pid).map_err(|e| e.to_string())?,
        "tool_runs": s.count_table("tool_runs", None).map_err(|e| e.to_string())?,
        "audit_log": s.count_table("audit_log", None).map_err(|e| e.to_string())?,
        "recon_results": s.count_table("recon_results", pid).map_err(|e| e.to_string())?,
        "wordlist_packs": s.count_table("wordlist_packs", None).map_err(|e| e.to_string())?,
    }))
}

#[tauri::command]
fn list_jobs(
    project_id: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let jobs = s
        .list_jobs(project_id.as_deref(), 100)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(jobs).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_job(
    project_id: String,
    kind: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let pid = uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?;
    let job = fs_core::Job::new(pid, kind);
    s.save_job(&job).map_err(|e| e.to_string())?;
    serde_json::to_value(job).map_err(|e| e.to_string())
}

fn parse_optional_uuid(value: Option<String>) -> Result<Option<uuid::Uuid>, String> {
    value
        .map(|v| uuid::Uuid::parse_str(&v).map_err(|e| e.to_string()))
        .transpose()
}

fn persist_job_state(storage: &Storage, id: uuid::Uuid, state: JobState) -> Result<(), String> {
    if let Some(mut job) = storage
        .get_job(&id.to_string())
        .map_err(|e| e.to_string())?
    {
        job.state = state;
        storage.save_job(&job).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
fn bus_create_job(
    project_id: String,
    kind: String,
    module: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let pid = uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?;
    let module = module.unwrap_or_else(|| kind.clone());
    let handle = st
        .jobs
        .create_job(pid, &kind, &module)
        .map_err(|e| e.to_string())?;
    let mut core_job = fs_core::Job::new(pid, &kind);
    core_job.id = handle.id();
    st.storage()?
        .save_job(&core_job)
        .map_err(|e| e.to_string())?;
    st.handles
        .lock()
        .map_err(|_| "handle lock")?
        .insert(handle.id(), handle.clone());
    Ok(serde_json::json!({ "id": handle.id(), "state": JobState::Queued, "module": module }))
}

#[tauri::command]
async fn bus_job_start(
    job_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let id = uuid::Uuid::parse_str(&job_id).map_err(|e| e.to_string())?;
    let handle = {
        let st = state.lock().map_err(|_| "state lock")?;
        st.handles
            .lock()
            .map_err(|_| "handle lock")?
            .get(&id)
            .cloned()
            .ok_or("job handle not found")?
    };
    handle.start().await.map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    persist_job_state(&st.storage()?, id, JobState::Running)?;
    Ok(serde_json::json!({ "id": id, "state": JobState::Running }))
}

#[tauri::command]
async fn bus_job_progress(
    job_id: String,
    percent: u8,
    message: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let id = uuid::Uuid::parse_str(&job_id).map_err(|e| e.to_string())?;
    let handle = {
        let st = state.lock().map_err(|_| "state lock")?;
        st.handles
            .lock()
            .map_err(|_| "handle lock")?
            .get(&id)
            .cloned()
            .ok_or("job handle not found")?
    };
    handle
        .progress(percent, message.unwrap_or_default())
        .await
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "id": id, "percent": percent }))
}

#[tauri::command]
async fn bus_job_complete(
    job_id: String,
    result_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let id = uuid::Uuid::parse_str(&job_id).map_err(|e| e.to_string())?;
    let handle = {
        let st = state.lock().map_err(|_| "state lock")?;
        st.handles
            .lock()
            .map_err(|_| "handle lock")?
            .get(&id)
            .cloned()
            .ok_or("job handle not found")?
    };
    let payload = result_json
        .map(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(serde_json::json!({}));
    handle.complete(payload).await.map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    persist_job_state(&st.storage()?, id, JobState::Completed)?;
    Ok(serde_json::json!({ "id": id, "state": JobState::Completed }))
}

#[tauri::command]
async fn bus_job_fail(
    job_id: String,
    error: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let id = uuid::Uuid::parse_str(&job_id).map_err(|e| e.to_string())?;
    let handle = {
        let st = state.lock().map_err(|_| "state lock")?;
        st.handles
            .lock()
            .map_err(|_| "handle lock")?
            .get(&id)
            .cloned()
            .ok_or("job handle not found")?
    };
    handle.fail(&error).await.map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    persist_job_state(&st.storage()?, id, JobState::Failed)?;
    Ok(serde_json::json!({ "id": id, "state": JobState::Failed }))
}

#[tauri::command]
async fn bus_job_cancel(
    job_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let id = uuid::Uuid::parse_str(&job_id).map_err(|e| e.to_string())?;
    let handle = {
        let st = state.lock().map_err(|_| "state lock")?;
        st.handles
            .lock()
            .map_err(|_| "handle lock")?
            .get(&id)
            .cloned()
            .ok_or("job handle not found")?
    };
    handle.cancel().await.map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    persist_job_state(&st.storage()?, id, JobState::Cancelled)?;
    Ok(serde_json::json!({ "id": id, "state": JobState::Cancelled }))
}

#[tauri::command]
fn bus_events(
    project_id: Option<String>,
    job_id: Option<String>,
    kind: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let filter = EventFilter {
        project_id: parse_optional_uuid(project_id)?,
        job_id: parse_optional_uuid(job_id)?,
        kind,
    };
    serde_json::to_value(st.bus.history(&filter)).map_err(|e| e.to_string())
}

#[tauri::command]
fn bus_metrics(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(st.bus.metrics()).map_err(|e| e.to_string())
}

#[tauri::command]
fn bus_jobs(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(st.jobs.jobs().map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

#[tauri::command]
fn emit_event(
    project_id: Option<String>,
    job_id: Option<String>,
    module: String,
    kind: String,
    payload_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let payload = payload_json
        .map(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(serde_json::json!({}));
    let event = BusEvent::new(
        parse_optional_uuid(project_id)?,
        parse_optional_uuid(job_id)?,
        module,
        kind,
        Severity::Info,
        payload,
    );
    st.bus.emit(event.clone()).map_err(|e| e.to_string())?;
    serde_json::to_value(event).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_events(
    project_id: Option<String>,
    job_id: Option<String>,
    kind: Option<String>,
    limit: Option<usize>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let events = s
        .list_events(
            project_id.as_deref(),
            job_id.as_deref(),
            kind.as_deref(),
            limit.unwrap_or(200),
        )
        .map_err(|e| e.to_string())?;
    serde_json::to_value(events).map_err(|e| e.to_string())
}

#[tauri::command]
fn authorize_project(
    project_id: String,
    allow: Vec<String>,
    deny: Vec<String>,
    authorized_by: String,
    authorization_ref: String,
    expires_at: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    validate_authorization_input(&authorized_by, &authorization_ref, &allow, &deny)?;
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let mut record = fs_core::AuthorizationRecord::new(
        uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?,
        authorized_by,
        authorization_ref,
        ScopePolicy { allow, deny },
    );
    if let Some(value) = expires_at {
        record.expires_at = Some(
            chrono::DateTime::parse_from_rfc3339(&value)
                .map_err(|e| e.to_string())?
                .with_timezone(&chrono::Utc),
        );
    }
    s.save_authorization(&record).map_err(|e| e.to_string())?;
    serde_json::to_value(record).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_authorizations(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(
        st.storage()?
            .list_authorizations(&project_id)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn revoke_authorization(
    auth_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .revoke_authorization(&auth_id)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true, "id": auth_id }))
}

#[tauri::command]
fn save_retest(
    finding_id: String,
    project_id: String,
    status: String,
    notes: Option<String>,
    retested_by: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let mut record = fs_core::RetestRecord::new(
        uuid::Uuid::parse_str(&finding_id).map_err(|e| e.to_string())?,
        uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?,
        status,
        retested_by,
    );
    record.notes = notes;
    st.storage()?
        .save_retest(&record)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(record).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_retests(
    finding_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(
        st.storage()?
            .list_retests(&finding_id)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn save_settings_profile(
    id: String,
    name: String,
    scope: String,
    config_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let cfg: WorkspaceConfig = serde_json::from_str(&config_json).map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .save_settings_profile(&id, &name, &scope, &cfg)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true, "id": id }))
}

#[tauri::command]
fn list_settings_profiles(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(
        st.storage()?
            .list_settings_profiles()
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn resolve_settings_profile(
    id: String,
    overrides_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<WorkspaceConfig, String> {
    let overrides = overrides_json
        .map(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(serde_json::json!({}));
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .resolve_settings_profile(&id, &overrides)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn search_project(
    project_id: String,
    query: String,
    limit: Option<usize>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let rows = st
        .storage()?
        .search(&project_id, &query, limit.unwrap_or(100))
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
fn db_maintenance(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(st.storage()?.maintenance().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn backup_database(
    path: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .backup_to(std::path::Path::new(&path))
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true, "path": path }))
}

#[tauri::command]
fn delete_project(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .delete_project(&project_id)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true, "id": project_id }))
}

#[tauri::command]
fn import_project(
    bundle_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let bundle: serde_json::Value =
        serde_json::from_str(&bundle_json).map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    let id = st
        .storage()?
        .import_project_bundle(&bundle)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true, "id": id }))
}

#[tauri::command]
fn register_plugin(
    manifest_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_json).map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    st.storage()?
        .register_plugin(&manifest)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command]
fn list_plugins(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    serde_json::to_value(st.storage()?.list_plugins().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn http_fetch(
    project_id: Option<String>,
    url: String,
    allow: Vec<String>,
    deny: Vec<String>,
    policy_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    require_authorized_targets_in_state(&state, project_id.as_deref(), &[url.clone()])?;
    let policy: HttpPolicy = policy_json
        .map(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let client = HttpClient::new(policy).map_err(|e| e.to_string())?;
    let spec = HttpRequestSpec::get(url).with_scope(ScopePolicy { allow, deny });
    let response = client.request(spec).await.map_err(|e| e.to_string())?;
    serde_json::to_value(response).map_err(|e| e.to_string())
}

#[tauri::command]
fn ml_anomaly_score(
    observation_json: String,
    baseline_json: String,
) -> Result<serde_json::Value, String> {
    let observation: Observation =
        serde_json::from_str(&observation_json).map_err(|e| e.to_string())?;
    let baseline: Vec<Observation> =
        serde_json::from_str(&baseline_json).map_err(|e| e.to_string())?;
    serde_json::to_value(anomaly_score(
        observation,
        &baseline,
        &AnomalyConfig::default(),
    ))
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn rank_project_findings(
    project_id: String,
    weights_json: Option<String>,
    limit: Option<usize>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let mut weights = BTreeMap::from([
        ("confidence".to_string(), 1.5_f64),
        ("evidence".to_string(), 0.75),
        ("critical".to_string(), 2.0),
    ]);
    if let Some(json) = weights_json {
        weights = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    }
    let st = state.lock().map_err(|_| "state lock")?;
    let findings = st
        .storage()?
        .list_findings(&project_id)
        .map_err(|e| e.to_string())?;
    let candidates: Vec<Candidate> = findings
        .iter()
        .map(|f| {
            let base = match &f.severity {
                Severity::Critical => 9.0,
                Severity::High => 7.0,
                Severity::Medium => 4.0,
                Severity::Low => 2.0,
                Severity::Info => 0.5,
            };
            let mut candidate = Candidate::new(f.id.to_string(), base);
            if let Some(confidence) = f.confidence {
                candidate = candidate.with_signal("confidence", confidence as f64);
            }
            if !f.evidence.is_empty() {
                candidate = candidate.with_signal("evidence", 1.0);
            }
            if matches!(&f.severity, Severity::Critical) {
                candidate = candidate.with_signal("critical", 1.0);
            }
            candidate
        })
        .collect();
    serde_json::to_value(rank_top(&candidates, &weights, limit.unwrap_or(50)))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn browser_plan_flow(
    flow_json: String,
    engine_status: Option<String>,
) -> Result<serde_json::Value, String> {
    let flow: RecordedFlow = serde_json::from_str(&flow_json).map_err(|e| e.to_string())?;
    let engine = match engine_status.as_deref() {
        Some("offline") => ReplayEngine::new(),
        Some("configured") => ReplayEngine::configured(),
        _ => ReplayEngine::planned(),
    };
    let plan = engine.plan(&flow).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "status": format!("{:?}", engine.status()), "plan": plan }))
}

#[tauri::command]
fn browser_replay_plan(plan_json: String) -> Result<serde_json::Value, String> {
    let plan: ReplayPlan = serde_json::from_str(&plan_json).map_err(|e| e.to_string())?;
    Ok(serde_json::to_value(ReplayEngine::planned().replay(&plan)).map_err(|e| e.to_string())?)
}

#[tauri::command]
async fn net_scan(
    project_id: String,
    targets: Vec<String>,
    allow: Vec<String>,
    deny: Vec<String>,
    options_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    {
        let guard = state.lock().map_err(|_| "state lock")?;
        let storage = guard.storage()?;
        require_authorized_targets(&storage, Some(&project_id), &targets)?;
    }
    let mut plan = ScanPlan::new(
        uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?,
        ScopePolicy { allow, deny },
        targets,
    );
    if let Some(json) = options_json {
        plan.options = serde_json::from_str::<ScanOptions>(&json).map_err(|e| e.to_string())?;
    }
    plan.validate().map_err(|e| e.to_string())?;
    Ok(serde_json::to_value(plan.scan().await).map_err(|e| e.to_string())?)
}

#[tauri::command]
fn net_import(format: String, content: String) -> Result<serde_json::Value, String> {
    let format = match format.as_str() {
        "nmap_xml" => ImportFormat::NmapXml,
        "nmap_grepable" => ImportFormat::NmapGrepable,
        "masscan_json" => ImportFormat::MasscanJson,
        "naabu_jsonl" => ImportFormat::NaabuJsonL,
        other => return Err(format!("unknown import format: {other}")),
    };
    let records = fs_net::parse_import(&content, format).map_err(|e| e.to_string())?;
    Ok(serde_json::to_value(records).map_err(|e| e.to_string())?)
}

#[tauri::command]
fn api_route_demo(
    method: String,
    path: String,
    authorization: Option<String>,
    body_json: Option<String>,
) -> Result<serde_json::Value, String> {
    let config = ApiConfig::new("127.0.0.1:0", "demo-token", false);
    let service = DemoService::new();
    let router = ApiRouter::new(&service, &config);
    let body = body_json.unwrap_or_default();
    let response: ApiResponse = router.handle_request(
        &method,
        &path,
        &[],
        body.as_bytes(),
        authorization.as_deref(),
    );
    Ok(serde_json::json!({
        "status": response.status,
        "headers": response.headers,
        "body": response.body,
    }))
}

#[tauri::command]
fn api_server_start(
    bind: String,
    token: String,
    allow_remote: bool,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let config = ApiConfig::new(bind, token, allow_remote);
    let service = Arc::new(DemoService::new());
    let handle = fs_api::start_server(config, service).map_err(|e| e.to_string())?;
    let addr = handle.addr.to_string();
    let st = state.lock().map_err(|_| "state lock")?;
    let mut server = st.api_server.lock().map_err(|_| "api server lock")?;
    if let Some(mut previous) = server.take() {
        previous.stop();
    }
    *server = Some(handle);
    Ok(serde_json::json!({ "ok": true, "addr": addr }))
}

#[tauri::command]
fn api_server_stop(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    if let Some(mut server) = st.api_server.lock().map_err(|_| "api server lock")?.take() {
        server.stop();
    }
    Ok(serde_json::json!({ "ok": true }))
}

#[tauri::command]
fn webhook_dry_run(
    target_json: String,
    event_json: String,
    payload_json: String,
) -> Result<serde_json::Value, String> {
    let target: WebhookTarget = serde_json::from_str(&target_json).map_err(|e| e.to_string())?;
    let event: WebhookEvent = serde_json::from_str(&event_json).map_err(|e| e.to_string())?;
    let payload: serde_json::Value =
        serde_json::from_str(&payload_json).map_err(|e| e.to_string())?;
    let mut dispatcher = WebhookDispatcher::default();
    dispatcher.add(target);
    let records = dispatcher
        .dispatch_all(&event, payload, true)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::to_value(records).map_err(|e| e.to_string())?)
}

#[tauri::command]
fn tracker_preview(config_json: String, finding_json: String) -> Result<serde_json::Value, String> {
    let config: TrackerConfig = serde_json::from_str(&config_json).map_err(|e| e.to_string())?;
    let finding: fs_core::Finding =
        serde_json::from_str(&finding_json).map_err(|e| e.to_string())?;
    Ok(serde_json::to_value(
        fs_integrations::preview_finding(&config, &finding).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?)
}

#[tauri::command]
fn intel_plan_updates(
    sources_json: String,
    now_json: Option<String>,
    policy_json: Option<String>,
) -> Result<serde_json::Value, String> {
    let sources: Vec<UpdateSource> =
        serde_json::from_str(&sources_json).map_err(|e| e.to_string())?;
    let now = now_json
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(&s)
                .map(|v| v.with_timezone(&chrono::Utc))
                .map_err(|e| e.to_string())
        })
        .transpose()?
        .unwrap_or_else(chrono::Utc::now);
    let mut policy = PlanPolicy::default();
    if let Some(json) = policy_json {
        let value: serde_json::Value = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        if let Some(v) = value.get("startup_check").and_then(|v| v.as_bool()) {
            policy.startup_check = v;
        }
        if let Some(v) = value.get("offline").and_then(|v| v.as_bool()) {
            policy.offline = v;
        }
        if let Some(v) = value.get("jitter_max_seconds").and_then(|v| v.as_u64()) {
            policy.jitter_max_seconds = v;
        }
        if let Some(v) = value.get("backoff_base_seconds").and_then(|v| v.as_u64()) {
            policy.backoff_base_seconds = v;
        }
        if let Some(v) = value.get("backoff_cap_seconds").and_then(|v| v.as_u64()) {
            policy.backoff_cap_seconds = v;
        }
        if let Some(v) = value.get("manual_source_ids").and_then(|v| v.as_array()) {
            policy.manual_source_ids = v
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect();
        }
    }
    Ok(
        serde_json::to_value(fs_intel::plan_updates(&sources, now, &policy))
            .map_err(|e| e.to_string())?,
    )
}

#[tauri::command]
fn intel_scan_pack(content: String, license: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::to_value(fs_intel::scan_text(&content, &license)).map_err(|e| e.to_string())?)
}

#[tauri::command]
async fn ai_complete_scoped(
    prompt: String,
    agent: Option<String>,
    project_id: Option<String>,
    feature: Option<String>,
    egress_allowed: Option<bool>,
    allowed_hosts: Option<Vec<String>>,
    context_json: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let context = context_json
        .map(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(serde_json::json!({}));
    let (mut cfg, egress) = {
        let st = state.lock().map_err(|_| "state lock")?;
        let cfg = st
            .storage()?
            .latest_config()
            .map_err(|e| e.to_string())?
            .unwrap_or_default();
        let egress = if egress_allowed.unwrap_or(false) {
            EgressPolicy::allow_hosts(allowed_hosts.unwrap_or_default())
        } else {
            EgressPolicy::offline()
        };
        (cfg, egress)
    };
    if !cfg.ai_providers.iter().any(|p| p.enabled) {
        cfg.ai_providers.push(AiProviderProfile {
            id: "local".into(),
            kind: AiProviderKind::LocalCompatible,
            name: "Local".into(),
            endpoint: None,
            model: Some("local".into()),
            enabled: true,
            local_only: true,
        });
    }
    let default_provider = cfg
        .ai_providers
        .iter()
        .find(|p| p.enabled)
        .map(|p| p.id.clone())
        .unwrap_or_else(|| "local".into());
    let routing = RoutingConfig {
        default_provider: Some(default_provider),
        ..Default::default()
    };
    let runtime = AiRuntime::new(&cfg, egress, routing);
    let req = AiRequest {
        agent: agent.unwrap_or_else(|| "project".into()),
        prompt,
        context,
    };
    let ctx = CompletionContext {
        scope: Scope::project(project_id.unwrap_or_else(|| "default".into())),
        feature,
        ..Default::default()
    };
    let outcome = runtime
        .complete_with(&req, &ctx)
        .await
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "provider": outcome.response.provider,
        "model": outcome.response.model,
        "content": outcome.response.content,
        "redacted": outcome.response.redacted,
        "audit_id": outcome.audit_id,
        "redaction": outcome.redaction,
        "cost": outcome.cost,
    }))
}

/// Explicit `null` means "field absent" for hand-edited UI payloads.
fn strip_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, child| !child.is_null());
            for child in map.values_mut() {
                strip_nulls(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                strip_nulls(item);
            }
        }
        _ => {}
    }
}

/// Approval tokens are bearer credentials and must not reach the UI.
fn redacted_approvals(gate: &fs_tools::ApprovalGate) -> Vec<serde_json::Value> {
    gate.approvals()
        .iter()
        .map(|approval| {
            serde_json::json!({
                "id": approval.id,
                "scope": approval.scope,
                "risk_tier": approval.risk_tier,
                "risk_acknowledged": approval.risk_acknowledged,
                "reason": approval.reason,
                "operator": approval.operator,
                "issued_at": approval.issued_at,
                "expires_at": approval.expires_at,
                "consumed": approval.consumed,
                "revoked": approval.revoked,
                "tool_id": approval.tool_id,
                "one_time_token": fs_tools::REDACTED_VALUE,
            })
        })
        .collect()
}

fn parse_json_input(input_json: &str) -> Result<serde_json::Value, String> {
    let mut value = if input_json.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(input_json).map_err(|e| format!("invalid JSON: {e}"))?
    };
    strip_nulls(&mut value);
    Ok(value)
}

#[tauri::command]
fn tool_catalog() -> Result<serde_json::Value, String> {
    serde_json::to_value(fs_tools::VettedCatalog::builtin()).map_err(|e| e.to_string())
}

#[tauri::command]
fn tool_approval_gate(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let risk =
        fs_tools::RiskTier::parse(input.get("risk").and_then(|v| v.as_str()).unwrap_or("low"))
            .ok_or_else(|| "risk must be low, medium, or high".to_string())?;
    let authorization: Option<fs_tools::RunAuthorization> = input
        .get("authorization")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?;
    let target: fs_tools::ApprovalTarget = input
        .get("target")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let approvals: Vec<fs_tools::OperatorApproval> = if let Some(value) = input.get("approval") {
        vec![serde_json::from_value(value.clone()).map_err(|e| e.to_string())?]
    } else if let Some(value) = input.get("approvals") {
        serde_json::from_value(value.clone()).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };
    let now = input
        .get("now")
        .and_then(|v| v.as_str())
        .map(|s| {
            chrono::DateTime::parse_from_rfc3339(s)
                .map(|v| v.with_timezone(&chrono::Utc))
                .map_err(|e| e.to_string())
        })
        .transpose()?
        .unwrap_or_else(chrono::Utc::now);
    let mut gate = fs_tools::ApprovalGate::with_approvals(approvals).map_err(|e| e.to_string())?;
    let decision = gate.authorize_and_consume(risk, authorization.as_ref(), &target, now);
    Ok(serde_json::json!({
        "decision": decision,
        "approvals": redacted_approvals(&gate),
    }))
}

#[tauri::command]
fn tool_sandbox_plan(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let profile_value = input.get("profile").unwrap_or(&input);
    let profile: fs_tools::SandboxProfile =
        serde_json::from_value(profile_value.clone()).map_err(|e| e.to_string())?;
    let env: std::collections::BTreeMap<String, String> = input
        .get("env")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let plan = profile
        .to_command_plan_with_env(&env)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(plan).map_err(|e| e.to_string())
}

#[tauri::command]
fn tool_normalize(input: String) -> Result<serde_json::Value, String> {
    serde_json::to_value(fs_tools::normalize_tool_output(&input)).map_err(|e| e.to_string())
}

#[tauri::command]
fn secret_store(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let storage_dir = dirs::data_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    let path = input
        .get("path")
        .and_then(|v| v.as_str())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| storage_dir.join("fablescope").join("secrets.json"));
    let passphrase = input
        .get("passphrase")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "secret_store requires passphrase".to_string())?;
    let mut store =
        fs_secrets::FileSecretStore::open(path, passphrase).map_err(|e| e.to_string())?;
    let action = input
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("list");
    match action {
        "set" => {
            let label = input
                .get("label")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret_store set requires label".to_string())?;
            let kind = match input
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("api_key")
            {
                "api_key" => fs_secrets::SecretKind::ApiKey,
                "password" => fs_secrets::SecretKind::Password,
                "token" => fs_secrets::SecretKind::Token,
                "certificate" => fs_secrets::SecretKind::Certificate,
                "note" => fs_secrets::SecretKind::Note,
                other => fs_secrets::SecretKind::Other(other.to_string()),
            };
            let metadata = input
                .get("metadata")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            let reference = fs_secrets::SecretRef::new(label, kind, metadata);
            let value = input
                .get("value")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret_store set requires value".to_string())?;
            store
                .set(reference.clone(), &fs_secrets::SecretValue::new(value))
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({ "reference": reference.redacted(), "stored": true }))
        }
        "get" => {
            let id = input
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret_store get requires id".to_string())?;
            let id = uuid::Uuid::parse_str(id).map_err(|e| e.to_string())?;
            let present = store.get(id).map_err(|e| e.to_string())?.is_some();
            let mut output = serde_json::json!({ "id": id, "present": present });
            if present {
                output["value"] = serde_json::json!(fs_secrets::REDACTED);
            }
            Ok(output)
        }
        "delete" => {
            let id = input
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret_store delete requires id".to_string())?;
            let id = uuid::Uuid::parse_str(id).map_err(|e| e.to_string())?;
            Ok(
                serde_json::json!({ "id": id, "deleted": store.delete(id).map_err(|e| e.to_string())? }),
            )
        }
        "audit" | "audit_trail" => {
            serde_json::to_value(store.audit_trail()).map_err(|e| e.to_string())
        }
        "list" => serde_json::to_value(
            store
                .list()
                .map_err(|e| e.to_string())?
                .iter()
                .map(fs_secrets::SecretRef::redacted)
                .collect::<Vec<_>>(),
        )
        .map_err(|e| e.to_string()),
        other => Err(format!("unknown secret_store action: {other}")),
    }
}

#[tauri::command]
fn delivery_review(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let policy: fs_integrations::DeliveryPolicy = input
        .get("policy")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    policy.validate().map_err(|e| e.to_string())?;
    let schedule = policy.schedule();
    let mut review: Option<fs_integrations::DeliveryReview> = input
        .get("record")
        .map(|v| {
            let record: fs_integrations::DeliveryRecord =
                serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
            fs_integrations::DeliveryReview::from_record(&record, &policy)
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    if let Some(review) = review.as_mut()
        && let Some(action) = input.get("action")
    {
        let action: fs_integrations::ReviewAction =
            serde_json::from_value(action.clone()).map_err(|e| e.to_string())?;
        let actor = input
            .get("actor")
            .and_then(|v| v.as_str())
            .unwrap_or("operator");
        let note = input
            .get("note")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        review
            .apply(action, actor, note)
            .map_err(|e| e.to_string())?;
    }
    Ok(serde_json::json!({
        "schedule": schedule,
        "review": review,
        "can_retry": review.as_ref().is_some_and(|r| r.can_retry()),
    }))
}

#[tauri::command]
fn plugin_verify(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let mut manifest: fs_plugins::PluginManifest = serde_json::from_value(
        input
            .get("manifest")
            .cloned()
            .ok_or_else(|| "plugin_verify requires manifest".to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let key = input
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("fablescope-dev-key")
        .as_bytes()
        .to_vec();
    let self_signed = input.get("sign").and_then(|v| v.as_bool()).unwrap_or(false);
    if self_signed {
        manifest.sign(&key).map_err(|e| e.to_string())?;
    }
    let host_version = input
        .get("host_version")
        .and_then(|v| v.as_str())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let capabilities: Vec<fs_plugins::Capability> = input
        .get("capabilities")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_else(|| {
            vec![
                fs_plugins::Capability::ReadFiles,
                fs_plugins::Capability::Reporting,
                fs_plugins::Capability::UiExtension,
            ]
        });
    let host = fs_plugins::HostContext::new(host_version, capabilities);
    let report = fs_plugins::verify_manifest(&manifest, &host, &key).map_err(|e| e.to_string())?;
    let mut output = serde_json::to_value(report).map_err(|e| e.to_string())?;
    if let Some(map) = output.as_object_mut() {
        map.insert("self_signed".into(), serde_json::json!(self_signed));
    }
    Ok(output)
}

#[tauri::command]
fn plugin_plan(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let key = input
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("fablescope-dev-key")
        .as_bytes()
        .to_vec();
    let host_version = input
        .get("host_version")
        .and_then(|v| v.as_str())
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let capabilities: Vec<fs_plugins::Capability> = input
        .get("capabilities")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_else(|| {
            vec![
                fs_plugins::Capability::ReadFiles,
                fs_plugins::Capability::Reporting,
                fs_plugins::Capability::UiExtension,
            ]
        });
    let host = fs_plugins::HostContext::new(host_version, capabilities);
    let mut registry = fs_plugins::PluginRegistry::new(host, key.clone());
    let manifests: Vec<fs_plugins::PluginManifest> = input
        .get("manifests")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    for manifest in manifests {
        registry.register(manifest).map_err(|e| e.to_string())?;
    }
    let enabled: Vec<String> = input
        .get("enable")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    for id in enabled {
        registry.enable(&id).map_err(|e| e.to_string())?;
    }
    Ok(serde_json::json!({
        "plugins": registry.list(),
        "plan": registry.build_plan(),
        "audit": registry.audit(),
    }))
}

#[tauri::command]
fn broker_demo(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let key = input
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("fablescope-dev-key")
        .as_bytes()
        .to_vec();
    let policy: fs_distributed::BrokerPolicy = input
        .get("policy")
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or_default();
    let mut broker = fs_distributed::Broker::with_policy(key, policy);
    let now_ms = input.get("now_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    let worker_id: fs_distributed::WorkerId = input
        .get("worker_id")
        .and_then(|v| v.as_str())
        .unwrap_or("worker-1")
        .into();
    let registrations: Vec<fs_distributed::WorkerRegistration> = serde_json::from_value(
        input
            .get("workers")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([])),
    )
    .map_err(|e| e.to_string())?;
    let has_worker = registrations.iter().any(|r| r.worker_id == worker_id);
    for registration in registrations {
        broker.register(registration).map_err(|e| e.to_string())?;
    }
    if !has_worker {
        broker
            .register(fs_distributed::WorkerRegistration::new(
                worker_id.clone(),
                "desktop-demo",
                [
                    fs_distributed::WorkerCapability::Http,
                    fs_distributed::WorkerCapability::Network,
                    fs_distributed::WorkerCapability::Browser,
                    fs_distributed::WorkerCapability::Wordlist,
                    fs_distributed::WorkerCapability::Parsing,
                    fs_distributed::WorkerCapability::Reporting,
                ],
                env!("CARGO_PKG_VERSION"),
                now_ms,
            ))
            .map_err(|e| e.to_string())?;
    }
    let job_specs: Vec<serde_json::Value> = serde_json::from_value(
        input
            .get("jobs")
            .cloned()
            .unwrap_or_else(|| serde_json::json!([])),
    )
    .map_err(|e| e.to_string())?;
    for spec in job_specs {
        let envelope = fs_distributed::JobEnvelope::new(
            spec.get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "broker_demo job requires id".to_string())?,
            serde_json::from_value(
                spec.get("required_capability")
                    .cloned()
                    .ok_or_else(|| "broker_demo job requires capability".to_string())?,
            )
            .map_err(|e| e.to_string())?,
            spec.get("payload").and_then(|v| v.as_str()).unwrap_or("{}"),
            spec.get("created_at_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            broker.key(),
        );
        broker.enqueue(envelope).map_err(|e| e.to_string())?;
    }
    let claim = broker
        .claim(&worker_id, now_ms)
        .map_err(|e| e.to_string())?;
    let heartbeat = broker
        .heartbeat(fs_distributed::Heartbeat::new(
            worker_id.clone(),
            now_ms.saturating_add(1),
            claim
                .as_ref()
                .map(|c| vec![c.lease.job_id.clone()])
                .unwrap_or_default(),
        ))
        .map_err(|e| e.to_string())?;
    let ack = claim
        .as_ref()
        .map(|c| {
            broker
                .ack(&worker_id, &c.lease.job_id, now_ms.saturating_add(2))
                .map_err(|e| e.to_string())
        })
        .transpose()?;
    // Job payloads are operator-supplied text and may contain credentials.
    let mut safe_claim = serde_json::to_value(&claim).map_err(|e| e.to_string())?;
    if let Some(payload) = safe_claim
        .get_mut("envelope")
        .and_then(|envelope| envelope.get_mut("payload"))
    {
        *payload = serde_json::json!(fs_tools::REDACTED_VALUE);
    }
    Ok(serde_json::json!({
        "claim": safe_claim,
        "heartbeat": heartbeat,
        "ack": ack,
        "stats": broker.stats(),
        "events": broker.events(),
    }))
}

#[tauri::command]
fn hardening_fuzz(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let seed = input.get("seed").and_then(|v| v.as_u64()).unwrap_or(7);
    let requested =
        match input.get("cases") {
            None => 64usize,
            Some(value) => usize::try_from(value.as_u64().ok_or_else(|| {
                "hardening_fuzz cases must be a non-negative integer".to_string()
            })?)
            .map_err(|_| "hardening_fuzz cases is too large".to_string())?,
        };
    if requested == 0 {
        return Err("hardening_fuzz cases must be greater than zero".into());
    }
    let capped = requested > 10_000;
    let cases = requested.min(10_000);
    let summary = fs_hardening::fuzz_no_panics(seed, cases);
    Ok(serde_json::json!({
        "cases": summary.cases,
        "capped": capped,
        "checks": summary.checks,
        "rejected": summary.rejected,
        "failures": summary.failures,
        "ok": summary.is_ok(),
    }))
}

#[tauri::command]
fn installer_check(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let manifest_value = input
        .get("manifest")
        .ok_or_else(|| "installer_check requires manifest".to_string())?;
    let mut manifest = fs_hardening::InstallerManifest::new(
        manifest_value
            .get("product")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
        manifest_value
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    for file in manifest_value
        .get("files")
        .and_then(|v| v.as_array())
        .unwrap_or(&Vec::new())
    {
        manifest = manifest.with_file(fs_hardening::InstallerFile::new(
            file.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            usize::try_from(file.get("min_bytes").and_then(|v| v.as_u64()).unwrap_or(0))
                .map_err(|_| "installer_check min_bytes is too large".to_string())?,
            file.get("sha256")
                .and_then(|v| v.as_str())
                .map(str::to_string),
        ));
    }
    for pattern in manifest_value
        .get("forbidden_patterns")
        .and_then(|v| v.as_array())
        .unwrap_or(&Vec::new())
        .iter()
        .filter_map(|v| v.as_str())
    {
        manifest = manifest.with_forbidden_pattern(pattern);
    }
    let artifacts: Vec<fs_hardening::InstallerArtifact> = input
        .get("artifacts")
        .and_then(|v| v.as_array())
        .unwrap_or(&Vec::new())
        .iter()
        .map(|item| {
            fs_hardening::InstallerArtifact::new(
                item.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                item.get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .as_bytes()
                    .to_vec(),
            )
        })
        .collect();
    let issues: Vec<String> = fs_hardening::validate_installer(&manifest, &artifacts)
        .iter()
        .map(|c| c.to_string())
        .collect();
    Ok(serde_json::json!({ "ok": issues.is_empty(), "issues": issues }))
}

#[tauri::command]
fn db_plan(input_json: String) -> Result<serde_json::Value, String> {
    let input = parse_json_input(&input_json)?;
    let kind = match input
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("postgres")
    {
        "postgres" | "postgresql" => fs_db::DbKind::Postgres,
        "mysql" => fs_db::DbKind::Mysql,
        other => return Err(format!("unsupported db kind: {other}")),
    };
    let mut config = fs_db::ExternalStoreConfig::new(
        kind,
        input
            .get("dsn")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "db_plan requires dsn".to_string())?,
        input
            .get("schema")
            .and_then(|v| v.as_str())
            .unwrap_or("fablescope"),
    );
    if input.get("require_tls").and_then(|v| v.as_bool()) == Some(false) {
        config = config.without_tls();
    }
    if input.get("explicit_approval").and_then(|v| v.as_bool()) == Some(true) {
        config = config.with_explicit_approval();
    }
    let gate = fs_db::ConnectionGate::new(
        input
            .get("gate_approved")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    );
    let plan = gate.authorize(&config).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "kind": plan.kind.as_str(),
        "host": plan.host,
        "port": plan.port,
        "database": plan.database,
        "username": plan.username,
        "tls_mode": plan.tls_mode,
        "redacted_dsn": plan.redacted_dsn,
        "schema": plan.schema,
        "schema_sql": plan.schema_sql,
        "executes_sql": false,
    }))
}

#[tauri::command]
fn list_modules() -> serde_json::Value {
    serde_json::to_value(builtin_modules()).unwrap_or(serde_json::json!([]))
}

#[tauri::command]
fn list_adapters(
    module: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let existing = s
        .list_adapters(module.as_deref())
        .map_err(|e| e.to_string())?;
    if existing.is_empty() && module.is_none() {
        for a in builtin_adapters() {
            let _ = s.upsert_adapter(&serde_json::to_value(a).unwrap());
        }
        let seeded = s.list_adapters(None).map_err(|e| e.to_string())?;
        return Ok(serde_json::json!(seeded));
    }
    Ok(serde_json::json!(existing))
}

#[tauri::command]
fn upsert_adapter(
    adapter_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let v: serde_json::Value = serde_json::from_str(&adapter_json).map_err(|e| e.to_string())?;
    s.upsert_adapter(&v).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"ok": true}))
}

#[tauri::command]
fn list_assets(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s.list_assets(&project_id, 500).map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_checklist_templates() -> serde_json::Value {
    serde_json::to_value(builtin_templates()).unwrap_or(serde_json::json!([]))
}

#[tauri::command]
fn seed_checklist_template(
    project_id: String,
    template_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let pid = uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?;
    let t = builtin_templates()
        .into_iter()
        .find(|t| t.id == template_id)
        .ok_or("template not found")?;
    let items = instantiate(&t, pid);
    for i in &items {
        s.save_checklist_item(i).map_err(|e| e.to_string())?;
    }
    Ok(serde_json::json!({"seeded": items.len(), "template_id": template_id}))
}

#[tauri::command]
fn list_projects(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let projects = s.list_projects().map_err(|e| e.to_string())?;
    serde_json::to_value(projects).map_err(|e| e.to_string())
}

#[tauri::command]
fn create_project(
    name: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let p = Project::new(name).map_err(|e| e.to_string())?;
    s.save_project(&p).map_err(|e| e.to_string())?;

    // Seed default checklist for quick start
    let template = builtin_web_minimal();
    for item in instantiate(&template, p.id) {
        s.save_checklist_item(&item).map_err(|e| e.to_string())?;
    }
    serde_json::to_value(p).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_checklist(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let items = s
        .list_checklist_items(&project_id)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(items).map_err(|e| e.to_string())
}

#[tauri::command]
fn update_checklist_item(
    project_id: String,
    check_id: String,
    status: String,
    notes: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let status = match status.as_str() {
        "not_started" => fs_core::CheckStatus::NotStarted,
        "in_progress" => fs_core::CheckStatus::InProgress,
        "pass" => fs_core::CheckStatus::Pass,
        "fail" => fs_core::CheckStatus::Fail,
        "potential" => fs_core::CheckStatus::Potential,
        "false_positive" => fs_core::CheckStatus::FalsePositive,
        "not_applicable" => fs_core::CheckStatus::NotApplicable,
        "blocked" => fs_core::CheckStatus::Blocked,
        _ => return Err("invalid status".into()),
    };
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let item = s
        .update_checklist_status(&project_id, &check_id, status, notes)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(item).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_config(state: State<'_, Mutex<AppState>>) -> Result<WorkspaceConfig, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    if let Some(cfg) = s.latest_config().map_err(|e| e.to_string())? {
        return Ok(cfg);
    }
    let cfg = WorkspaceConfig::default();
    s.save_config_snapshot(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg)
}

#[tauri::command]
fn save_config(
    config_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<WorkspaceConfig, String> {
    let cfg = WorkspaceConfig::from_json(&config_json).map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.save_config_snapshot(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn managed_profile(id: &str, name: &str, risk_tier: &str) -> fs_tools::ToolProfile {
    fs_tools::ToolProfile {
        id: id.into(),
        name: name.into(),
        description: "Operator-managed profile; arguments are supplied per run".into(),
        args: Vec::new(),
        checklist_ids: Vec::new(),
        risk_tier: risk_tier.into(),
        template_ids: Vec::new(),
    }
}

fn builtin_manifests() -> Vec<ToolManifest> {
    let mut nuclei_profiles = BTreeMap::new();
    nuclei_profiles.insert(
        "safe".into(),
        fs_tools::ToolProfile {
            id: "safe".into(),
            name: "Safe".into(),
            description: "Safe templates".into(),
            args: vec!["-severity".into(), "low,medium,high,critical".into()],
            checklist_ids: vec!["FS-WEB-002".into(), "FS-WEB-004".into()],
            risk_tier: "low".into(),
            template_ids: vec![],
        },
    );
    vec![
        ToolManifest {
            id: "nikto".into(),
            name: "Nikto".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "nikto.exe".into()
            } else {
                "nikto".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("GPL".into()),
                provenance: Some("builtin-managed".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "medium"),
            )]),
        },
        ToolManifest {
            id: "sqlmap".into(),
            name: "SQLMap".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "sqlmap.exe".into()
            } else {
                "sqlmap".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("GPLv2".into()),
                provenance: Some("builtin-managed".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "high"),
            )]),
        },
        ToolManifest {
            id: "nuclei".into(),
            name: "Nuclei".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "nuclei.exe".into()
            } else {
                "nuclei".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("MIT".into()),
                provenance: Some("builtin-managed".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: nuclei_profiles,
        },
        ToolManifest {
            id: "nmap".into(),
            name: "Nmap".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "nmap.exe".into()
            } else {
                "nmap".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("Nmap".into()),
                provenance: Some("builtin-managed".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "low"),
            )]),
        },
        ToolManifest {
            id: "rustscan".into(),
            name: "RustScan".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "rustscan.exe".into()
            } else {
                "rustscan".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("GPL".into()),
                provenance: Some("builtin-managed".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "low"),
            )]),
        },
        ToolManifest {
            id: "hashcat".into(),
            name: "Hashcat".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "hashcat.exe".into()
            } else {
                "hashcat".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("MIT".into()),
                provenance: Some("builtin-managed; authorized credential audit only".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "high"),
            )]),
        },
        ToolManifest {
            id: "john".into(),
            name: "John the Ripper".into(),
            version: "managed".into(),
            kind: ToolKind::PortableBundle,
            executable: if cfg!(windows) {
                "john.exe".into()
            } else {
                "john".into()
            },
            bundle: ToolBundleSource {
                url: None,
                sha256: None,
                size_bytes: None,
                license: Some("GPLv2".into()),
                provenance: Some("builtin-managed; authorized credential audit only".into()),
                format: None,
            },
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles: BTreeMap::from([(
                "managed".into(),
                managed_profile("managed", "Managed", "high"),
            )]),
        },
    ]
}

fn tool_manager(app: &tauri::AppHandle) -> Result<ToolManager, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let tools_dir = dir.join("tools");
    let artifacts_dir = dir.join("artifacts");
    std::fs::create_dir_all(&tools_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&artifacts_dir).map_err(|e| e.to_string())?;
    let mut mgr = ToolManager::new(tools_dir, artifacts_dir);
    for m in builtin_manifests() {
        let _ = mgr.register(m);
    }

    let manifest_path = dir.join("tool-manifests.json");
    if manifest_path.exists() {
        if let Ok(text) = std::fs::read_to_string(&manifest_path) {
            if let Ok(custom) = serde_json::from_str::<Vec<ToolManifest>>(&text) {
                for m in custom {
                    let _ = mgr.register(m);
                } // overrides by id
            }
        }
    }
    Ok(mgr)
}

#[tauri::command]
async fn list_tools(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let mut mgr = tool_manager(&app)?;
    let ids: Vec<String> = mgr.list().iter().map(|r| r.manifest.id.clone()).collect();
    let mut out = Vec::new();
    for id in ids {
        out.push(mgr.detect(&id).await.map_err(|e| e.to_string())?);
    }
    serde_json::to_value(out).map_err(|e| e.to_string())
}

#[tauri::command]
async fn provision_tool(
    tool_id: String,
    confirm_download: bool,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    if !confirm_download {
        return Err(
            "provision_tool requires confirm_download=true (bundle downloads are operator-gated)"
                .into(),
        );
    }
    let mut mgr = tool_manager(&app)?;
    let rec = mgr.provision(&tool_id).await.map_err(|e| e.to_string())?;
    serde_json::to_value(rec).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_tool_manifests(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let mgr = tool_manager(&app)?;
    let manifests: Vec<_> = mgr.list().into_iter().map(|r| r.manifest).collect();
    serde_json::to_value(manifests).map_err(|e| e.to_string())
}

#[tauri::command]
fn import_tool_manifests(
    manifests_json: String,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let manifests: Vec<ToolManifest> =
        serde_json::from_str(&manifests_json).map_err(|e| e.to_string())?;
    for m in &manifests {
        m.validate().map_err(|e| e.to_string())?;
    }
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("tool-manifests.json");
    std::fs::write(
        &path,
        serde_json::to_string_pretty(&manifests).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"saved": path, "count": manifests.len()}))
}

#[tauri::command]
async fn run_tool(
    tool_id: String,
    args: Vec<String>,
    profile: Option<String>,
    project_id: Option<String>,
    check_id: Option<String>,
    authorization_json: Option<String>,
    app: tauri::AppHandle,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let authorization = parse_tool_authorization(authorization_json.as_deref())?;
    let mut mgr = tool_manager(&app)?;
    let rec = mgr.detect(&tool_id).await.map_err(|e| e.to_string())?;
    // Downloads are a separate, explicit operator action. Running a tool must
    // never provision it implicitly.
    if rec.status == fs_tools::ToolStatus::Missing {
        return Err(format!(
            "tool {tool_id} is not installed; use provision_tool explicitly (downloads are operator-gated)"
        ));
    }
    let pid = project_id
        .as_ref()
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    let correlation_id = Some(format!("corr-{}", uuid::Uuid::new_v4()));
    let result = mgr
        .run_guarded(
            ToolRunRequest {
                tool_id: tool_id.clone(),
                profile,
                args,
                project_id: pid,
                check_id: check_id.clone(),
                correlation_id: correlation_id.clone(),
                cwd: None,
                timeout_ms: 30_000,
                env: BTreeMap::new(),
            },
            authorization,
        )
        .await
        .map_err(|e| e.to_string())?;

    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.save_tool_run(&result).map_err(|e| e.to_string())?;
    if let (Some(pid_str), Some(cid)) = (project_id.clone(), check_id.clone()) {
        let status = if result.status == 0 {
            fs_core::CheckStatus::InProgress
        } else {
            fs_core::CheckStatus::Blocked
        };
        let note = format!(
            "tool={} run={} status={} corr={}",
            result.tool_id,
            result.run_id,
            result.status,
            result.correlation_id.clone().unwrap_or_default()
        );
        let _ = s.update_checklist_status(&pid_str, &cid, status, Some(note));
        let mut meta = BTreeMap::new();
        meta.insert("tool_id".into(), serde_json::json!(result.tool_id));
        meta.insert("run_id".into(), serde_json::json!(result.run_id));
        meta.insert(
            "correlation_id".into(),
            serde_json::json!(result.correlation_id),
        );
        meta.insert("status".into(), serde_json::json!(result.status));
        let ev = fs_core::EvidenceRef {
            id: uuid::Uuid::new_v4(),
            kind: "command_output".into(),
            path: Some(result.artifact_dir.to_string_lossy().to_string()),
            hash: None,
            caption: Some(format!("{} run {}", result.tool_id, result.run_id)),
            created_at: chrono::Utc::now(),
            metadata: meta,
        };
        let _ = s.append_checklist_evidence(&pid_str, &cid, ev);

        if result.status != 0 {
            let pid = uuid::Uuid::parse_str(&pid_str).map_err(|e| e.to_string())?;
            let mut f = fs_core::Finding::new(
                pid,
                format!("Tool failure: {} on {}", result.tool_id, cid),
                Severity::Info,
            )
            .map_err(|e| e.to_string())?;
            f.status = Some("tool_error".into());
            f.source_check_id = Some(cid.clone());
            f.source_tool_run_id = Some(result.run_id);
            f.correlation_id = result.correlation_id.clone();
            f.description = format!(
                "Tool exited with status {}. See artifact_dir.",
                result.status
            );
            f.evidence.insert(
                "artifact_dir".into(),
                serde_json::json!(result.artifact_dir),
            );
            f.evidence
                .insert("stderr".into(), serde_json::json!(result.stderr));
            let _ = s.save_finding(&f);
        }
    }
    serde_json::to_value(result).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_tool_runs(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let runs = s.list_tool_runs(50).map_err(|e| e.to_string())?;
    serde_json::to_value(runs).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_audit(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let logs = s.list_audit(100).map_err(|e| e.to_string())?;
    serde_json::to_value(logs).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_findings(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s.list_findings(&project_id).map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
fn promote_check_to_finding(
    project_id: String,
    check_id: String,
    severity: String,
    title: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let item = s
        .get_checklist_item(&project_id, &check_id)
        .map_err(|e| e.to_string())?;
    let sev = match severity.as_str() {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => return Err("invalid severity".into()),
    };
    let pid = uuid::Uuid::parse_str(&project_id).map_err(|e| e.to_string())?;
    let mut f = fs_core::Finding::new(
        pid,
        title.unwrap_or_else(|| format!("{} - {}", item.check_id, item.title)),
        sev,
    )
    .map_err(|e| e.to_string())?;
    f.description = item.notes.clone().unwrap_or_default();
    f.source_check_id = Some(item.check_id.clone());
    f.status = Some("confirmed".into());
    f.confidence = item.confidence;
    f.evidence
        .insert("check_id".into(), serde_json::json!(item.check_id));
    f.evidence
        .insert("status".into(), serde_json::json!(item.status));
    f.evidence.insert(
        "evidence_refs".into(),
        serde_json::to_value(&item.evidence).unwrap_or(serde_json::json!([])),
    );
    s.save_finding(&f).map_err(|e| e.to_string())?;
    let mut updated_item = item.clone();
    updated_item.finding_id = Some(f.id);
    updated_item.updated_at = chrono::Utc::now();
    s.save_checklist_item(&updated_item)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(f).map_err(|e| e.to_string())
}

#[tauri::command]
fn save_scope(
    project_id: String,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let scope = ScopePolicy { allow, deny };
    s.save_scope(&project_id, &scope)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(scope).map_err(|e| e.to_string())
}

#[tauri::command]
fn get_scope(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let scope = s
        .get_scope(&project_id)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    serde_json::to_value(scope).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_project(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.export_project_bundle(&project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_confirmed_checklist(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.export_confirmed_checklist(&project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_confirmed_checklist_csv(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<String, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.export_confirmed_checklist_csv(&project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_confirmed_checklist_html(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<String, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.export_confirmed_checklist_html(&project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn project_timeline(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s
        .project_timeline(&project_id, 200)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
async fn probe_targets(
    project_id: Option<String>,
    targets: Vec<String>,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    {
        let guard = state.lock().map_err(|_| "state lock")?;
        let storage = guard.storage()?;
        require_authorized_targets(&storage, project_id.as_deref(), &targets)?;
    }
    let scope = ScopePolicy { allow, deny };
    let cfg = ReconConfig::default();
    let results = probe_urls(targets, &scope, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_value(&results).map_err(|e| e.to_string())?;
    if let Some(pid) = project_id.clone() {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        let arr = json.as_array().cloned().unwrap_or_default();
        let _ = s.save_recon_results(Some(&pid), "probe", &arr);
        for r in &arr {
            if let Some(url) = r.get("url").and_then(|v| v.as_str()) {
                let asset = serde_json::json!({"id":uuid::Uuid::new_v4().to_string(),"project_id":pid,"kind":"url","value":url,"source":"probe","created_at":chrono::Utc::now().to_rfc3339(),"meta":{"status":r.get("status")}});
                let _ = s.save_asset(&asset);
            }
        }
    }
    Ok(json)
}

#[tauri::command]
async fn fuzz_probe(
    project_id: Option<String>,
    base_url: String,
    words: Vec<String>,
    wordlist_pack: Option<String>,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let scope = ScopePolicy { allow, deny };
    let mut all_words = words;
    if let Some(pack) = wordlist_pack {
        let packs = list_wordlist_packs(state.clone())?;
        if let Some(arr) = packs.as_array() {
            if let Some(p) = arr
                .iter()
                .find(|p| p.get("name").and_then(|n| n.as_str()) == Some(pack.as_str()))
            {
                if let Some(ws) = p.get("words").and_then(|w| w.as_array()) {
                    all_words.extend(ws.iter().filter_map(|w| w.as_str().map(String::from)));
                }
            }
        }
    }
    all_words.sort();
    all_words.dedup();
    let targets = generate_fuzz_targets(&base_url, &all_words, 300).map_err(|e| e.to_string())?;
    {
        let guard = state.lock().map_err(|_| "state lock")?;
        let storage = guard.storage()?;
        require_authorized_targets(&storage, project_id.as_deref(), &targets)?;
    }
    let cfg = ReconConfig::default();
    let results = probe_urls(targets, &scope, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_value(&results).map_err(|e| e.to_string())?;
    if let Some(pid) = project_id.clone() {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        let arr = json.as_array().cloned().unwrap_or_default();
        let _ = s.save_recon_results(Some(&pid), "fuzz_probe", &arr);
        for r in &arr {
            if let Some(url) = r.get("url").and_then(|v| v.as_str()) {
                let asset = serde_json::json!({"id":uuid::Uuid::new_v4().to_string(),"project_id":pid,"kind":"url","value":url,"source":"fuzz_probe","created_at":chrono::Utc::now().to_rfc3339(),"meta":{"status":r.get("status")}});
                let _ = s.save_asset(&asset);
            }
        }
    }
    Ok(json)
}

#[tauri::command]
fn list_recon_results(
    project_id: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s
        .list_recon_results(project_id.as_deref(), 200)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(rows).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_wordlist_packs(state: State<'_, Mutex<AppState>>) -> Result<serde_json::Value, String> {
    let mut packs = builtin_packs();
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let custom = s.list_wordlist_packs_db(200).map_err(|e| e.to_string())?;
    for v in custom {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or("custom")
            .to_string();
        let words = v
            .get("words")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        packs.push(fs_wordlists::WordlistPack {
            name,
            entries: vec![],
            words,
        });
    }
    serde_json::to_value(packs).map_err(|e| e.to_string())
}

#[tauri::command]
fn save_wordlist_pack(
    pack_json: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let v: serde_json::Value = serde_json::from_str(&pack_json).map_err(|e| e.to_string())?;
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    s.save_wordlist_pack(&v).map_err(|e| e.to_string())?;
    Ok(serde_json::json!({"ok": true}))
}

#[tauri::command]
fn calc_cvss(vector: String) -> Result<serde_json::Value, String> {
    let score = calculate_cvss_v31(&vector).map_err(|e| e.to_string())?;
    serde_json::to_value(score).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_project_report(
    project_id: String,
    format: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let bundle = s
        .export_project_bundle(&project_id)
        .map_err(|e| e.to_string())?;
    let project = bundle
        .get("project")
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(&project_id);
    let findings = bundle
        .get("findings")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let checklist = bundle
        .get("checklist_review")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let out = match format.as_str() {
        "json" => render_report_json(project, &findings, &checklist).to_string(),
        "md" | "markdown" => render_report_markdown(project, &findings),
        "html" => render_report_html(project, &findings, &checklist),
        "enterprise" => render_enterprise_html(project, &findings, &checklist),
        "csv" => render_report_csv(&findings),
        "sarif" => render_report_sarif_like(project, &findings).to_string(),
        _ => {
            return Err("unsupported format; use json, md, html, enterprise, csv, or sarif".into());
        }
    };
    Ok(serde_json::json!({"format": format, "content": out}))
}

#[tauri::command]
async fn ai_complete(
    prompt: String,
    agent: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let cfg = {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        s.latest_config()
            .map_err(|e| e.to_string())?
            .unwrap_or_default()
    };
    let provider = provider_from_config(&cfg);
    let req = fs_ai::AiRequest {
        agent: agent.unwrap_or_else(|| "project".into()),
        prompt,
        context: serde_json::json!({}),
    };
    let resp = provider.complete(&req).await.map_err(|e| e.to_string())?;
    serde_json::to_value(resp).map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_check(
    project_id: String,
    check_id: String,
    target: String,
    authorization_json: Option<String>,
    app: tauri::AppHandle,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    {
        let st = state.lock().map_err(|_| "state lock")?;
        let storage = st.storage()?;
        require_authorized_targets(&storage, Some(&project_id), &[target.clone()])?;
    }
    let scope = {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        s.get_scope(&project_id)
            .map_err(|e| e.to_string())?
            .unwrap_or_default()
    };
    if !scope.allow.is_empty() || !scope.deny.is_empty() {
        scope.assert_allowed(&target).map_err(|e| e.to_string())?;
    }
    let tpl = fs_checklists::template_for_check(&check_id)
        .ok_or_else(|| format!("unknown check_id: {check_id}"))?;
    let tool_id = tpl
        .default_tools
        .first()
        .cloned()
        .ok_or_else(|| "no default tool mapped".to_string())?;
    let args = match tool_id.as_str() {
        "nuclei" => vec![
            "-u".into(),
            target.clone(),
            "-severity".into(),
            "low,medium,high,critical".into(),
        ],
        "nikto" => vec!["-h".into(), target.clone()],
        "sqlmap" => vec![
            "-u".into(),
            target.clone(),
            "--batch".into(),
            "--level=1".into(),
            "--risk=1".into(),
        ],
        "nmap" => vec!["-sV".into(), target.clone()],
        _ => vec![target.clone()],
    };
    let profile = tpl.default_profiles.first().cloned();
    let run = run_tool(
        tool_id.clone(),
        args,
        profile,
        Some(project_id.clone()),
        Some(check_id.clone()),
        authorization_json,
        app,
        state,
    )
    .await?;
    Ok(serde_json::json!({"check_id": check_id, "tool_id": tool_id, "target": target, "run": run}))
}

// ---------------------------------------------------------------------------
// Phase 1: smart fuzzing, subdomain/cloud recon, triage, password gen, wordlist
// registry.
// ---------------------------------------------------------------------------

fn parse_strategies(names: Option<Vec<String>>) -> Vec<mutators::Mutator> {
    let Some(names) = names else {
        return mutators::default_strategies();
    };
    let mut out = Vec::new();
    for n in names {
        let m = match n.as_str() {
            "wordlist" => mutators::Mutator::Wordlist,
            "numeric" => mutators::Mutator::Numeric,
            "boundary" => mutators::Mutator::Boundary,
            "boolean" => mutators::Mutator::Boolean,
            "type_juggle" => mutators::Mutator::TypeJuggle,
            "case" => mutators::Mutator::Case,
            "encoding" => mutators::Mutator::Encoding,
            "path_traversal" => mutators::Mutator::PathTraversal,
            "affix" => mutators::Mutator::Affix,
            _ => continue,
        };
        out.push(m);
    }
    if out.is_empty() {
        mutators::default_strategies()
    } else {
        out
    }
}

fn persist_probe(s: &Storage, project_id: &Option<String>, kind: &str, json: &serde_json::Value) {
    if let Some(pid) = project_id {
        let arr = json.as_array().cloned().unwrap_or_default();
        let _ = s.save_recon_results(Some(pid), kind, &arr);
        for r in &arr {
            if let Some(url) = r.get("url").and_then(|v| v.as_str()) {
                let asset = serde_json::json!({"id":uuid::Uuid::new_v4().to_string(),"project_id":pid,"kind":"url","value":url,"source":kind,"created_at":chrono::Utc::now().to_rfc3339(),"meta":{"status":r.get("status")}});
                let _ = s.save_asset(&asset);
            }
        }
    }
}

/// Smart fuzzing: mutator-driven payload generation + scoped probing + triage
/// (dedup, SimHash clustering, novelty scoring against a soft-404 baseline).
#[tauri::command]
async fn smart_fuzz(
    project_id: Option<String>,
    base_url: String,
    words: Vec<String>,
    strategies: Option<Vec<String>>,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let scope = ScopePolicy { allow, deny };
    let strat = parse_strategies(strategies);
    let targets = generate_smart_fuzz_targets(&base_url, &words, &strat, &scope, 300)
        .map_err(|e| e.to_string())?;
    let cfg = ReconConfig::default();
    // Baseline calibration via unlikely control paths (soft-404 detection).
    let controls: Vec<String> = (0..2)
        .map(|i| {
            format!(
                "{}/fablescope-control-{}-{}",
                base_url.trim_end_matches('/'),
                i,
                uuid::Uuid::new_v4()
            )
        })
        .collect();
    let mut gated_targets = targets.clone();
    gated_targets.extend(controls.iter().cloned());
    require_authorized_targets_in_state(&state, project_id.as_deref(), &gated_targets)?;
    let baseline_results = probe_urls(controls, &scope, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let baseline = fs_recon::calibrate(&baseline_results);
    let results = probe_urls(targets, &scope, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let enriched = enrich_results(&results, Some(&baseline));
    let json = serde_json::to_value(&results).map_err(|e| e.to_string())?;
    {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        persist_probe(&s, &project_id, "smart_fuzz", &json);
    }
    Ok(serde_json::json!({"results": json, "triage": enriched, "strategies": strat}))
}

/// Subdomain recon: offline candidate generation (brute + permutation), scoped
/// probing, and asset-graph construction.
#[tauri::command]
async fn subdomain_scan(
    project_id: Option<String>,
    root: String,
    extra_prefixes: Vec<String>,
    known: Vec<String>,
    probe: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let mut scope = ScopePolicy { allow, deny };
    if scope.allow.is_empty() {
        scope.allow.push(root.clone());
    }
    let candidates = subdomain::generate_candidates(&root, &extra_prefixes, &known, &scope, 500);
    let mut graph = subdomain::AssetGraph::new();
    for c in &candidates {
        graph.ingest_subdomain(&root, c, "candidate");
    }
    let mut results_json = serde_json::json!([]);
    if probe {
        let urls = subdomain::candidate_urls(&candidates);
        require_authorized_targets_in_state(&state, project_id.as_deref(), &urls)?;
        let cfg = ReconConfig::default();
        let results = probe_urls(urls, &scope, &cfg)
            .await
            .map_err(|e| e.to_string())?;
        for r in &results {
            if r.status.is_some() {
                let host = r
                    .url
                    .split("://")
                    .nth(1)
                    .and_then(|rest| rest.split('/').next())
                    .unwrap_or("");
                if !host.is_empty() {
                    graph.ingest_subdomain(&root, host, "resolved");
                }
            }
        }
        results_json = serde_json::to_value(&results).map_err(|e| e.to_string())?;
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        persist_probe(&s, &project_id, "subdomain", &results_json);
    }
    Ok(serde_json::json!({
        "root": root,
        "candidate_count": candidates.len(),
        "candidates": candidates,
        "graph": {"nodes": graph.nodes(), "edges": graph.edges(), "node_count": graph.node_count()},
        "results": results_json,
    }))
}

/// Cloud exposure recon: storage-bucket candidate generation + scoped read-only
/// probing + exposure-indicator scoring.
#[tauri::command]
async fn cloud_scan(
    project_id: Option<String>,
    base_names: Vec<String>,
    probe: bool,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let scope = ScopePolicy { allow, deny };
    let providers = cloud::CloudProvider::all();
    let candidates = cloud::storage_candidates_scoped(&base_names, &providers, &scope, 400);
    let mut indicators: Vec<cloud::ExposureIndicator> = Vec::new();
    let mut results_json = serde_json::json!([]);
    if probe {
        require_authorized_targets_in_state(&state, project_id.as_deref(), &candidates)?;
        let cfg = ReconConfig::default();
        let results = probe_urls(candidates.clone(), &scope, &cfg)
            .await
            .map_err(|e| e.to_string())?;
        for r in &results {
            indicators.extend(cloud::exposure_indicators(r));
        }
        results_json = serde_json::to_value(&results).map_err(|e| e.to_string())?;
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        persist_probe(&s, &project_id, "cloud", &results_json);
        // Persist high-signal exposure indicators as findings.
        if let Some(pid_str) = &project_id {
            if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
                for ind in indicators
                    .iter()
                    .filter(|i| matches!(i.severity, Severity::High | Severity::Critical))
                {
                    if let Ok(mut f) = fs_core::Finding::new(
                        pid,
                        format!("Cloud exposure: {}", ind.indicator),
                        ind.severity.clone(),
                    ) {
                        f.description = ind.detail.clone();
                        f.status = Some("potential".into());
                        f.evidence.insert("url".into(), serde_json::json!(ind.url));
                        f.evidence
                            .insert("provider".into(), serde_json::json!(ind.provider));
                        let _ = s.save_finding(&f);
                    }
                }
            }
        }
    }
    Ok(serde_json::json!({
        "candidate_count": candidates.len(),
        "candidates": candidates,
        "indicators": indicators,
        "results": results_json,
    }))
}

/// Triage saved recon results: dedup, cluster, novelty-score.
#[tauri::command]
fn triage_recon(
    project_id: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s
        .list_recon_results(Some(&project_id), 1000)
        .map_err(|e| e.to_string())?;
    let results: Vec<fs_recon::HttpProbeResult> = rows
        .iter()
        .filter_map(|r| serde_json::from_value(r.clone()).ok())
        .collect();
    let enriched = enrich_results(&results, None);
    serde_json::to_value(enriched).map_err(|e| e.to_string())
}

/// Filter + group saved recon results. `filters` is a JSON array of filter
/// predicates; `group_by` is one of status/status_class/content_type/host.
#[tauri::command]
fn query_recon(
    project_id: String,
    filters: Option<String>,
    group_by: Option<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let st = state.lock().map_err(|_| "state lock")?;
    let s = st.storage()?;
    let rows = s
        .list_recon_results(Some(&project_id), 1000)
        .map_err(|e| e.to_string())?;
    let filters: Vec<Filter> = match filters {
        Some(f) if !f.trim().is_empty() => serde_json::from_str(&f).map_err(|e| e.to_string())?,
        _ => vec![],
    };
    let filtered = apply_filters(&rows, &filters);
    let grouped = match group_by.as_deref() {
        Some("status") => serde_json::to_value(group(&filtered, GroupBy::Status)).ok(),
        Some("status_class") => serde_json::to_value(group(&filtered, GroupBy::StatusClass)).ok(),
        Some("content_type") => serde_json::to_value(group(&filtered, GroupBy::ContentType)).ok(),
        Some("host") => serde_json::to_value(group(&filtered, GroupBy::Host)).ok(),
        _ => None,
    };
    Ok(serde_json::json!({"count": filtered.len(), "results": filtered, "groups": grouped}))
}

/// Generate algorithmic passwords under a policy (CSPRNG, offline).
#[tauri::command]
fn generate_passwords(
    policy_json: Option<String>,
    count: usize,
) -> Result<serde_json::Value, String> {
    let policy: password::PasswordPolicy = match policy_json {
        Some(p) if !p.trim().is_empty() => serde_json::from_str(&p).map_err(|e| e.to_string())?,
        _ => password::PasswordPolicy::default(),
    };
    let out = password::generate(&policy, count.clamp(1, 1000), None);
    serde_json::to_value(out).map_err(|e| e.to_string())
}

/// Generate a Diceware-style passphrase (offline).
#[tauri::command]
fn generate_passphrase(
    words: usize,
    separator: Option<String>,
) -> Result<serde_json::Value, String> {
    let list = password::default_passphrase_words();
    let c = password::generate_passphrase(
        &list,
        words.clamp(2, 32),
        &separator.unwrap_or_else(|| "-".into()),
        None,
    );
    serde_json::to_value(c).map_err(|e| e.to_string())
}

/// Apply mangling rules to a base word (authorized credential-audit use).
#[tauri::command]
fn mangle_word(base: String) -> Result<serde_json::Value, String> {
    let out = password::mangle(&base, password::Provenance::Algorithmic);
    serde_json::to_value(out).map_err(|e| e.to_string())
}

fn registry_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("wordlist-registry.json"))
}

fn load_registry(app: &tauri::AppHandle) -> Result<WordlistRegistry, String> {
    let path = registry_path(app)?;
    if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if let Ok(reg) = serde_json::from_str::<WordlistRegistry>(&text) {
            return Ok(reg);
        }
    }
    Ok(WordlistRegistry::with_builtin_sources())
}

fn save_registry(app: &tauri::AppHandle, reg: &WordlistRegistry) -> Result<(), String> {
    let path = registry_path(app)?;
    std::fs::write(
        &path,
        serde_json::to_string_pretty(reg).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

/// List wordlist sources and their active pinned versions.
#[tauri::command]
fn list_wordlist_sources(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let reg = load_registry(&app)?;
    let sources: Vec<serde_json::Value> = reg
        .sources()
        .into_iter()
        .map(|src| {
            let active = reg.active_version(&src.id).ok();
            let versions = reg.versions(&src.id).map(|v| v.len()).unwrap_or(0);
            serde_json::json!({"source": src, "active_version": active, "version_count": versions})
        })
        .collect();
    Ok(serde_json::json!(sources))
}

/// Register a fetched wordlist as a new immutable version (content-addressed).
#[tauri::command]
fn add_wordlist_version(
    app: tauri::AppHandle,
    source_id: String,
    version: String,
    content: String,
) -> Result<serde_json::Value, String> {
    let mut reg = load_registry(&app)?;
    let v = reg
        .add_version(&source_id, version, content.as_bytes(), None)
        .map_err(|e| e.to_string())?;
    save_registry(&app, &reg)?;
    serde_json::to_value(v).map_err(|e| e.to_string())
}

/// Pin a source to a specific version hash, or roll back to the previous one.
#[tauri::command]
fn pin_wordlist_version(
    app: tauri::AppHandle,
    source_id: String,
    sha256: Option<String>,
    rollback: bool,
) -> Result<serde_json::Value, String> {
    let mut reg = load_registry(&app)?;
    let result = if rollback {
        let v = reg.rollback(&source_id).map_err(|e| e.to_string())?;
        serde_json::to_value(v).map_err(|e| e.to_string())?
    } else {
        let sha = sha256.ok_or("sha256 required when not rolling back")?;
        reg.pin(&source_id, &sha).map_err(|e| e.to_string())?;
        serde_json::json!({"pinned": sha})
    };
    save_registry(&app, &reg)?;
    Ok(result)
}

/// List the immutable version history for a wordlist source.
#[tauri::command]
fn list_wordlist_versions(
    app: tauri::AppHandle,
    source_id: String,
) -> Result<serde_json::Value, String> {
    let reg = load_registry(&app)?;
    let versions = reg.versions(&source_id).map_err(|e| e.to_string())?;
    serde_json::to_value(versions).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Phase 2: hash identification, encoders/decoders, credential-audit adapters.
// ---------------------------------------------------------------------------

/// Identify likely hash types for an input, ranked by confidence.
#[tauri::command]
fn identify_hash(input: String) -> Result<serde_json::Value, String> {
    serde_json::to_value(hashid::identify(&input)).map_err(|e| e.to_string())
}

/// Encode or decode a string with a codec (base64/hex/url/html_entity/rot13).
#[tauri::command]
fn codec_transform(
    codec_name: String,
    input: String,
    decode: bool,
) -> Result<serde_json::Value, String> {
    let c = match codec_name.as_str() {
        "base64" => codec::Codec::Base64,
        "hex" => codec::Codec::Hex,
        "url" => codec::Codec::Url,
        "html_entity" => codec::Codec::HtmlEntity,
        "rot13" => codec::Codec::Rot13,
        _ => return Err("unknown codec; use base64/hex/url/html_entity/rot13".into()),
    };
    let out = if decode {
        codec::decode(c, &input).map_err(|e| e.to_string())?
    } else {
        codec::encode(c, &input)
    };
    Ok(serde_json::json!({"codec": codec_name, "decode": decode, "output": out}))
}

/// Scope-guarded web crawl from a start URL: extracts links, forms, JS
/// endpoints, and parameter names (persisted as recon results for fuzzing).
#[tauri::command]
async fn crawl_site(
    project_id: Option<String>,
    start_url: String,
    max_pages: Option<usize>,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let mut scope = ScopePolicy { allow, deny };
    if scope.allow.is_empty() {
        if let Some(h) = start_url
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
        {
            scope.allow.push(h.to_string());
        }
    }
    require_authorized_targets_in_state(&state, project_id.as_deref(), &[start_url.clone()])?;
    let cfg = ReconConfig::default();
    let result = fs_recon::crawl::crawl(
        vec![start_url.clone()],
        &scope,
        &cfg,
        max_pages.unwrap_or(25),
    )
    .await
    .map_err(|e| e.to_string())?;
    if let Some(pid) = &project_id {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        let rows: Vec<serde_json::Value> = result.urls.iter().map(|u| serde_json::json!({"id": uuid::Uuid::new_v4().to_string(), "kind": "crawl_url", "url": u})).collect();
        let _ = s.save_recon_results(Some(pid), "crawl", &rows);
    }
    serde_json::to_value(result).map_err(|e| e.to_string())
}

/// Run native web security checks (headers/CORS/cookies, WSTG-mapped) against a
/// scoped target and return observations; failing checks persist as findings.
#[tauri::command]
async fn web_analyze(
    project_id: Option<String>,
    target: String,
    allow: Vec<String>,
    deny: Vec<String>,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let scope = ScopePolicy { allow, deny };
    if !scope.allow.is_empty() || !scope.deny.is_empty() {
        scope.assert_allowed(&target).map_err(|e| e.to_string())?;
    }
    require_authorized_targets_in_state(&state, project_id.as_deref(), &[target.clone()])?;
    let cfg = ReconConfig::default();
    let results = probe_urls(vec![target.clone()], &scope, &cfg)
        .await
        .map_err(|e| e.to_string())?;
    let r = results
        .into_iter()
        .next()
        .ok_or("target did not respond or was out of scope")?;
    let observations = fs_recon::webcheck::analyze_all(&r);
    if let Some(pid_str) = &project_id {
        if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
            let st = state.lock().map_err(|_| "state lock")?;
            let s = st.storage()?;
            for o in observations.iter().filter(|o| {
                !o.passed
                    && matches!(
                        o.severity,
                        Severity::Medium | Severity::High | Severity::Critical
                    )
            }) {
                if let Ok(mut f) = fs_core::Finding::new(
                    pid,
                    format!("{} ({})", o.check, o.wstg),
                    o.severity.clone(),
                ) {
                    f.description = o.detail.clone();
                    f.status = Some("potential".into());
                    f.source_check_id = Some(o.wstg.clone());
                    f.evidence
                        .insert("target".into(), serde_json::json!(target));
                    let _ = s.save_finding(&f);
                }
            }
        }
    }
    Ok(serde_json::json!({"target": target, "observations": observations}))
}

/// Import an OpenAPI/Swagger (JSON) or GraphQL SDL spec into a normalized
/// endpoint + parameter inventory. Discovered parameter names are persisted as
/// recon results so they seed param fuzzing.
#[tauri::command]
fn import_api_spec(
    project_id: Option<String>,
    kind: String,
    content: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let inv = match kind.as_str() {
        "openapi" | "swagger" => {
            let doc: serde_json::Value =
                serde_json::from_str(&content).map_err(|e| format!("invalid JSON spec: {e}"))?;
            fs_recon::parse_openapi(&doc)
        }
        "graphql" => fs_recon::parse_graphql_sdl(&content),
        _ => return Err("kind must be 'openapi', 'swagger', or 'graphql'".into()),
    };
    if let Some(pid) = &project_id {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        let rows: Vec<serde_json::Value> = inv.endpoints.iter().map(|e| {
            serde_json::json!({"id": uuid::Uuid::new_v4().to_string(), "kind": "api_endpoint", "method": e.method, "url": e.path, "operation_id": e.operation_id, "params": e.params})
        }).collect();
        let _ = s.save_recon_results(Some(pid), "api_spec", &rows);
    }
    let endpoint_count = inv.endpoints.len();
    let param_names = inv.param_names();
    Ok(serde_json::json!({
        "inventory": inv,
        "endpoint_count": endpoint_count,
        "param_names": param_names,
    }))
}

/// Build an authorized Hashcat/John command for a credential-audit job. Does NOT
/// execute — returns the argument vector for review; execution runs through the
/// gated tool manager. `authorized` must be true or the build is refused.
#[tauri::command]
fn build_credential_audit(
    job_json: String,
    engine: String,
    sample_hash: Option<String>,
    john_format: Option<String>,
) -> Result<serde_json::Value, String> {
    let job: credential_audit::CredentialAuditJob =
        serde_json::from_str(&job_json).map_err(|e| e.to_string())?;
    let args = match engine.as_str() {
        "hashcat" => credential_audit::build_hashcat_args(&job, sample_hash.as_deref())
            .map_err(|e| e.to_string())?,
        "john" => {
            credential_audit::build_john_args(&job, john_format.as_deref(), sample_hash.as_deref())
                .map_err(|e| e.to_string())?
        }
        _ => return Err("engine must be 'hashcat' or 'john'".into()),
    };
    Ok(
        serde_json::json!({"engine": engine, "args": args, "resolved_mode": job.resolve_mode(sample_hash.as_deref())}),
    )
}

// ---------------------------------------------------------------------------
// Phase 2/3: OOB validation, AD offline analysis, external-tool import adapters.
// ---------------------------------------------------------------------------

fn oob_engine_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("oob-correlations.json"))
}

fn load_oob(app: &tauri::AppHandle) -> OobEngine {
    if let Ok(p) = oob_engine_path(app) {
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Ok(e) = serde_json::from_str::<OobEngine>(&text) {
                return e;
            }
        }
    }
    OobEngine::new()
}

fn save_oob(app: &tauri::AppHandle, eng: &OobEngine) -> Result<(), String> {
    let p = oob_engine_path(app)?;
    std::fs::write(
        &p,
        serde_json::to_string_pretty(eng).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

fn parse_oob_class(name: &str) -> Result<OobClass, String> {
    Ok(match name {
        "ssrf" => OobClass::Ssrf,
        "blind_rce" => OobClass::BlindRce,
        "xxe" => OobClass::Xxe,
        "blind_sqli" => OobClass::BlindSqli,
        "dns" | "dns_pingback" => OobClass::DnsPingback,
        _ => return Err("class must be ssrf/blind_rce/xxe/blind_sqli/dns".into()),
    })
}

/// Mint a safe OOB payload + correlation for a blind-vuln test (no-VPS mode:
/// pass the interaction domain from a public provider such as Interactsh). If
/// `provider_domain` is empty the blind check is reported as blocked.
#[tauri::command]
fn oob_mint(
    app: tauri::AppHandle,
    provider_domain: String,
    class: String,
    target: String,
    check_id: Option<String>,
) -> Result<serde_json::Value, String> {
    let class = parse_oob_class(&class)?;
    let provider = StaticProvider {
        name: "configured".into(),
        domain: provider_domain.clone(),
        active: !provider_domain.trim().is_empty(),
    };
    let mut eng = load_oob(&app);
    match eng.mint(&provider, class, &target, check_id) {
        Some(payload) => {
            save_oob(&app, &eng)?;
            serde_json::to_value(payload).map_err(|e| e.to_string())
        }
        None => Ok(
            serde_json::json!({"blocked": true, "reason": "no active OOB provider configured; set an interaction domain to enable blind checks"}),
        ),
    }
}

/// Match observed OOB callbacks to registered correlations. Confirmed
/// interactions (deterministic token match) are saved as findings.
#[tauri::command]
fn oob_match(
    project_id: Option<String>,
    callbacks_json: String,
    state: State<'_, Mutex<AppState>>,
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let callbacks: Vec<fs_oob::Callback> =
        serde_json::from_str(&callbacks_json).map_err(|e| e.to_string())?;
    let eng = load_oob(&app);
    let confirmed = eng.match_all(&callbacks);
    if let Some(pid_str) = &project_id {
        if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
            let st = state.lock().map_err(|_| "state lock")?;
            let s = st.storage()?;
            for c in &confirmed {
                if let Ok(mut f) = fs_core::Finding::new(
                    pid,
                    format!("Confirmed OOB interaction ({:?})", c.correlation.class),
                    Severity::High,
                ) {
                    f.status = Some("confirmed".into());
                    f.correlation_id = Some(c.correlation.token.clone());
                    f.source_check_id = c.correlation.check_id.clone();
                    f.description = format!(
                        "Out-of-band callback from {} confirmed test against {}",
                        c.callback.host, c.correlation.target
                    );
                    f.evidence.insert(
                        "callback".into(),
                        serde_json::to_value(&c.callback).unwrap_or_default(),
                    );
                    let _ = s.save_finding(&f);
                }
            }
        }
    }
    Ok(serde_json::json!({"confirmed_count": confirmed.len(), "confirmed": confirmed}))
}

/// Parse an authorized AD credential dump (NTDS/secretsdump, NetNTLM, Kerberos
/// roast artifacts) into normalized records + a risk summary. High-risk items
/// are saved as findings. No cracking is performed.
#[tauri::command]
fn ad_parse_dump(
    project_id: Option<String>,
    text: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let artifacts = fs_ad::parse_dump(&text);
    let summary = fs_ad::summarize(&artifacts);
    if let Some(pid_str) = &project_id {
        if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
            let st = state.lock().map_err(|_| "state lock")?;
            let s = st.storage()?;
            for a in artifacts.iter().filter(|a| a.risk >= 70) {
                let title = format!(
                    "AD risk: {:?} {}",
                    a.kind,
                    a.username.clone().unwrap_or_default()
                );
                if let Ok(mut f) = fs_core::Finding::new(pid, title, Severity::High) {
                    f.status = Some("potential".into());
                    f.description = a.rationale.join("; ");
                    f.evidence.insert("kind".into(), serde_json::json!(a.kind));
                    f.evidence
                        .insert("hashcat_mode".into(), serde_json::json!(a.hashcat_mode));
                    let _ = s.save_finding(&f);
                }
            }
        }
    }
    Ok(serde_json::json!({"summary": summary, "artifacts": artifacts}))
}

/// Import a BloodHound users/computers JSON export into normalized AD objects.
#[tauri::command]
fn ad_import_bloodhound(
    project_id: Option<String>,
    kind: String,
    content: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let doc: serde_json::Value =
        serde_json::from_str(&content).map_err(|e| format!("invalid BloodHound JSON: {e}"))?;
    let objects = fs_ad::import_bloodhound(&doc, &kind);
    if let Some(pid) = &project_id {
        let st = state.lock().map_err(|_| "state lock")?;
        let s = st.storage()?;
        for o in &objects {
            let asset = serde_json::json!({"id": uuid::Uuid::new_v4().to_string(), "project_id": pid, "kind": "ad_object", "value": o.name, "source": "bloodhound", "created_at": chrono::Utc::now().to_rfc3339(), "meta": {"risk_tags": o.risk_tags, "ad_kind": o.kind}});
            let _ = s.save_asset(&asset);
        }
    }
    Ok(serde_json::json!({"count": objects.len(), "objects": objects}))
}

/// List built-in external-tool import adapters.
#[tauri::command]
fn list_import_adapters() -> serde_json::Value {
    serde_json::to_value(AdapterRegistry::with_builtins().list()).unwrap_or(serde_json::json!([]))
}

/// Import external-tool output through an adapter, normalizing it into findings.
#[tauri::command]
fn import_tool_output(
    project_id: Option<String>,
    adapter_id: String,
    content: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let reg = AdapterRegistry::with_builtins();
    let manifest = reg
        .get(&adapter_id)
        .ok_or_else(|| format!("unknown adapter: {adapter_id}"))?
        .clone();
    let findings = fs_adapters::parse_with(&manifest, &content);
    if let Some(pid_str) = &project_id {
        if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
            let st = state.lock().map_err(|_| "state lock")?;
            let s = st.storage()?;
            for nf in &findings {
                let sev = match nf.severity.as_str() {
                    "critical" => Severity::Critical,
                    "high" => Severity::High,
                    "medium" => Severity::Medium,
                    "low" => Severity::Low,
                    _ => Severity::Info,
                };
                if let Ok(mut f) = fs_core::Finding::new(pid, nf.title.clone(), sev) {
                    f.status = Some("imported".into());
                    f.description =
                        format!("Imported from {} ({})", nf.source_tool, manifest.module);
                    f.source_check_id = nf.reference.clone();
                    f.evidence
                        .insert("target".into(), serde_json::json!(nf.target));
                    f.evidence
                        .insert("source_tool".into(), serde_json::json!(nf.source_tool));
                    let _ = s.save_finding(&f);
                }
            }
        }
    }
    Ok(
        serde_json::json!({"adapter": adapter_id, "module": manifest.module, "count": findings.len(), "findings": findings}),
    )
}

// ---------------------------------------------------------------------------
// Phase 3: WiFi (capability matrix + capture parsing + gated audit planning),
// Red Team (ATT&CK catalog + emulation planning), Mobile (manifest analysis).
// ---------------------------------------------------------------------------

/// Report the wireless capability matrix for the current platform.
#[tauri::command]
fn wifi_capabilities() -> serde_json::Value {
    serde_json::to_value(fs_wifi::capability_matrix()).unwrap_or(serde_json::json!([]))
}

/// Parse captured WiFi material (Hashcat 22000 lines) into normalized records.
#[tauri::command]
fn wifi_parse_captures(text: String) -> serde_json::Value {
    serde_json::to_value(fs_wifi::parse_captures(&text)).unwrap_or(serde_json::json!([]))
}

/// Build a gated Hashcat 22000 audit plan for captured WiFi material (command
/// only; execution requires hardware/authorization and stays gated).
#[tauri::command]
fn wifi_plan_audit(
    captures_json: String,
    hash_file: String,
    wordlist: String,
    authorized: bool,
) -> Result<serde_json::Value, String> {
    let captures: Vec<fs_wifi::WifiCapture> =
        serde_json::from_str(&captures_json).map_err(|e| e.to_string())?;
    let plan = fs_wifi::plan_audit(&captures, &hash_file, &wordlist, authorized)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(plan).map_err(|e| e.to_string())
}

/// List the curated MITRE ATT&CK technique catalog.
#[tauri::command]
fn redteam_catalog() -> serde_json::Value {
    serde_json::to_value(fs_redteam::technique_catalog()).unwrap_or(serde_json::json!([]))
}

/// Build an authorized adversary-emulation plan from ATT&CK technique IDs.
#[tauri::command]
fn redteam_build_plan(
    name: String,
    technique_ids: Vec<String>,
    objective: String,
    authorized: bool,
) -> Result<serde_json::Value, String> {
    let plan = fs_redteam::build_plan(&name, &technique_ids, &objective, authorized)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(plan).map_err(|e| e.to_string())
}

/// Analyze an AndroidManifest.xml for MASVS-relevant issues; medium/high issues
/// are persisted as findings.
#[tauri::command]
fn mobile_analyze_manifest(
    project_id: Option<String>,
    content: String,
    state: State<'_, Mutex<AppState>>,
) -> Result<serde_json::Value, String> {
    let observations = fs_mobile::analyze_android_manifest(&content);
    let summary = fs_mobile::summarize(&observations);
    if let Some(pid_str) = &project_id {
        if let Ok(pid) = uuid::Uuid::parse_str(pid_str) {
            let st = state.lock().map_err(|_| "state lock")?;
            let s = st.storage()?;
            for o in observations
                .iter()
                .filter(|o| o.severity == "high" || o.severity == "medium")
            {
                let sev = if o.severity == "high" {
                    Severity::High
                } else {
                    Severity::Medium
                };
                if let Ok(mut f) =
                    fs_core::Finding::new(pid, format!("{} ({})", o.check, o.masvs), sev)
                {
                    f.status = Some("potential".into());
                    f.source_check_id = Some(o.masvs.clone());
                    f.description = o.detail.clone();
                    let _ = s.save_finding(&f);
                }
            }
        }
    }
    Ok(serde_json::json!({"summary": summary, "observations": observations}))
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let db_path = dir.join("fablescope.db");
            let sink = Arc::new(SqliteEventSink::from_path(&db_path).map_err(|e| e.to_string())?);
            let bus = EventBus::with_sink(fs_bus::BusConfig::default(), sink)
                .map_err(|e| e.to_string())?;
            let jobs = JobManager::new(bus.clone(), 8).map_err(|e| e.to_string())?;
            // Bridge the bounded event bus to the desktop UI. Events are
            // persisted by the bus sink and forwarded as Tauri events; the
            // listener is started once at app setup and never executes actions.
            let stream_bus = bus.clone();
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut receiver = stream_bus.subscribe();
                while let Ok(event) = receiver.recv().await {
                    let _ = handle.emit("fablescope://event", event);
                }
            });
            app.manage(Mutex::new(AppState {
                db_path,
                bus,
                jobs,
                handles: Mutex::new(BTreeMap::new()),
                api_server: Mutex::new(None),
            }));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            health,
            app_info,
            dashboard_stats,
            list_jobs,
            create_job,
            bus_create_job,
            bus_job_start,
            bus_job_progress,
            bus_job_complete,
            bus_job_fail,
            bus_job_cancel,
            bus_events,
            bus_metrics,
            bus_jobs,
            emit_event,
            list_events,
            authorize_project,
            list_authorizations,
            revoke_authorization,
            save_retest,
            list_retests,
            save_settings_profile,
            list_settings_profiles,
            resolve_settings_profile,
            search_project,
            db_maintenance,
            backup_database,
            delete_project,
            import_project,
            register_plugin,
            list_plugins,
            http_fetch,
            ml_anomaly_score,
            rank_project_findings,
            browser_plan_flow,
            browser_replay_plan,
            net_scan,
            net_import,
            api_route_demo,
            api_server_start,
            api_server_stop,
            webhook_dry_run,
            tracker_preview,
            intel_plan_updates,
            intel_scan_pack,
            ai_complete_scoped,
            tool_catalog,
            tool_approval_gate,
            tool_sandbox_plan,
            tool_normalize,
            secret_store,
            delivery_review,
            plugin_verify,
            plugin_plan,
            broker_demo,
            hardening_fuzz,
            installer_check,
            db_plan,
            list_modules,
            list_adapters,
            upsert_adapter,
            list_assets,
            get_default_config,
            get_config,
            save_config,
            save_scope,
            get_scope,
            list_projects,
            create_project,
            list_checklist,
            update_checklist_item,
            export_project,
            export_confirmed_checklist,
            export_confirmed_checklist_csv,
            export_confirmed_checklist_html,
            export_project_report,
            project_timeline,
            probe_targets,
            fuzz_probe,
            list_recon_results,
            list_wordlist_packs,
            save_wordlist_pack,
            calc_cvss,
            ai_complete,
            run_check,
            list_checklist_templates,
            seed_checklist_template,
            list_tools,
            provision_tool,
            export_tool_manifests,
            import_tool_manifests,
            run_tool,
            list_tool_runs,
            list_findings,
            promote_check_to_finding,
            list_audit,
            smart_fuzz,
            subdomain_scan,
            cloud_scan,
            triage_recon,
            query_recon,
            generate_passwords,
            generate_passphrase,
            mangle_word,
            list_wordlist_sources,
            add_wordlist_version,
            pin_wordlist_version,
            list_wordlist_versions,
            identify_hash,
            codec_transform,
            build_credential_audit,
            import_api_spec,
            crawl_site,
            web_analyze,
            oob_mint,
            oob_match,
            ad_parse_dump,
            ad_import_bloodhound,
            list_import_adapters,
            import_tool_output,
            wifi_capabilities,
            wifi_parse_captures,
            wifi_plan_audit,
            redteam_catalog,
            redteam_build_plan,
            mobile_analyze_manifest
        ])
        .run(tauri::generate_context!())
        .expect("error while running FableScope");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_authorization_requires_an_explicit_payload() {
        assert!(parse_tool_authorization(None).is_err());
        assert!(parse_tool_authorization(Some("  ")).is_err());
        assert!(parse_tool_authorization(Some("{not json}")).is_err());
        assert!(
            parse_tool_authorization(Some(
                r#"{"tier":"low","authorized":false,"reason":"x","actor":"operator"}"#
            ))
            .is_err()
        );
        assert!(
            parse_tool_authorization(Some(
                r#"{"tier":"low","authorized":true,"reason":"","actor":"operator"}"#
            ))
            .is_err()
        );

        let valid =
            r#"{"tier":"high","authorized":true,"reason":"approved test","actor":"operator"}"#;
        let parsed = parse_tool_authorization(Some(valid)).unwrap();
        assert_eq!(parsed.tier, fs_tools::RiskTier::High);
        assert!(parsed.authorized);
        assert_eq!(parsed.reason, "approved test");
    }

    #[test]
    fn authorization_input_rejects_blanket_scope() {
        assert!(validate_authorization_input("client", "ROE-1", &[], &[]).is_err());
        assert!(validate_authorization_input("", "ROE-1", &["example.com".into()], &[]).is_err());
        assert!(validate_authorization_input("client", "", &["example.com".into()], &[]).is_err());
        assert!(validate_authorization_input("client", "ROE-1", &[" ".into()], &[]).is_err());
        assert!(
            validate_authorization_input(
                "client",
                "ROE-1",
                &["example.com".into()],
                &["admin.example.com".into()]
            )
            .is_ok()
        );
    }

    #[test]
    fn builtin_manifests_declare_risk_tiers() {
        let expected = [
            ("nikto", "medium"),
            ("sqlmap", "high"),
            ("hashcat", "high"),
            ("john", "high"),
        ];
        for (tool_id, tier) in expected {
            let manifest = builtin_manifests()
                .into_iter()
                .find(|m| m.id == tool_id)
                .unwrap();
            let profile = manifest.profiles.values().next().unwrap();
            assert_eq!(profile.risk_tier, tier);
        }
    }

    #[test]
    fn target_gate_checks_are_fail_closed() {
        let storage = Storage::open_memory().unwrap();
        let project = Project::new("Gated project").unwrap();
        storage.save_project(&project).unwrap();
        let project_id = project.id.to_string();
        let targets = vec!["https://example.com".to_string()];

        // Missing project id and missing records both deny.
        assert!(require_authorized_targets(&storage, None, &targets).is_err());
        assert!(require_authorized_targets(&storage, Some(""), &targets).is_err());
        assert!(require_authorized_targets(&storage, Some(&project_id), &targets).is_err());
        assert!(require_authorized_targets(&storage, Some(&project_id), &[]).is_err());

        let mut record = fs_core::AuthorizationRecord::new(
            project.id,
            "client",
            "ROE-1",
            ScopePolicy {
                allow: vec!["example.com".into()],
                deny: Vec::new(),
            },
        );
        storage.save_authorization(&record).unwrap();
        assert!(require_authorized_targets(&storage, Some(&project_id), &targets).is_ok());
        assert!(
            require_authorized_targets(
                &storage,
                Some(&project_id),
                &["https://elsewhere.invalid".to_string()]
            )
            .is_err()
        );

        record.revoked = true;
        storage.save_authorization(&record).unwrap();
        assert!(require_authorized_targets(&storage, Some(&project_id), &targets).is_err());
    }
}
