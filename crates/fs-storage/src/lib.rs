use chrono::Utc;
use fs_config::WorkspaceConfig;
use fs_core::{ChecklistItem, Finding, Job, Project, ScopePolicy};
use fs_tools::ToolRunResult;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;
use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, StorageError>;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("authorization required: {0}")]
    Unauthorized(String),
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let conn = Connection::open(path)?;
        let mut s = Self { conn };
        s.migrate()?;
        Ok(s)
    }

    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut s = Self { conn };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&mut self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS projects (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scope_policies (
              project_id TEXT PRIMARY KEY,
              data_json TEXT NOT NULL,
              updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS jobs (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              kind TEXT NOT NULL,
              state TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              severity TEXT NOT NULL,
              title TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checklist_items (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              check_id TEXT NOT NULL,
              status TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS config_snapshots (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tool_runs (
              id TEXT PRIMARY KEY,
              tool_id TEXT NOT NULL,
              status INTEGER NOT NULL,
              started_at TEXT NOT NULL,
              finished_at TEXT NOT NULL,
              duration_ms INTEGER NOT NULL,
              artifact_dir TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              created_at TEXT NOT NULL,
              actor TEXT NOT NULL,
              action TEXT NOT NULL,
              entity_type TEXT NOT NULL,
              entity_id TEXT,
              details_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recon_results (
              id TEXT PRIMARY KEY,
              project_id TEXT,
              kind TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS wordlist_packs (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              source TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              kind TEXT NOT NULL,
              value TEXT NOT NULL,
              source TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adapters (
              id TEXT PRIMARY KEY,
              module TEXT NOT NULL,
              status TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS schema_migrations (
              version INTEGER PRIMARY KEY,
              applied_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
              id TEXT PRIMARY KEY,
              project_id TEXT,
              job_id TEXT,
              kind TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS authorizations (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              authorization_ref TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS retests (
              id TEXT PRIMARY KEY,
              project_id TEXT NOT NULL,
              finding_id TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings_profiles (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              scope TEXT NOT NULL,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS artifacts (
              id TEXT PRIMARY KEY,
              project_id TEXT,
              kind TEXT NOT NULL,
              path TEXT NOT NULL,
              sha256 TEXT,
              created_at TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS plugins (
              id TEXT PRIMARY KEY,
              name TEXT NOT NULL,
              status TEXT NOT NULL,
              data_json TEXT NOT NULL
            );
            INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(1, datetime('now'));
            CREATE INDEX IF NOT EXISTS idx_jobs_project ON jobs(project_id);
            CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
            CREATE INDEX IF NOT EXISTS idx_checklist_project ON checklist_items(project_id);
            CREATE INDEX IF NOT EXISTS idx_tool_runs_tool ON tool_runs(tool_id);
            CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id);
            CREATE INDEX IF NOT EXISTS idx_recon_project ON recon_results(project_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_wordlists_name ON wordlist_packs(name);
            CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id, kind);
            CREATE INDEX IF NOT EXISTS idx_adapters_module ON adapters(module);
            CREATE INDEX IF NOT EXISTS idx_events_project ON events(project_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_job ON events(job_id);
            CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);
            CREATE INDEX IF NOT EXISTS idx_auth_project ON authorizations(project_id);
            CREATE INDEX IF NOT EXISTS idx_retests_finding ON retests(finding_id);
            CREATE INDEX IF NOT EXISTS idx_artifacts_project ON artifacts(project_id, kind);
            "#,
        )?;
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        let mut stmt = self
            .conn
            .prepare("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")?;
        Ok(stmt.query_row([], |r| r.get(0))?)
    }

    pub fn save_project(&self, p: &Project) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO projects(id,name,created_at,data_json) VALUES(?1,?2,?3,?4)",
            params![
                p.id.to_string(),
                p.name,
                p.created_at.to_rfc3339(),
                serde_json::to_string(p)?
            ],
        )?;
        self.audit(
            "system",
            "save",
            "project",
            Some(&p.id.to_string()),
            serde_json::json!({"name": p.name}),
        )?;
        Ok(())
    }

    pub fn list_projects(&self) -> Result<Vec<Project>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM projects ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn save_scope(&self, project_id: &str, scope: &ScopePolicy) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO scope_policies(project_id,data_json,updated_at) VALUES(?1,?2,?3)",
            params![project_id, serde_json::to_string(scope)?, Utc::now().to_rfc3339()],
        )?;
        self.audit(
            "system",
            "save",
            "scope_policy",
            Some(project_id),
            serde_json::json!({}),
        )?;
        Ok(())
    }

    pub fn get_scope(&self, project_id: &str) -> Result<Option<ScopePolicy>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM scope_policies WHERE project_id=?1")?;
        let v: Option<String> = stmt
            .query_row(params![project_id], |r| r.get(0))
            .optional()?;
        Ok(match v {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    pub fn save_job(&self, job: &Job) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO jobs(id,project_id,kind,state,created_at,data_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![job.id.to_string(), job.project_id.to_string(), job.kind, serde_json::to_string(&job.state)?, job.created_at.to_rfc3339(), serde_json::to_string(job)?],
        )?;
        self.audit(
            "system",
            "save",
            "job",
            Some(&job.id.to_string()),
            serde_json::json!({"kind": job.kind, "state": job.state}),
        )?;
        Ok(())
    }

    pub fn get_job(&self, id: &str) -> Result<Option<Job>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM jobs WHERE id=?1")?;
        let raw: Option<String> = stmt.query_row(params![id], |r| r.get(0)).optional()?;
        match raw {
            Some(value) => Ok(Some(serde_json::from_str(&value)?)),
            None => Ok(None),
        }
    }

    pub fn list_jobs(&self, project_id: Option<&str>, limit: usize) -> Result<Vec<Job>> {
        let (sql, params_vec): (&str, Vec<rusqlite::types::Value>) = if let Some(pid) = project_id {
            (
                "SELECT data_json FROM jobs WHERE project_id=?1 ORDER BY created_at DESC LIMIT ?2",
                vec![pid.to_string().into(), (limit as i64).into()],
            )
        } else {
            (
                "SELECT data_json FROM jobs ORDER BY created_at DESC LIMIT ?1",
                vec![(limit as i64).into()],
            )
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(params_vec.iter()))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let s: String = r.get(0)?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn count_table(&self, table: &str, project_id: Option<&str>) -> Result<i64> {
        let allowed = [
            "projects",
            "jobs",
            "findings",
            "checklist_items",
            "tool_runs",
            "audit_log",
            "recon_results",
            "wordlist_packs",
            "assets",
            "events",
            "authorizations",
            "retests",
            "artifacts",
        ];
        if !allowed.contains(&table) {
            return Ok(0);
        }
        let (sql, params_vec): (String, Vec<rusqlite::types::Value>) = match (table, project_id) {
            ("projects", _) => (format!("SELECT COUNT(*) FROM {table}"), vec![]),
            (_, Some(pid)) => (
                format!("SELECT COUNT(*) FROM {table} WHERE project_id=?1"),
                vec![pid.to_string().into()],
            ),
            (_, None) => (format!("SELECT COUNT(*) FROM {table}"), vec![]),
        };
        let mut stmt = self.conn.prepare(&sql)?;
        let c: i64 = stmt.query_row(rusqlite::params_from_iter(params_vec.iter()), |r| r.get(0))?;
        Ok(c)
    }

    pub fn save_finding(&self, f: &Finding) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO findings(id,project_id,severity,title,created_at,data_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![f.id.to_string(), f.project_id.to_string(), serde_json::to_string(&f.severity)?, f.title, f.created_at.to_rfc3339(), serde_json::to_string(f)?],
        )?;
        self.audit(
            "system",
            "save",
            "finding",
            Some(&f.id.to_string()),
            serde_json::json!({"title": f.title}),
        )?;
        Ok(())
    }

    pub fn list_findings(&self, project_id: &str) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM findings WHERE project_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn save_checklist_item(&self, item: &ChecklistItem) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO checklist_items(id,project_id,check_id,status,updated_at,data_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                item.id.to_string(),
                item.project_id.to_string(),
                item.check_id,
                serde_json::to_string(&item.status)?,
                item.updated_at.to_rfc3339(),
                serde_json::to_string(item)?
            ],
        )?;
        Ok(())
    }

    pub fn list_checklist_items(&self, project_id: &str) -> Result<Vec<ChecklistItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM checklist_items WHERE project_id=?1 ORDER BY check_id",
        )?;
        let rows = stmt.query_map(params![project_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn get_checklist_item(&self, project_id: &str, check_id: &str) -> Result<ChecklistItem> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM checklist_items WHERE project_id=?1 AND check_id=?2 LIMIT 1",
        )?;
        let v: Option<String> = stmt
            .query_row(params![project_id, check_id], |r| r.get(0))
            .optional()?;
        let item: ChecklistItem =
            serde_json::from_str(&v.ok_or_else(|| StorageError::NotFound(check_id.to_string()))?)?;
        Ok(item)
    }

    pub fn update_checklist_status(
        &self,
        project_id: &str,
        check_id: &str,
        status: fs_core::CheckStatus,
        notes: Option<String>,
    ) -> Result<ChecklistItem> {
        let mut item = self.get_checklist_item(project_id, check_id)?;
        item.status = status;
        item.notes = notes;
        item.updated_at = Utc::now();
        self.save_checklist_item(&item)?;
        self.audit(
            "user",
            "update_status",
            "checklist_item",
            Some(&item.id.to_string()),
            serde_json::json!({"check_id": item.check_id, "status": item.status}),
        )?;
        Ok(item)
    }

    pub fn append_checklist_evidence(
        &self,
        project_id: &str,
        check_id: &str,
        evidence: fs_core::EvidenceRef,
    ) -> Result<ChecklistItem> {
        let mut item = self.get_checklist_item(project_id, check_id)?;
        item.evidence.push(evidence.clone());
        item.updated_at = Utc::now();
        self.save_checklist_item(&item)?;
        self.audit("system", "append_evidence", "checklist_item", Some(&item.id.to_string()), serde_json::json!({"check_id": check_id, "evidence_id": evidence.id, "kind": evidence.kind}))?;
        Ok(item)
    }

    pub fn save_tool_run(&self, run: &ToolRunResult) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO tool_runs(id,tool_id,status,started_at,finished_at,duration_ms,artifact_dir,data_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                run.run_id.to_string(),
                run.tool_id,
                run.status,
                run.started_at.to_rfc3339(),
                run.finished_at.to_rfc3339(),
                run.duration_ms as i64,
                run.artifact_dir.to_string_lossy().to_string(),
                serde_json::to_string(run)?
            ],
        )?;
        self.audit(
            "system",
            "run",
            "tool",
            Some(&run.run_id.to_string()),
            serde_json::json!({"tool_id": run.tool_id, "status": run.status}),
        )?;
        Ok(())
    }

    pub fn list_tool_runs(&self, limit: usize) -> Result<Vec<ToolRunResult>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM tool_runs ORDER BY started_at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn save_config_snapshot(&self, cfg: &WorkspaceConfig) -> Result<()> {
        self.conn.execute(
            "INSERT INTO config_snapshots(created_at,data_json) VALUES(?1,?2)",
            params![Utc::now().to_rfc3339(), serde_json::to_string(cfg)?],
        )?;
        self.audit(
            "system",
            "snapshot",
            "config",
            None,
            serde_json::json!({"version": cfg.version}),
        )?;
        Ok(())
    }

    pub fn latest_config(&self) -> Result<Option<WorkspaceConfig>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM config_snapshots ORDER BY id DESC LIMIT 1")?;
        let v: Option<String> = stmt.query_row([], |r| r.get(0)).optional()?;
        Ok(match v {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    pub fn audit(
        &self,
        actor: &str,
        action: &str,
        entity_type: &str,
        entity_id: Option<&str>,
        details: serde_json::Value,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log(created_at,actor,action,entity_type,entity_id,details_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![Utc::now().to_rfc3339(), actor, action, entity_type, entity_id, serde_json::to_string(&details)?],
        )?;
        Ok(())
    }

    pub fn audit_count(&self) -> Result<i64> {
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM audit_log")?;
        let c: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(c)
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT created_at, actor, action, entity_type, entity_id, details_json FROM audit_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let details: String = r.get(5)?;
            Ok(serde_json::json!({
                "created_at": r.get::<_, String>(0)?,
                "actor": r.get::<_, String>(1)?,
                "action": r.get::<_, String>(2)?,
                "entity_type": r.get::<_, String>(3)?,
                "entity_id": r.get::<_, Option<String>>(4)?,
                "details": serde_json::from_str::<serde_json::Value>(&details).unwrap_or(serde_json::json!(details)),
            }))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_recon_results(
        &self,
        project_id: Option<&str>,
        kind: &str,
        results: &[serde_json::Value],
    ) -> Result<usize> {
        let now = Utc::now().to_rfc3339();
        let mut n = 0usize;
        for r in results {
            let id = r
                .get("id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let status = r.get("status").and_then(|v| v.as_i64()).unwrap_or(-1);
            if let Some(pid) = project_id {
                let mut stmt = self.conn.prepare("SELECT 1 FROM recon_results WHERE project_id=?1 AND kind=?2 AND json_extract(data_json,'$.url')=?3 AND COALESCE(json_extract(data_json,'$.status'),-1)=?4 LIMIT 1")?;
                let exists: Option<i32> = stmt
                    .query_row(params![pid, kind, url, status], |row| row.get(0))
                    .optional()?;
                if exists.is_some() {
                    continue;
                }
            }
            self.conn.execute(
                "INSERT OR REPLACE INTO recon_results(id,project_id,kind,created_at,data_json) VALUES(?1,?2,?3,?4,?5)",
                params![id, project_id, kind, now, serde_json::to_string(r)?],
            )?;
            n += 1;
        }
        if n > 0 {
            self.audit(
                "system",
                "save",
                "recon_result",
                project_id,
                serde_json::json!({"kind": kind, "count": n}),
            )?;
        }
        Ok(n)
    }

    pub fn list_recon_results(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let (sql, pid): (&str, Option<String>) = if let Some(p) = project_id {
            (
                "SELECT data_json FROM recon_results WHERE project_id=?1 ORDER BY created_at DESC LIMIT ?2",
                Some(p.to_string()),
            )
        } else {
            (
                "SELECT data_json FROM recon_results ORDER BY created_at DESC LIMIT ?1",
                None,
            )
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut out = Vec::new();
        if let Some(p) = pid {
            let rows = stmt.query_map(params![p, limit as i64], |r| r.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        } else {
            let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
            for r in rows {
                out.push(serde_json::from_str(&r?)?);
            }
        }
        Ok(out)
    }

    pub fn export_project_bundle(&self, project_id: &str) -> Result<serde_json::Value> {
        let project: Option<Project> = {
            let mut stmt = self
                .conn
                .prepare("SELECT data_json FROM projects WHERE id=?1")?;
            let v: Option<String> = stmt
                .query_row(params![project_id], |r| r.get(0))
                .optional()?;
            match v {
                Some(s) => Some(serde_json::from_str(&s)?),
                None => None,
            }
        };
        let project = project.ok_or_else(|| StorageError::NotFound(project_id.to_string()))?;
        let scope = self.get_scope(project_id)?;
        let checklist = self.list_checklist_items(project_id)?;
        let runs = self.list_tool_runs(200)?;
        let recon = self.list_recon_results(Some(project_id), 200)?;
        let findings = self.list_findings(project_id)?;
        let audit = self.list_audit(200)?;
        let checklist_review: Vec<serde_json::Value> = checklist
            .iter()
            .map(|i| {
                serde_json::json!({
                    "check_id": i.check_id,
                    "title": i.title,
                    "status": i.status,
                    "confidence": i.confidence,
                    "owasp": i.owasp,
                    "notes": i.notes,
                    "finding_id": i.finding_id,
                    "evidence_count": i.evidence.len(),
                    "evidence": i.evidence,
                    "updated_at": i.updated_at,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "exported_at": Utc::now().to_rfc3339(),
            "project": project,
            "scope": scope,
            "checklist": checklist,
            "checklist_review": checklist_review,
            "findings": findings,
            "assets": self.list_assets(project_id, 500)?,
            "authorizations": self.list_authorizations(project_id)?,
            "events": self.list_events(Some(project_id), None, None, 500)?,
            "tool_runs": runs,
            "recon_results": recon,
            "audit": audit,
        }))
    }

    pub fn export_confirmed_checklist(&self, project_id: &str) -> Result<serde_json::Value> {
        let bundle = self.export_project_bundle(project_id)?;
        let empty = vec![];
        let items = bundle
            .get("checklist_review")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        let confirmed: Vec<serde_json::Value> = items
            .iter()
            .filter(|i| {
                let s = i.get("status").and_then(|v| v.as_str()).unwrap_or("");
                matches!(
                    s,
                    "pass" | "fail" | "potential" | "false_positive" | "not_applicable" | "blocked"
                )
            })
            .cloned()
            .collect();
        Ok(serde_json::json!({
            "exported_at": Utc::now().to_rfc3339(),
            "project_id": project_id,
            "total": items.len(),
            "confirmed_count": confirmed.len(),
            "items": confirmed,
        }))
    }

    pub fn export_confirmed_checklist_csv(&self, project_id: &str) -> Result<String> {
        let v = self.export_confirmed_checklist(project_id)?;
        let empty = vec![];
        let items = v.get("items").and_then(|x| x.as_array()).unwrap_or(&empty);
        let mut out =
            String::from("check_id,title,status,confidence,evidence_count,updated_at,notes\n");
        for i in items {
            let row = [
                i.get("check_id").and_then(|x| x.as_str()).unwrap_or(""),
                i.get("title").and_then(|x| x.as_str()).unwrap_or(""),
                i.get("status").and_then(|x| x.as_str()).unwrap_or(""),
                &i.get("confidence")
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
                &i.get("evidence_count")
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
                i.get("updated_at").and_then(|x| x.as_str()).unwrap_or(""),
                i.get("notes").and_then(|x| x.as_str()).unwrap_or(""),
            ];
            let escaped: Vec<String> = row
                .iter()
                .map(|c| {
                    let s = c.replace('"', "\"\"");
                    if s.contains(',') || s.contains('"') || s.contains('\n') {
                        format!("\"{s}\"")
                    } else {
                        s
                    }
                })
                .collect();
            out.push_str(&escaped.join(","));
            out.push('\n');
        }
        Ok(out)
    }

    pub fn export_confirmed_checklist_html(&self, project_id: &str) -> Result<String> {
        let v = self.export_confirmed_checklist(project_id)?;
        let empty = vec![];
        let items = v.get("items").and_then(|x| x.as_array()).unwrap_or(&empty);
        let mut rows = String::new();
        for i in items {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                Self::html_escape(i.get("check_id").and_then(|x| x.as_str()).unwrap_or("")),
                Self::html_escape(i.get("title").and_then(|x| x.as_str()).unwrap_or("")),
                Self::html_escape(i.get("status").and_then(|x| x.as_str()).unwrap_or("")),
                Self::html_escape(
                    &i.get("confidence")
                        .map(|x| x.to_string())
                        .unwrap_or_default()
                ),
                Self::html_escape(
                    &i.get("evidence_count")
                        .map(|x| x.to_string())
                        .unwrap_or_default()
                ),
                Self::html_escape(i.get("notes").and_then(|x| x.as_str()).unwrap_or("")),
            ));
        }
        if rows.is_empty() {
            rows.push_str("<tr><td colspan='6'>No confirmed items</td></tr>");
        }
        Ok(format!(
            "<!doctype html><html><head><meta charset='utf-8'><title>Confirmed Checklist</title><style>body{{font-family:system-ui;margin:24px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:8px;text-align:left}}</style></head><body><h1>Confirmed Checklist</h1><p>Project: {}</p><table><thead><tr><th>Check</th><th>Title</th><th>Status</th><th>Confidence</th><th>Evidence</th><th>Notes</th></tr></thead><tbody>{}</tbody></table></body></html>",
            Self::html_escape(project_id),
            rows
        ))
    }

    fn html_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    pub fn save_wordlist_pack(&self, pack: &serde_json::Value) -> Result<()> {
        let id = pack
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let name = pack
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_string();
        let source = pack
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("custom")
            .to_string();
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT OR REPLACE INTO wordlist_packs(id,name,source,created_at,updated_at,data_json) VALUES(?1,?2,?3,COALESCE((SELECT created_at FROM wordlist_packs WHERE id=?1),?4),?5,?6)",
            params![id, name, source, now, now, serde_json::to_string(pack)?],
        )?;
        self.audit(
            "user",
            "save",
            "wordlist_pack",
            Some(&id),
            serde_json::json!({"name": name}),
        )?;
        Ok(())
    }

    pub fn list_wordlist_packs_db(&self, limit: usize) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM wordlist_packs ORDER BY updated_at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn save_asset(&self, asset: &serde_json::Value) -> Result<()> {
        let id = asset.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        let project_id = asset
            .get("project_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let kind = asset
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("other");
        let value = asset
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let source = asset
            .get("source")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let created_at = asset
            .get("created_at")
            .and_then(|v| v.as_str())
            .unwrap_or(&Utc::now().to_rfc3339())
            .to_string();
        self.conn.execute(
            "INSERT OR REPLACE INTO assets(id,project_id,kind,value,source,created_at,data_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![id, project_id, kind, value, source, created_at, serde_json::to_string(asset)?],
        )?;
        Ok(())
    }

    pub fn list_assets(&self, project_id: &str, limit: usize) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM assets WHERE project_id=?1 ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn upsert_adapter(&self, adapter: &serde_json::Value) -> Result<()> {
        let id = adapter
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let module = adapter
            .get("module")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let status = adapter
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("planned");
        self.conn.execute(
            "INSERT OR REPLACE INTO adapters(id,module,status,data_json) VALUES(?1,?2,?3,?4)",
            params![id, module, status, serde_json::to_string(adapter)?],
        )?;
        Ok(())
    }

    pub fn list_adapters(&self, module: Option<&str>) -> Result<Vec<serde_json::Value>> {
        let (sql, p): (&str, Vec<rusqlite::types::Value>) = if let Some(m) = module {
            (
                "SELECT data_json FROM adapters WHERE module=?1 ORDER BY id",
                vec![m.to_string().into()],
            )
        } else {
            ("SELECT data_json FROM adapters ORDER BY module,id", vec![])
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(p.iter()))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let s: String = r.get(0)?;
            out.push(serde_json::from_str(&s)?);
        }
        Ok(out)
    }

    pub fn save_event(&self, event: &fs_core::AppEvent) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO events(id,project_id,job_id,kind,created_at,data_json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                event.id.to_string(),
                event.project_id.map(|id| id.to_string()),
                event.payload.get("job_id").and_then(|v| v.as_str()).or_else(|| {
                    event.payload.get("event").and_then(|v| v.get("job_id")).and_then(|v| v.as_str())
                }),
                event.kind,
                event.at.to_rfc3339(),
                serde_json::to_string(event)?
            ],
        )?;
        Ok(())
    }

    pub fn list_events(
        &self,
        project_id: Option<&str>,
        job_id: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<fs_core::AppEvent>> {
        let mut sql = String::from("SELECT data_json FROM events WHERE 1=1");
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(pid) = project_id {
            sql.push_str(" AND project_id=?");
            values.push(pid.to_string().into());
        }
        if let Some(jid) = job_id {
            sql.push_str(" AND job_id=?");
            values.push(jid.to_string().into());
        }
        if let Some(k) = kind {
            sql.push_str(" AND kind=?");
            values.push(k.to_string().into());
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ?");
        values.push((limit as i64).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn save_authorization(&self, record: &fs_core::AuthorizationRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO authorizations(id,project_id,authorization_ref,created_at,data_json) VALUES(?1,?2,?3,?4,?5)",
            params![
                record.id.to_string(),
                record.project_id.to_string(),
                record.authorization_ref,
                record.created_at.to_rfc3339(),
                serde_json::to_string(record)?
            ],
        )?;
        self.audit(
            "user",
            "authorize",
            "authorization",
            Some(&record.id.to_string()),
            serde_json::json!({"ref": record.authorization_ref, "project_id": record.project_id}),
        )?;
        Ok(())
    }

    pub fn list_authorizations(
        &self,
        project_id: &str,
    ) -> Result<Vec<fs_core::AuthorizationRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM authorizations WHERE project_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn revoke_authorization(&self, auth_id: &str) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM authorizations WHERE id=?1")?;
        let raw: Option<String> = stmt.query_row(params![auth_id], |r| r.get(0)).optional()?;
        let mut record: fs_core::AuthorizationRecord =
            serde_json::from_str(&raw.ok_or_else(|| StorageError::NotFound(auth_id.to_string()))?)?;
        record.revoked = true;
        self.save_authorization(&record)?;
        self.audit(
            "user",
            "revoke",
            "authorization",
            Some(auth_id),
            serde_json::json!({}),
        )?;
        Ok(())
    }

    pub fn assert_authorized(&self, project_id: &str, target: &str) -> Result<()> {
        self.assert_authorized_targets(project_id, &[target.to_string()])
    }

    /// Verify that every target is covered by at least one active authorization
    /// record for the project. Host commands that touch targets must call this
    /// before any live action. The check is fail-closed: a missing project, an
    /// empty target set, an expired/revoked record, or a single out-of-scope
    /// target all deny the whole batch.
    pub fn assert_authorized_targets(&self, project_id: &str, targets: &[String]) -> Result<()> {
        if project_id.trim().is_empty() {
            return Err(StorageError::Unauthorized("project_id is required".into()));
        }
        if targets.is_empty() {
            return Err(StorageError::Unauthorized("no targets supplied".into()));
        }
        let records = self.list_authorizations(project_id)?;
        // An empty allow list means "no scope configured" to ScopePolicy, which
        // must never be treated as blanket permission for a live action.
        let active: Vec<&fs_core::AuthorizationRecord> = records
            .iter()
            .filter(|record| record.is_active() && record.validate_for_live_use().is_ok())
            .collect();
        if active.is_empty() {
            return Err(StorageError::Unauthorized(
                "no active authorization record for project".into(),
            ));
        }
        for target in targets {
            if target.trim().is_empty() {
                return Err(StorageError::Unauthorized("target cannot be empty".into()));
            }
            if !active.iter().any(|record| record.scope.is_allowed(target)) {
                return Err(StorageError::Unauthorized(format!(
                    "target is outside active authorization scope: {target}"
                )));
            }
        }
        Ok(())
    }

    pub fn save_retest(&self, record: &fs_core::RetestRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO retests(id,project_id,finding_id,created_at,data_json) VALUES(?1,?2,?3,?4,?5)",
            params![
                record.id.to_string(),
                record.project_id.to_string(),
                record.finding_id.to_string(),
                record.created_at.to_rfc3339(),
                serde_json::to_string(record)?
            ],
        )?;
        self.audit(
            "user",
            "retest",
            "finding",
            Some(&record.finding_id.to_string()),
            serde_json::json!({"status": record.status}),
        )?;
        Ok(())
    }

    pub fn list_retests(&self, finding_id: &str) -> Result<Vec<fs_core::RetestRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT data_json FROM retests WHERE finding_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![finding_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn save_settings_profile(
        &self,
        id: &str,
        name: &str,
        scope: &str,
        config: &WorkspaceConfig,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO settings_profiles(id,name,scope,created_at,data_json) VALUES(?1,?2,?3,?4,?5)",
            params![id, name, scope, Utc::now().to_rfc3339(), serde_json::to_string(config)?],
        )?;
        self.audit(
            "user",
            "save",
            "settings_profile",
            Some(id),
            serde_json::json!({"scope": scope}),
        )?;
        Ok(())
    }

    pub fn list_settings_profiles(&self) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM settings_profiles ORDER BY name")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn resolve_settings_profile(
        &self,
        id: &str,
        overrides: &serde_json::Value,
    ) -> Result<WorkspaceConfig> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM settings_profiles WHERE id=?1")?;
        let raw: Option<String> = stmt.query_row(params![id], |r| r.get(0)).optional()?;
        let cfg: WorkspaceConfig =
            serde_json::from_str(&raw.ok_or_else(|| StorageError::NotFound(id.to_string()))?)?;
        cfg.resolve_profile(overrides)
            .map_err(|e| StorageError::NotFound(e.to_string()))
    }

    pub fn save_artifact(&self, artifact: &serde_json::Value) -> Result<()> {
        let id = artifact
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let project_id = artifact.get("project_id").and_then(|v| v.as_str());
        let kind = artifact
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("other");
        let path = artifact.get("path").and_then(|v| v.as_str()).unwrap_or("");
        let sha256 = artifact.get("sha256").and_then(|v| v.as_str());
        self.conn.execute(
            "INSERT OR REPLACE INTO artifacts(id,project_id,kind,path,sha256,created_at,data_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![id, project_id, kind, path, sha256, Utc::now().to_rfc3339(), serde_json::to_string(artifact)?],
        )?;
        Ok(())
    }

    pub fn list_artifacts(
        &self,
        project_id: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let mut sql = String::from("SELECT data_json FROM artifacts WHERE 1=1");
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(pid) = project_id {
            sql.push_str(" AND project_id=?");
            values.push(pid.to_string().into());
        }
        if let Some(k) = kind {
            sql.push_str(" AND kind=?");
            values.push(k.to_string().into());
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ?");
        values.push((limit as i64).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values.iter()), |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn register_plugin(&self, manifest: &serde_json::Value) -> Result<()> {
        let id = manifest
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let name = manifest
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed");
        let status = manifest
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("discovered");
        self.conn.execute(
            "INSERT OR REPLACE INTO plugins(id,name,status,data_json) VALUES(?1,?2,?3,?4)",
            params![id, name, status, serde_json::to_string(manifest)?],
        )?;
        self.audit(
            "system",
            "register",
            "plugin",
            Some(id),
            serde_json::json!({"status": status}),
        )?;
        Ok(())
    }

    pub fn list_plugins(&self) -> Result<Vec<serde_json::Value>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data_json FROM plugins ORDER BY id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn search(
        &self,
        project_id: &str,
        query: &str,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let like = format!("%{}%", query.replace('%', "\\%"));
        let mut out = Vec::new();
        let mut finding_stmt = self.conn.prepare(
            "SELECT data_json FROM findings WHERE project_id=?1 AND (title LIKE ?2 ESCAPE '\\' OR data_json LIKE ?2 ESCAPE '\\') ORDER BY created_at DESC LIMIT ?3",
        )?;
        let rows = finding_stmt.query_map(params![project_id, like, limit as i64], |r| {
            r.get::<_, String>(0)
        })?;
        for row in rows {
            let value: serde_json::Value = serde_json::from_str(&row?)?;
            out.push(serde_json::json!({"kind": "finding", "data": value}));
        }
        let mut asset_stmt = self.conn.prepare(
            "SELECT data_json FROM assets WHERE project_id=?1 AND value LIKE ?2 ESCAPE '\\' ORDER BY created_at DESC LIMIT ?3",
        )?;
        let rows = asset_stmt.query_map(params![project_id, like, limit as i64], |r| {
            r.get::<_, String>(0)
        })?;
        for row in rows {
            let value: serde_json::Value = serde_json::from_str(&row?)?;
            out.push(serde_json::json!({"kind": "asset", "data": value}));
        }
        out.truncate(limit);
        Ok(out)
    }

    pub fn export_audit_jsonl(&self, limit: usize) -> Result<String> {
        let mut out = String::new();
        for entry in self.list_audit(limit)? {
            out.push_str(&serde_json::to_string(&entry)?);
            out.push('\n');
        }
        Ok(out)
    }

    pub fn backup_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let destination = path.to_string_lossy().replace('\'', "''");
        self.conn
            .execute_batch(&format!("VACUUM INTO '{destination}'"))?;
        self.audit(
            "system",
            "backup",
            "database",
            None,
            serde_json::json!({"path": destination}),
        )?;
        Ok(())
    }

    pub fn maintenance(&self) -> Result<serde_json::Value> {
        let integrity: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        self.conn.execute_batch("PRAGMA optimize; ANALYZE;")?;
        Ok(serde_json::json!({
            "integrity": integrity,
            "schema_version": self.schema_version()?,
            "audit_entries": self.audit_count()?,
        }))
    }

    pub fn delete_project(&self, project_id: &str) -> Result<()> {
        let tables = [
            "projects",
            "scope_policies",
            "jobs",
            "findings",
            "checklist_items",
            "recon_results",
            "assets",
            "events",
            "authorizations",
            "retests",
            "artifacts",
        ];
        for table in tables {
            self.conn.execute(
                &format!("DELETE FROM {table} WHERE project_id=?1"),
                params![project_id],
            )?;
        }
        self.audit(
            "user",
            "delete",
            "project",
            Some(project_id),
            serde_json::json!({}),
        )?;
        Ok(())
    }

    pub fn import_project_bundle(&self, bundle: &serde_json::Value) -> Result<Uuid> {
        let project: Project = serde_json::from_value(
            bundle
                .get("project")
                .cloned()
                .ok_or_else(|| StorageError::NotFound("project".into()))?,
        )?;
        self.save_project(&project)?;
        if let Some(scope) = bundle.get("scope").filter(|v| !v.is_null()) {
            let scope: ScopePolicy = serde_json::from_value(scope.clone())?;
            self.save_scope(&project.id.to_string(), &scope)?;
        }
        for item in bundle
            .get("checklist")
            .and_then(|v| v.as_array())
            .unwrap_or(&vec![])
        {
            let item: ChecklistItem = serde_json::from_value(item.clone())?;
            self.save_checklist_item(&item)?;
        }
        for finding in bundle
            .get("findings")
            .and_then(|v| v.as_array())
            .unwrap_or(&vec![])
        {
            let finding: Finding = serde_json::from_value(finding.clone())?;
            self.save_finding(&finding)?;
        }
        for asset in bundle
            .get("assets")
            .and_then(|v| v.as_array())
            .unwrap_or(&vec![])
        {
            self.save_asset(asset)?;
        }
        self.audit(
            "user",
            "import",
            "project",
            Some(&project.id.to_string()),
            serde_json::json!({}),
        )?;
        Ok(project.id)
    }

    pub fn project_timeline(
        &self,
        project_id: &str,
        limit: usize,
    ) -> Result<Vec<serde_json::Value>> {
        let mut events = Vec::new();
        for a in self.list_audit(limit)? {
            let eid = a.get("entity_id").and_then(|v| v.as_str()).unwrap_or("");
            let details = a.get("details").cloned().unwrap_or(serde_json::json!({}));
            let relates = eid == project_id
                || details.get("project_id").and_then(|v| v.as_str()) == Some(project_id);
            if relates || a.get("entity_type").and_then(|v| v.as_str()) == Some("project") {
                events.push(serde_json::json!({"kind":"audit","at":a.get("created_at"),"data":a}));
            }
        }
        for r in self.list_tool_runs(limit)? {
            if r.project_id.map(|id| id.to_string()) == Some(project_id.to_string()) {
                events.push(
                    serde_json::json!({"kind":"tool_run","at":r.finished_at.to_rfc3339(),"data":r}),
                );
            }
        }
        for r in self.list_recon_results(Some(project_id), limit)? {
            events.push(serde_json::json!({"kind":"recon","at":r.get("timestamp").or_else(|| r.get("created_at")).cloned().unwrap_or(serde_json::Value::Null),"data":r}));
        }
        for event in self.list_events(Some(project_id), None, None, limit)? {
            events.push(
                serde_json::json!({"kind": event.kind, "at": event.at.to_rfc3339(), "data": event}),
            );
        }
        events.sort_by(|a, b| {
            b.get("at")
                .and_then(|v| v.as_str())
                .cmp(&a.get("at").and_then(|v| v.as_str()))
        });
        events.truncate(limit);
        Ok(events)
    }
}

/// Persists `fs-bus` events into the same SQLite event table as other app events.
pub struct SqliteEventSink {
    storage: Mutex<Storage>,
}

impl std::fmt::Debug for SqliteEventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteEventSink").finish_non_exhaustive()
    }
}

impl SqliteEventSink {
    pub fn new(storage: Storage) -> Self {
        Self {
            storage: Mutex::new(storage),
        }
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self::new(Storage::open(path)?))
    }
}

impl fs_bus::EventSink for SqliteEventSink {
    fn save(&self, event: fs_bus::BusEvent) -> fs_bus::Result<()> {
        let payload = serde_json::json!({
            "job_id": event.job_id.map(|id| id.to_string()),
            "module": event.module,
            "severity": event.severity,
            "event": event,
        });
        let app_event = fs_core::AppEvent {
            id: event.id,
            at: event.at,
            kind: event.kind.clone(),
            project_id: event.project_id,
            payload,
        };
        let storage = self
            .storage
            .lock()
            .map_err(|_| fs_bus::BusError::LockPoisoned("sqlite event sink"))?;
        storage
            .save_event(&app_event)
            .map_err(|e| fs_bus::BusError::Sink(e.to_string()))
    }

    fn list(&self, filter: &fs_bus::EventFilter) -> fs_bus::Result<Vec<fs_bus::BusEvent>> {
        let storage = self
            .storage
            .lock()
            .map_err(|_| fs_bus::BusError::LockPoisoned("sqlite event sink"))?;
        let events = storage
            .list_events(
                filter.project_id.map(|id| id.to_string()).as_deref(),
                filter.job_id.map(|id| id.to_string()).as_deref(),
                filter.kind.as_deref(),
                500,
            )
            .map_err(|e| fs_bus::BusError::Sink(e.to_string()))?;
        let mut out = Vec::new();
        for event in events {
            if let Some(bus_event) = event.payload.get("event") {
                out.push(
                    serde_json::from_value(bus_event.clone())
                        .map_err(|e| fs_bus::BusError::Sink(e.to_string()))?,
                );
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_core::Severity;

    #[test]
    fn project_scope_config_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("Acme").unwrap();
        s.save_project(&p).unwrap();
        let projects = s.list_projects().unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].name, "Acme");

        let scope = ScopePolicy {
            allow: vec!["example.com".into()],
            deny: vec![],
        };
        s.save_scope(&p.id.to_string(), &scope).unwrap();
        let got = s.get_scope(&p.id.to_string()).unwrap().unwrap();
        assert_eq!(got.allow, vec!["example.com"]);

        let cfg = WorkspaceConfig::default();
        s.save_config_snapshot(&cfg).unwrap();
        let cfg2 = s.latest_config().unwrap().unwrap();
        assert_eq!(cfg2.scan_defaults.rps, cfg.scan_defaults.rps);
        assert!(s.audit_count().unwrap() >= 3);
    }

    #[test]
    fn save_job_and_finding() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let j = Job::new(p.id, "recon");
        s.save_job(&j).unwrap();
        let f = Finding::new(p.id, "Test finding", Severity::Low).unwrap();
        s.save_finding(&f).unwrap();
        assert!(s.audit_count().unwrap() >= 2);
    }

    #[test]
    fn checklist_items_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let item = fs_core::ChecklistItem::new(p.id, "FS-WEB-001", "Test");
        s.save_checklist_item(&item).unwrap();
        let items = s.list_checklist_items(&p.id.to_string()).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].check_id, "FS-WEB-001");
    }

    #[test]
    fn tool_runs_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let run = fs_tools::ToolRunResult {
            run_id: uuid::Uuid::new_v4(),
            tool_id: "nikto".into(),
            profile: Some("default".into()),
            args: vec!["-h".into()],
            project_id: None,
            check_id: Some("FS-WEB-002".into()),
            correlation_id: Some("corr-1".into()),
            status: 0,
            stdout: "ok".into(),
            stderr: "".into(),
            started_at: Utc::now(),
            finished_at: Utc::now(),
            duration_ms: 1,
            artifact_dir: std::path::PathBuf::from("artifacts"),
        };
        s.save_tool_run(&run).unwrap();
        let runs = s.list_tool_runs(10).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].tool_id, "nikto");
    }

    #[test]
    fn recon_results_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let res = vec![serde_json::json!({"id":"r1","url":"https://example.com","status":200})];
        let n = s
            .save_recon_results(Some(&p.id.to_string()), "probe", &res)
            .unwrap();
        assert_eq!(n, 1);
        let got = s.list_recon_results(Some(&p.id.to_string()), 10).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["url"], "https://example.com");
    }

    #[test]
    fn wordlist_packs_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let pack =
            serde_json::json!({"id":"wl1","name":"custom","source":"user","words":["admin","api"]});
        s.save_wordlist_pack(&pack).unwrap();
        let got = s.list_wordlist_packs_db(10).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["name"], "custom");
    }

    #[test]
    fn events_authorizations_and_retests_roundtrip() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let pid = p.id.to_string();

        let event = fs_core::AppEvent {
            id: uuid::Uuid::new_v4(),
            at: Utc::now(),
            kind: "job.progress".into(),
            project_id: Some(p.id),
            payload: serde_json::json!({"job_id": "j1", "percent": 42}),
        };
        s.save_event(&event).unwrap();
        assert_eq!(
            s.list_events(Some(&pid), Some("j1"), Some("job.progress"), 10)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(s.count_table("events", Some(&pid)).unwrap(), 1);

        let mut auth = fs_core::AuthorizationRecord::new(
            p.id,
            "client",
            "ROE-42",
            ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec![],
            },
        );
        s.save_authorization(&auth).unwrap();
        assert!(s.assert_authorized(&pid, "https://example.com").is_ok());
        assert!(s.assert_authorized(&pid, "https://other.com").is_err());
        auth.revoked = true;
        s.save_authorization(&auth).unwrap();
        assert!(s.assert_authorized(&pid, "https://example.com").is_err());

        let finding = Finding::new(p.id, "X", Severity::High).unwrap();
        s.save_finding(&finding).unwrap();
        let retest = fs_core::RetestRecord::new(finding.id, p.id, "fixed", "operator");
        s.save_retest(&retest).unwrap();
        assert_eq!(s.list_retests(&finding.id.to_string()).unwrap().len(), 1);
    }

    #[test]
    fn settings_artifact_plugin_search_and_maintenance() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let pid = p.id.to_string();

        let cfg = WorkspaceConfig::default();
        s.save_settings_profile("base", "Base", "workspace", &cfg)
            .unwrap();
        let resolved = s
            .resolve_settings_profile("base", &serde_json::json!({"scan_defaults":{"rps":3}}))
            .unwrap();
        assert_eq!(resolved.scan_defaults.rps, 3);

        s.save_artifact(&serde_json::json!({"id":"a1","project_id":pid,"kind":"evidence","path":"x","sha256":"abc"})).unwrap();
        assert_eq!(
            s.list_artifacts(Some(&pid), Some("evidence"), 10)
                .unwrap()
                .len(),
            1
        );

        s.register_plugin(&serde_json::json!({"id":"p1","name":"demo","status":"discovered"}))
            .unwrap();
        assert_eq!(s.list_plugins().unwrap().len(), 1);

        let f = Finding::new(p.id, "SQL injection", Severity::High).unwrap();
        s.save_finding(&f).unwrap();
        assert_eq!(s.search(&pid, "SQL", 10).unwrap().len(), 1);

        let maintenance = s.maintenance().unwrap();
        assert_eq!(maintenance["integrity"], "ok");
        assert_eq!(s.schema_version().unwrap(), 1);
        assert!(
            s.export_audit_jsonl(10)
                .unwrap()
                .contains("settings_profile")
        );
    }

    #[test]
    fn import_bundle_and_export_bundle_include_new_sections() {
        let s = Storage::open_memory().unwrap();
        let p = Project::new("P").unwrap();
        s.save_project(&p).unwrap();
        let bundle = s.export_project_bundle(&p.id.to_string()).unwrap();
        assert!(bundle.get("assets").is_some());
        assert!(bundle.get("authorizations").is_some());
        assert!(bundle.get("events").is_some());

        let target = Storage::open_memory().unwrap();
        let imported = target.import_project_bundle(&bundle).unwrap();
        assert_eq!(imported, p.id);
        assert_eq!(target.list_projects().unwrap().len(), 1);
    }

    #[test]
    fn sqlite_event_sink_roundtrip() {
        use fs_bus::{BusEvent, EventFilter, EventSink};

        let sink = SqliteEventSink::new(Storage::open_memory().unwrap());
        let project_id = Uuid::new_v4();
        let job_id = Uuid::new_v4();
        let event = BusEvent::new(
            Some(project_id),
            Some(job_id),
            "recon",
            "job.progress",
            Severity::Info,
            serde_json::json!({"percent": 50}),
        );
        sink.save(event.clone()).unwrap();
        let found = sink
            .list(&EventFilter {
                project_id: Some(project_id),
                job_id: Some(job_id),
                kind: Some("job.progress".into()),
            })
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].payload, event.payload);
    }

    #[test]
    fn batch_authorization_is_fail_closed() {
        use chrono::{Duration, Utc};

        let s = Storage::open_memory().unwrap();
        let p = Project::new("Authorized project").unwrap();
        s.save_project(&p).unwrap();
        let pid = p.id.to_string();

        let mut auth = fs_core::AuthorizationRecord::new(
            p.id,
            "client",
            "ROE-42",
            ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec!["admin.example.com".into()],
            },
        );
        s.save_authorization(&auth).unwrap();

        let in_scope = vec![
            "https://example.com".to_string(),
            "https://api.example.com/path?q=1".to_string(),
        ];
        assert!(s.assert_authorized_targets(&pid, &in_scope).is_ok());

        // One out-of-scope target denies the entire batch.
        let mixed = vec![
            "https://example.com".to_string(),
            "https://other.example.org".to_string(),
        ];
        assert!(s.assert_authorized_targets(&pid, &mixed).is_err());
        // Explicit deny entries win over broader allow entries.
        assert!(
            s.assert_authorized_targets(&pid, &["https://admin.example.com".to_string()])
                .is_err()
        );
        // Empty inputs and unknown projects never authorize.
        assert!(s.assert_authorized_targets(&pid, &[]).is_err());
        assert!(
            s.assert_authorized_targets(&Uuid::new_v4().to_string(), &in_scope)
                .is_err()
        );

        // A record with no explicit allow scope must not grant blanket access.
        let mut unrestricted = auth.clone();
        let blank_pid = Uuid::new_v4();
        unrestricted.id = Uuid::new_v4();
        unrestricted.project_id = blank_pid;
        unrestricted.scope.allow.clear();
        s.save_authorization(&unrestricted).unwrap();
        assert!(
            s.assert_authorized_targets(&blank_pid.to_string(), &in_scope)
                .is_err()
        );

        auth.expires_at = Some(Utc::now() - Duration::hours(1));
        s.save_authorization(&auth).unwrap();
        assert!(s.assert_authorized_targets(&pid, &in_scope).is_err());

        auth.expires_at = None;
        auth.revoked = true;
        s.save_authorization(&auth).unwrap();
        assert!(s.assert_authorized_targets(&pid, &in_scope).is_err());
    }
}
