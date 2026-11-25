use crate::bus::{BusMetrics, EventBus, JobRecord};
use crate::error::{BusError, Result};
use crate::event::kinds;
use fs_core::{JobState, Severity};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use uuid::Uuid;

/// Creates and tracks jobs, enforcing a global concurrency limit.
#[derive(Clone, Debug)]
pub struct JobManager {
    inner: Arc<ManagerInner>,
}

#[derive(Debug)]
struct ManagerInner {
    bus: EventBus,
    max_concurrent: usize,
    running: Mutex<usize>,
}

impl JobManager {
    pub fn new(bus: impl Into<EventBus>, max_concurrent: usize) -> Result<Self> {
        if max_concurrent == 0 {
            return Err(BusError::InvalidConfig(
                "max_concurrent must be greater than zero".into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(ManagerInner {
                bus: bus.into(),
                max_concurrent,
                running: Mutex::new(0),
            }),
        })
    }

    pub fn bus(&self) -> &EventBus {
        &self.inner.bus
    }

    pub fn max_concurrent(&self) -> usize {
        self.inner.max_concurrent
    }

    pub fn metrics(&self) -> BusMetrics {
        self.inner.bus.metrics()
    }

    pub fn job(&self, id: Uuid) -> Result<Option<JobRecord>> {
        self.inner.bus.job(id)
    }

    pub fn jobs(&self) -> Result<Vec<JobRecord>> {
        self.inner.bus.jobs()
    }

    /// Register a queued job and emit `job.queued`.
    pub fn create_job(
        &self,
        project_id: Uuid,
        kind: impl Into<String>,
        module: impl Into<String>,
    ) -> Result<JobHandle> {
        let id = Uuid::new_v4();
        let kind = kind.into();
        let module = module.into();
        self.inner
            .bus
            .register_job(id, project_id, kind.clone(), module.clone())?;
        let (cancel_tx, _) = watch::channel(false);
        let handle = JobHandle {
            manager: Arc::clone(&self.inner),
            id,
            project_id,
            kind: kind.clone(),
            module: module.clone(),
            cancel_tx,
        };
        handle.emit(
            kinds::JOB_QUEUED,
            Severity::Info,
            json!({ "kind": kind, "module": module }),
        )?;
        Ok(handle)
    }
}

/// Handle for a single job. All lifecycle methods emit a typed event and keep
/// the job registry in sync.
#[derive(Clone, Debug)]
pub struct JobHandle {
    manager: Arc<ManagerInner>,
    id: Uuid,
    project_id: Uuid,
    kind: String,
    module: String,
    cancel_tx: watch::Sender<bool>,
}

impl JobHandle {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn project_id(&self) -> Uuid {
        self.project_id
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn module(&self) -> &str {
        &self.module
    }

    pub fn state(&self) -> Result<Option<JobState>> {
        Ok(self.manager.bus.job(self.id)?.map(|record| record.state))
    }

    /// `true` once cancellation has been requested; workers can also await a
    /// receiver from `cancellation()`.
    pub fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    pub fn cancellation(&self) -> watch::Receiver<bool> {
        self.cancel_tx.subscribe()
    }

    /// Transition `queued -> running` unless the concurrency limit is reached.
    pub async fn start(&self) -> Result<()> {
        let state = self
            .manager
            .bus
            .job(self.id)?
            .ok_or(BusError::JobNotFound(self.id))?
            .state;
        if state != JobState::Queued {
            return Err(BusError::InvalidState {
                id: self.id,
                from: state_name(&state),
                to: "running".into(),
            });
        }
        let mut running = self
            .manager
            .running
            .lock()
            .map_err(|_| BusError::LockPoisoned("job limiter".into()))?;
        if *running >= self.manager.max_concurrent {
            return Err(BusError::ConcurrencyLimit {
                current: *running,
                max: self.manager.max_concurrent,
            });
        }
        self.manager
            .bus
            .transition(self.id, &[JobState::Queued], JobState::Running)?;
        *running += 1;
        drop(running);
        self.emit(
            kinds::JOB_STARTED,
            Severity::Info,
            json!({ "kind": self.kind, "module": self.module }),
        )
    }

    /// Emit a progress event. Only running jobs can report progress.
    pub async fn progress(&self, percent: u8, message: impl Into<String>) -> Result<()> {
        if percent > 100 {
            return Err(BusError::Validation("percent must be 0..=100".into()));
        }
        self.ensure_running()?;
        self.emit(
            kinds::JOB_PROGRESS,
            Severity::Info,
            json!({ "percent": percent, "message": message.into() }),
        )
    }

    /// Finish successfully (`running -> completed`).
    pub async fn complete(&self, payload: Value) -> Result<()> {
        self.finish(
            JobState::Completed,
            kinds::JOB_COMPLETED,
            Severity::Info,
            payload,
        )
    }

    /// Finish with an error (`running -> failed`).
    pub async fn fail(&self, error: impl Into<String>) -> Result<()> {
        self.finish(
            JobState::Failed,
            kinds::JOB_FAILED,
            Severity::High,
            json!({ "error": error.into() }),
        )
    }

    /// Request cancellation via the watch channel and emit `job.cancelled`.
    pub async fn cancel(&self) -> Result<()> {
        self.cancel_with_reason("user_request").await
    }

    pub async fn cancel_with_reason(&self, reason: impl Into<String>) -> Result<()> {
        let record = self
            .manager
            .bus
            .job(self.id)?
            .ok_or(BusError::JobNotFound(self.id))?;
        if !matches!(record.state, JobState::Queued | JobState::Running) {
            return Err(BusError::InvalidState {
                id: self.id,
                from: state_name(&record.state),
                to: "cancelled".into(),
            });
        }
        self.cancel_tx.send_replace(true);
        let was_running = record.state == JobState::Running;
        {
            let mut running = self
                .manager
                .running
                .lock()
                .map_err(|_| BusError::LockPoisoned("job limiter".into()))?;
            self.manager.bus.transition(
                self.id,
                &[JobState::Queued, JobState::Running],
                JobState::Cancelled,
            )?;
            if was_running {
                *running = running.saturating_sub(1);
            }
        }
        self.emit(
            kinds::JOB_CANCELLED,
            Severity::Info,
            json!({ "reason": reason.into() }),
        )
    }

    fn ensure_running(&self) -> Result<()> {
        let record = self
            .manager
            .bus
            .job(self.id)?
            .ok_or(BusError::JobNotFound(self.id))?;
        if record.state != JobState::Running {
            return Err(BusError::InvalidState {
                id: self.id,
                from: state_name(&record.state),
                to: "running".into(),
            });
        }
        Ok(())
    }

    fn finish(&self, to: JobState, kind: &str, severity: Severity, payload: Value) -> Result<()> {
        {
            let mut running = self
                .manager
                .running
                .lock()
                .map_err(|_| BusError::LockPoisoned("job limiter".into()))?;
            let was_running = self
                .manager
                .bus
                .job(self.id)?
                .ok_or(BusError::JobNotFound(self.id))?
                .state
                == JobState::Running;
            self.manager
                .bus
                .transition(self.id, &[JobState::Running], to)?;
            if was_running {
                *running = running.saturating_sub(1);
            }
        }
        self.emit(kind, severity, payload)
    }

    fn emit(&self, kind: &str, severity: Severity, payload: Value) -> Result<()> {
        self.manager.bus.emit(crate::event::BusEvent::new(
            Some(self.project_id),
            Some(self.id),
            self.module.clone(),
            kind,
            severity,
            payload,
        ))
    }
}

fn state_name(state: &JobState) -> String {
    format!("{state:?}").to_lowercase()
}
