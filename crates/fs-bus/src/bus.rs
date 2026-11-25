use crate::error::{BusError, Result};
use crate::event::{BusEvent, EventFilter};
use crate::sink::{EventSink, InMemorySink};
use fs_core::JobState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use uuid::Uuid;

/// What happens when a bounded buffer is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backpressure {
    /// Evict the oldest event and count it as dropped.
    #[default]
    DropOldest,
    /// Return an error instead of evicting anything.
    Error,
}

/// Bounds for the realtime channel and the retained event history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusConfig {
    pub capacity: usize,
    pub history: usize,
    pub policy: Backpressure,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            capacity: 64,
            history: 256,
            policy: Backpressure::DropOldest,
        }
    }
}

impl BusConfig {
    pub fn validate(&self) -> Result<()> {
        if self.capacity == 0 || self.history == 0 {
            return Err(BusError::InvalidConfig(
                "capacity and history must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Snapshot of a job tracked by the bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: Uuid,
    pub project_id: Uuid,
    pub kind: String,
    pub module: String,
    pub state: JobState,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobCounts {
    pub queued: usize,
    pub running: usize,
    pub completed: usize,
    pub failed: usize,
    pub cancelled: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusMetrics {
    pub events_emitted: u64,
    pub events_dropped: u64,
    pub subscribers: usize,
    pub jobs: JobCounts,
}

#[derive(Clone, Debug)]
pub struct EventBus {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    config: BusConfig,
    tx: broadcast::Sender<BusEvent>,
    history: Mutex<VecDeque<BusEvent>>,
    sink: Arc<dyn EventSink>,
    jobs: RwLock<BTreeMap<Uuid, JobRecord>>,
    emitted: AtomicU64,
    dropped: Arc<AtomicU64>,
}

impl From<Arc<EventBus>> for EventBus {
    fn from(bus: Arc<EventBus>) -> Self {
        (*bus).clone()
    }
}

impl EventBus {
    pub fn new(config: BusConfig) -> Result<Self> {
        Self::with_sink(config, Arc::new(InMemorySink::new()))
    }

    pub fn with_sink(config: BusConfig, sink: Arc<dyn EventSink>) -> Result<Self> {
        config.validate()?;
        let (tx, _) = broadcast::channel(config.capacity);
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                tx,
                history: Mutex::new(VecDeque::new()),
                sink,
                jobs: RwLock::new(BTreeMap::new()),
                emitted: AtomicU64::new(0),
                dropped: Arc::new(AtomicU64::new(0)),
            }),
        })
    }

    pub fn config(&self) -> &BusConfig {
        &self.inner.config
    }

    pub fn sink(&self) -> Arc<dyn EventSink> {
        Arc::clone(&self.inner.sink)
    }

    /// Publish an event. The event is persisted first, then retained in the
    /// bounded history and finally broadcast to live subscribers.
    pub fn emit(&self, event: BusEvent) -> Result<()> {
        let mut history = self
            .inner
            .history
            .lock()
            .map_err(|_| BusError::LockPoisoned("event history".into()))?;
        if history.len() >= self.inner.config.history
            && self.inner.config.policy == Backpressure::Error
        {
            return Err(BusError::HistoryFull(self.inner.config.history));
        }
        self.inner.sink.save(event.clone())?;
        if history.len() >= self.inner.config.history {
            history.pop_front();
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
        }
        history.push_back(event.clone());
        drop(history);

        self.inner.emitted.fetch_add(1, Ordering::Relaxed);
        // No receivers is a normal state, not an error.
        let _ = self.inner.tx.send(event);
        Ok(())
    }

    /// Subscribe to live events. Lagging receivers follow the configured
    /// backpressure policy: skip old events or surface `BusError::Lagged`.
    pub fn subscribe(&self) -> EventReceiver {
        EventReceiver {
            inner: self.inner.tx.subscribe(),
            policy: self.inner.config.policy,
            dropped: Arc::clone(&self.inner.dropped),
        }
    }

    /// Query retained history; all filter fields are optional and ANDed.
    pub fn history(&self, filter: &EventFilter) -> Vec<BusEvent> {
        self.inner
            .history
            .lock()
            .map(|history| {
                history
                    .iter()
                    .filter(|event| filter.matches(event))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn metrics(&self) -> BusMetrics {
        BusMetrics {
            events_emitted: self.inner.emitted.load(Ordering::Relaxed),
            events_dropped: self.inner.dropped.load(Ordering::Relaxed),
            subscribers: self.inner.tx.receiver_count(),
            jobs: self.job_counts(),
        }
    }

    pub fn job(&self, id: Uuid) -> Result<Option<JobRecord>> {
        Ok(self
            .inner
            .jobs
            .read()
            .map_err(|_| BusError::LockPoisoned("job registry".into()))?
            .get(&id)
            .cloned())
    }

    pub fn jobs(&self) -> Result<Vec<JobRecord>> {
        Ok(self
            .inner
            .jobs
            .read()
            .map_err(|_| BusError::LockPoisoned("job registry".into()))?
            .values()
            .cloned()
            .collect())
    }

    pub fn job_counts(&self) -> JobCounts {
        let mut counts = JobCounts::default();
        if let Ok(jobs) = self.inner.jobs.read() {
            for record in jobs.values() {
                match record.state {
                    JobState::Queued => counts.queued += 1,
                    JobState::Running => counts.running += 1,
                    JobState::Completed => counts.completed += 1,
                    JobState::Failed => counts.failed += 1,
                    JobState::Cancelled => counts.cancelled += 1,
                }
            }
        }
        counts
    }

    pub(crate) fn register_job(
        &self,
        id: Uuid,
        project_id: Uuid,
        kind: String,
        module: String,
    ) -> Result<()> {
        let mut jobs = self
            .inner
            .jobs
            .write()
            .map_err(|_| BusError::LockPoisoned("job registry".into()))?;
        jobs.insert(
            id,
            JobRecord {
                id,
                project_id,
                kind,
                module,
                state: JobState::Queued,
            },
        );
        Ok(())
    }

    pub(crate) fn transition(
        &self,
        id: Uuid,
        allowed: &[JobState],
        to: JobState,
    ) -> Result<JobRecord> {
        let mut jobs = self
            .inner
            .jobs
            .write()
            .map_err(|_| BusError::LockPoisoned("job registry".into()))?;
        let record = jobs.get_mut(&id).ok_or(BusError::JobNotFound(id))?;
        if !allowed.contains(&record.state) {
            return Err(BusError::InvalidState {
                id,
                from: format!("{:?}", record.state),
                to: format!("{to:?}"),
            });
        }
        record.state = to;
        Ok(record.clone())
    }
}

/// A bounded realtime receiver backed by `tokio::sync::broadcast`.
#[derive(Debug)]
pub struct EventReceiver {
    inner: broadcast::Receiver<BusEvent>,
    policy: Backpressure,
    dropped: Arc<AtomicU64>,
}

impl EventReceiver {
    pub async fn recv(&mut self) -> Result<BusEvent> {
        loop {
            match self.inner.recv().await {
                Ok(event) => return Ok(event),
                Err(RecvError::Lagged(n)) => {
                    self.note_lag(n)?;
                }
                Err(RecvError::Closed) => return Err(BusError::ChannelClosed),
            }
        }
    }

    pub fn try_recv(&mut self) -> Result<BusEvent> {
        loop {
            match self.inner.try_recv() {
                Ok(event) => return Ok(event),
                Err(TryRecvError::Empty) => return Err(BusError::NoEvent),
                Err(TryRecvError::Lagged(n)) => {
                    self.note_lag(n)?;
                }
                Err(TryRecvError::Closed) => return Err(BusError::ChannelClosed),
            }
        }
    }

    pub fn policy(&self) -> Backpressure {
        self.policy
    }

    pub fn into_inner(self) -> broadcast::Receiver<BusEvent> {
        self.inner
    }

    fn note_lag(&self, n: u64) -> Result<()> {
        self.dropped.fetch_add(n, Ordering::Relaxed);
        if self.policy == Backpressure::Error {
            return Err(BusError::Lagged(n));
        }
        Ok(())
    }
}
