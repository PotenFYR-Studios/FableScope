//! Typed, bounded event bus with job lifecycle tracking.
//!
//! Events are persisted through an [`EventSink`], retained in a bounded
//! history, and broadcast to live subscribers. [`JobManager`] registers jobs,
//! enforces a concurrency limit, and exposes [`JobHandle`]s whose lifecycle
//! methods emit deterministic events.

pub mod bus;
pub mod error;
pub mod event;
pub mod job;
pub mod sink;

pub use bus::{Backpressure, BusConfig, BusMetrics, EventBus, EventReceiver, JobCounts, JobRecord};
pub use error::{BusError, Result};
pub use event::{BusEvent, EventFilter};
pub use fs_core::{JobState, Severity};
pub use job::{JobHandle, JobManager};
pub use sink::{EventSink, InMemorySink};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    fn sample(project: Option<Uuid>, job: Option<Uuid>, kind: &str) -> BusEvent {
        BusEvent::new(
            project,
            job,
            "recon",
            kind,
            Severity::Info,
            json!({ "kind": kind }),
        )
    }

    #[test]
    fn event_serde_roundtrip() {
        let event = sample(Some(Uuid::new_v4()), Some(Uuid::new_v4()), "job.queued");
        let json = serde_json::to_string(&event).unwrap();
        let decoded: BusEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, event);
    }

    #[test]
    fn filter_matches_project_job_kind() {
        let project = Uuid::new_v4();
        let job = Uuid::new_v4();
        let event = sample(Some(project), Some(job), "job.started");
        assert!(EventFilter::default().matches(&event));
        assert!(
            EventFilter {
                project_id: Some(project),
                job_id: Some(job),
                kind: Some("job.started".into()),
            }
            .matches(&event)
        );
        assert!(
            !EventFilter {
                project_id: Some(Uuid::new_v4()),
                ..Default::default()
            }
            .matches(&event)
        );
        assert!(
            !EventFilter {
                kind: Some("other".into()),
                ..Default::default()
            }
            .matches(&event)
        );
    }

    #[test]
    fn bounded_history_drops_oldest_and_counts_metrics() {
        let bus = EventBus::new(BusConfig {
            capacity: 8,
            history: 2,
            policy: Backpressure::DropOldest,
        })
        .unwrap();
        for i in 0..3 {
            bus.emit(sample(None, None, &format!("e{i}"))).unwrap();
        }
        let events = bus.history(&EventFilter::default());
        let kinds: Vec<&str> = events.iter().map(|event| event.kind.as_str()).collect();
        assert_eq!(kinds, vec!["e1", "e2"]);
        let metrics = bus.metrics();
        assert_eq!(metrics.events_emitted, 3);
        assert_eq!(metrics.events_dropped, 1);
        assert_eq!(metrics.subscribers, 0);
    }

    #[test]
    fn error_policy_rejects_history_overflow() {
        let bus = EventBus::new(BusConfig {
            capacity: 8,
            history: 2,
            policy: Backpressure::Error,
        })
        .unwrap();
        bus.emit(sample(None, None, "e0")).unwrap();
        bus.emit(sample(None, None, "e1")).unwrap();
        let err = bus.emit(sample(None, None, "e2")).unwrap_err();
        assert!(matches!(err, BusError::HistoryFull(2)));
        assert_eq!(bus.history(&EventFilter::default()).len(), 2);
        assert_eq!(bus.metrics().events_emitted, 2);
    }

    #[test]
    fn sink_persists_and_filters_events() {
        let project = Uuid::new_v4();
        let sink = Arc::new(InMemorySink::new());
        let bus = EventBus::with_sink(BusConfig::default(), sink.clone()).unwrap();
        bus.emit(sample(Some(project), None, "job.queued")).unwrap();
        bus.emit(sample(None, None, "module.event")).unwrap();
        assert_eq!(sink.len(), 2);
        let persisted = sink
            .list(&EventFilter {
                project_id: Some(project),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].kind, "job.queued");
        assert_eq!(bus.history(&EventFilter::default()).len(), 2);
    }

    #[test]
    fn invalid_configurations_rejected() {
        assert!(
            EventBus::new(BusConfig {
                capacity: 0,
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            EventBus::new(BusConfig {
                history: 0,
                ..Default::default()
            })
            .is_err()
        );
        let bus = EventBus::new(BusConfig::default()).unwrap();
        assert!(JobManager::new(bus, 0).is_err());
    }

    #[tokio::test]
    async fn subscriber_receives_events_and_is_counted() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let mut receiver = bus.subscribe();
        assert_eq!(bus.metrics().subscribers, 1);
        let event = sample(None, None, "job.queued");
        bus.emit(event.clone()).unwrap();
        let received = receiver.recv().await.unwrap();
        assert_eq!(received.id, event.id);
        assert_eq!(received.payload, event.payload);
        drop(receiver);
        assert_eq!(bus.metrics().subscribers, 0);
    }

    #[tokio::test]
    async fn lagging_subscriber_drops_oldest_events() {
        let bus = EventBus::new(BusConfig {
            capacity: 2,
            history: 16,
            policy: Backpressure::DropOldest,
        })
        .unwrap();
        let mut receiver = bus.subscribe();
        for i in 0..5 {
            bus.emit(sample(None, None, &format!("e{i}"))).unwrap();
        }
        assert_eq!(receiver.recv().await.unwrap().kind, "e3");
        assert_eq!(receiver.recv().await.unwrap().kind, "e4");
        assert_eq!(bus.metrics().events_dropped, 3);
    }

    #[tokio::test]
    async fn lagging_subscriber_errors_with_error_policy() {
        let bus = EventBus::new(BusConfig {
            capacity: 2,
            history: 16,
            policy: Backpressure::Error,
        })
        .unwrap();
        let mut receiver = bus.subscribe();
        for i in 0..5 {
            bus.emit(sample(None, None, &format!("e{i}"))).unwrap();
        }
        let err = receiver.recv().await.unwrap_err();
        assert!(matches!(err, BusError::Lagged(3)));
        assert_eq!(bus.metrics().events_dropped, 3);
    }

    #[tokio::test]
    async fn job_lifecycle_emits_ordered_events() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let manager = JobManager::new(bus.clone(), 4).unwrap();
        let handle = manager.create_job(Uuid::new_v4(), "scan", "recon").unwrap();
        assert_eq!(handle.state().unwrap(), Some(JobState::Queued));
        handle.start().await.unwrap();
        handle.progress(50, "half").await.unwrap();
        handle.complete(json!({ "assets": 2 })).await.unwrap();
        assert_eq!(handle.state().unwrap(), Some(JobState::Completed));

        let events = bus.history(&EventFilter {
            job_id: Some(handle.id()),
            ..Default::default()
        });
        let kinds: Vec<&str> = events.iter().map(|event| event.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec!["job.queued", "job.started", "job.progress", "job.completed"]
        );
        let metrics = bus.metrics();
        assert_eq!(metrics.jobs.completed, 1);
        assert_eq!(metrics.jobs.running, 0);
        assert_eq!(metrics.events_emitted, 4);
    }

    #[tokio::test]
    async fn cancellation_signals_watch_and_blocks_progress() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let manager = JobManager::new(bus.clone(), 2).unwrap();
        let handle = manager.create_job(Uuid::new_v4(), "scan", "web").unwrap();
        handle.start().await.unwrap();
        let mut watched = handle.cancellation();
        assert!(!*watched.borrow_and_update());
        handle.cancel().await.unwrap();
        assert!(*watched.borrow_and_update());
        assert!(handle.is_cancelled());
        assert_eq!(handle.state().unwrap(), Some(JobState::Cancelled));
        assert!(matches!(
            handle.progress(10, "late").await,
            Err(BusError::InvalidState { .. })
        ));
        assert_eq!(bus.metrics().jobs.cancelled, 1);
        assert_eq!(bus.metrics().jobs.running, 0);
    }

    #[tokio::test]
    async fn concurrency_limit_is_enforced() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let manager = JobManager::new(bus.clone(), 1).unwrap();
        let project = Uuid::new_v4();
        let first = manager.create_job(project, "scan", "recon").unwrap();
        let second = manager.create_job(project, "scan", "api").unwrap();
        first.start().await.unwrap();
        assert!(matches!(
            second.start().await,
            Err(BusError::ConcurrencyLimit { current: 1, max: 1 })
        ));
        first.complete(json!({})).await.unwrap();
        second.start().await.unwrap();
        second.fail("timeout").await.unwrap();
        let counts = bus.metrics().jobs;
        assert_eq!(counts.completed, 1);
        assert_eq!(counts.failed, 1);
        assert_eq!(counts.running, 0);
    }

    #[tokio::test]
    async fn invalid_progress_does_not_emit() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let manager = JobManager::new(bus.clone(), 1).unwrap();
        let handle = manager.create_job(Uuid::new_v4(), "scan", "recon").unwrap();
        handle.start().await.unwrap();
        assert!(matches!(
            handle.progress(101, "too much").await,
            Err(BusError::Validation(_))
        ));
        assert_eq!(bus.metrics().events_emitted, 2);
        assert_eq!(bus.history(&EventFilter::default()).len(), 2);
    }

    #[tokio::test]
    async fn cancelling_queued_job_frees_no_slot_and_is_terminal() {
        let bus = EventBus::new(BusConfig::default()).unwrap();
        let manager = JobManager::new(bus.clone(), 1).unwrap();
        let running = manager.create_job(Uuid::new_v4(), "scan", "recon").unwrap();
        let queued = manager.create_job(Uuid::new_v4(), "scan", "api").unwrap();
        queued.cancel().await.unwrap();
        running.start().await.unwrap();
        assert!(matches!(
            queued.start().await,
            Err(BusError::InvalidState { .. })
        ));
        let counts = bus.metrics().jobs;
        assert_eq!(counts.running, 1);
        assert_eq!(counts.cancelled, 1);
        assert_eq!(counts.queued, 0);
    }
}
