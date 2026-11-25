use crate::error::{BusError, Result};
use crate::event::{BusEvent, EventFilter};
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

/// Persistence hook for emitted events. Implementations must be deterministic
/// and safe to call from multiple tasks.
pub trait EventSink: Send + Sync + Debug {
    fn save(&self, event: BusEvent) -> Result<()>;
    fn list(&self, filter: &EventFilter) -> Result<Vec<BusEvent>>;
}

impl<T: EventSink + ?Sized> EventSink for Arc<T> {
    fn save(&self, event: BusEvent) -> Result<()> {
        (**self).save(event)
    }

    fn list(&self, filter: &EventFilter) -> Result<Vec<BusEvent>> {
        (**self).list(filter)
    }
}

/// Simple in-memory sink; useful for tests and local runs.
#[derive(Debug, Default)]
pub struct InMemorySink {
    events: Mutex<Vec<BusEvent>>,
}

impl InMemorySink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.events
            .lock()
            .map(|events| events.len())
            .unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl EventSink for InMemorySink {
    fn save(&self, event: BusEvent) -> Result<()> {
        let mut events = self
            .events
            .lock()
            .map_err(|_| BusError::LockPoisoned("event sink".into()))?;
        events.push(event);
        Ok(())
    }

    fn list(&self, filter: &EventFilter) -> Result<Vec<BusEvent>> {
        let events = self
            .events
            .lock()
            .map_err(|_| BusError::LockPoisoned("event sink".into()))?;
        Ok(events
            .iter()
            .filter(|event| filter.matches(event))
            .cloned()
            .collect())
    }
}
