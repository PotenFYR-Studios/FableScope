use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, BusError>;

#[derive(Debug, Error)]
pub enum BusError {
    #[error("invalid bus configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid input: {0}")]
    Validation(String),
    #[error("job not found: {0}")]
    JobNotFound(Uuid),
    #[error("invalid job state transition: {from} -> {to} for {id}")]
    InvalidState { id: Uuid, from: String, to: String },
    #[error("concurrency limit reached: {current}/{max} jobs running")]
    ConcurrencyLimit { current: usize, max: usize },
    #[error("event history is full ({0} events)")]
    HistoryFull(usize),
    #[error("subscriber lagged by {0} events")]
    Lagged(u64),
    #[error("no event available")]
    NoEvent,
    #[error("event channel closed")]
    ChannelClosed,
    #[error("event sink error: {0}")]
    Sink(String),
    #[error("internal lock poisoned: {0}")]
    LockPoisoned(&'static str),
}
