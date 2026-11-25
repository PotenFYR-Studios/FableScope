use thiserror::Error;

pub type Result<T> = std::result::Result<T, BrokerError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("unknown worker: {0}")]
    UnknownWorker(String),
    #[error("duplicate worker: {0}")]
    DuplicateWorker(String),
    #[error("unknown job: {0}")]
    UnknownJob(String),
    #[error("duplicate job: {0}")]
    DuplicateJob(String),
    #[error("invalid signature for job: {0}")]
    InvalidSignature(String),
    #[error("invalid content hash for job: {0}")]
    InvalidHash(String),
    #[error("capability mismatch: worker {worker} cannot handle {capability}")]
    CapabilityMismatch { worker: String, capability: String },
    #[error("job {job} is not leased to worker {worker}")]
    NotLeased { job: String, worker: String },
    #[error("duplicate ack for job: {0}")]
    DuplicateAck(String),
    #[error("lease for job {0} has expired")]
    LeaseExpired(String),
    #[error("invalid broker input: {0}")]
    Invalid(String),
}
