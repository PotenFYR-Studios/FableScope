//! Offline distributed-job protocol and in-memory broker.
//!
//! Workers are registered declaratively, jobs are signed envelopes, and the
//! broker coordinates leases, heartbeats and acknowledgements entirely in
//! memory. There is no network transport, no threading, and no execution of
//! job payloads.

mod broker;
mod error;
mod protocol;

pub use broker::{Broker, BrokerPolicy, BrokerStats};
pub use error::{BrokerError, Result};
pub use protocol::{
    AckRecord, BrokerEvent, Claim, ExpiredLease, Heartbeat, HeartbeatAck, JobEnvelope,
    JobSignature, Lease, Negotiation, WorkerCapability, WorkerId, WorkerRegistration, sign_bytes,
};

#[cfg(test)]
mod tests;
