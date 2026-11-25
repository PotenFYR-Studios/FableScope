//! Offline worker-protocol types. All identifiers and timestamps are supplied
//! by the caller so signatures and broker behavior stay deterministic.

use crate::error::{BrokerError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

/// HMAC-SHA256 over `payload` using a caller-supplied key.
fn hmac_sha256(key: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = [0x36_u8; 64];
    let mut outer = [0x5c_u8; 64];
    for i in 0..64 {
        inner[i] ^= key_block[i];
        outer[i] ^= key_block[i];
    }

    let mut inner_hasher = Sha256::new();
    inner_hasher.update(inner);
    inner_hasher.update(payload);
    let inner_hash = inner_hasher.finalize();

    let mut outer_hasher = Sha256::new();
    outer_hasher.update(outer);
    outer_hasher.update(inner_hash);
    let digest = outer_hasher.finalize();

    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Hex-encoded HMAC-SHA256 digest for a payload and caller-supplied key.
pub fn sign_bytes(key: &[u8], payload: &[u8]) -> String {
    hex::encode(hmac_sha256(key, payload))
}

/// Stable identifier for a worker registration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorkerId(pub String);

impl WorkerId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<&str> for WorkerId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for WorkerId {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// A job class a worker may advertise support for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerCapability {
    Http,
    Network,
    Browser,
    Wordlist,
    Parsing,
    Reporting,
    /// Custom capabilities must be advertised explicitly by a registration.
    Custom(String),
}

impl WorkerCapability {
    pub fn as_str(&self) -> String {
        match self {
            Self::Http => "http".into(),
            Self::Network => "network".into(),
            Self::Browser => "browser".into(),
            Self::Wordlist => "wordlist".into(),
            Self::Parsing => "parsing".into(),
            Self::Reporting => "reporting".into(),
            Self::Custom(name) => format!("custom:{name}"),
        }
    }
}

/// Declarative worker registration; no connection is opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRegistration {
    pub worker_id: WorkerId,
    pub label: String,
    pub capabilities: BTreeSet<WorkerCapability>,
    pub protocol_version: String,
    pub registered_at_ms: u64,
}

impl WorkerRegistration {
    pub fn new(
        worker_id: impl Into<WorkerId>,
        label: impl Into<String>,
        capabilities: impl IntoIterator<Item = WorkerCapability>,
        protocol_version: impl Into<String>,
        registered_at_ms: u64,
    ) -> Self {
        Self {
            worker_id: worker_id.into(),
            label: label.into(),
            capabilities: capabilities.into_iter().collect(),
            protocol_version: protocol_version.into(),
            registered_at_ms,
        }
    }

    pub fn supports(&self, capability: &WorkerCapability) -> bool {
        self.capabilities.contains(capability)
    }
}

/// HMAC-SHA256 signature attached to a [`JobEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSignature {
    pub algorithm: String,
    pub digest: String,
}

impl Default for JobSignature {
    fn default() -> Self {
        Self {
            algorithm: JobSignature::ALGORITHM.to_string(),
            digest: String::new(),
        }
    }
}

impl JobSignature {
    pub const ALGORITHM: &'static str = "hmac-sha256";

    pub fn sign(key: &[u8], payload: &[u8]) -> Self {
        Self {
            algorithm: Self::ALGORITHM.to_string(),
            digest: sign_bytes(key, payload),
        }
    }

    pub fn verify(&self, key: &[u8], payload: &[u8]) -> bool {
        if !self.algorithm.eq_ignore_ascii_case(Self::ALGORITHM) || self.digest.len() != 64 {
            return false;
        }
        let expected = sign_bytes(key, payload);
        let mut diff = 0_u8;
        for (a, b) in self.digest.as_bytes().iter().zip(expected.as_bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

#[derive(Serialize)]
struct JobPayload<'a> {
    id: &'a str,
    required_capability: &'a WorkerCapability,
    payload: &'a str,
    created_at_ms: u64,
}

/// A signed job description. It contains data only; the broker never runs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobEnvelope {
    pub id: String,
    pub required_capability: WorkerCapability,
    pub payload: String,
    pub created_at_ms: u64,
    pub signature: JobSignature,
    pub content_hash: String,
}

impl JobEnvelope {
    pub fn new(
        id: impl Into<String>,
        required_capability: WorkerCapability,
        payload: impl Into<String>,
        created_at_ms: u64,
        key: &[u8],
    ) -> Self {
        let mut envelope = Self {
            id: id.into(),
            required_capability,
            payload: payload.into(),
            created_at_ms,
            signature: JobSignature::default(),
            content_hash: String::new(),
        };
        envelope.sign(key);
        envelope
    }

    /// Canonical bytes covered by both the hash and the signature.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let payload = JobPayload {
            id: &self.id,
            required_capability: &self.required_capability,
            payload: &self.payload,
            created_at_ms: self.created_at_ms,
        };
        serde_json::to_vec(&payload).expect("JobPayload serialization cannot fail")
    }

    /// SHA-256 of the canonical payload, independent of the signature.
    pub fn content_digest(&self) -> String {
        hex::encode(Sha256::digest(self.canonical_bytes()))
    }

    /// Recompute hash and signature with a caller-supplied key.
    pub fn sign(&mut self, key: &[u8]) {
        let bytes = self.canonical_bytes();
        self.content_hash = hex::encode(Sha256::digest(&bytes));
        self.signature = JobSignature::sign(key, &bytes);
    }

    /// Check both content integrity and signature authenticity.
    pub fn verify(&self, key: &[u8]) -> Result<()> {
        if self.content_hash.is_empty() || self.content_hash != self.content_digest() {
            return Err(BrokerError::InvalidHash(self.id.clone()));
        }
        if !self.signature.verify(key, &self.canonical_bytes()) {
            return Err(BrokerError::InvalidSignature(self.id.clone()));
        }
        Ok(())
    }
}

/// Exclusive claim on a queued job for a bounded time window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub job_id: String,
    pub worker_id: WorkerId,
    pub granted_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Lease {
    pub fn new(
        job_id: impl Into<String>,
        worker_id: impl Into<WorkerId>,
        granted_at_ms: u64,
        duration_ms: u64,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            worker_id: worker_id.into(),
            granted_at_ms,
            expires_at_ms: granted_at_ms.saturating_add(duration_ms),
        }
    }

    /// Rejects manually constructed or deserialized leases with an invalid window.
    pub fn is_valid(&self) -> bool {
        self.expires_at_ms >= self.granted_at_ms
    }

    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }

    pub fn renew(&mut self, now_ms: u64, duration_ms: u64) {
        self.granted_at_ms = now_ms;
        self.expires_at_ms = now_ms.saturating_add(duration_ms);
    }
}

/// A signed envelope together with the lease that authorized its claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub envelope: JobEnvelope,
    pub lease: Lease,
}

/// Result of matching a worker's advertised capabilities to a job class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiation {
    pub worker_id: WorkerId,
    pub requested: WorkerCapability,
    pub granted: Option<WorkerCapability>,
}

impl Negotiation {
    pub fn is_granted(&self) -> bool {
        self.granted.is_some()
    }
}

/// Liveness signal from a worker. Timestamps are caller-supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub worker_id: WorkerId,
    pub at_ms: u64,
    pub active_job_ids: Vec<String>,
}

impl Heartbeat {
    pub fn new(
        worker_id: impl Into<WorkerId>,
        at_ms: u64,
        active_job_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            worker_id: worker_id.into(),
            at_ms,
            active_job_ids: active_job_ids.into_iter().map(Into::into).collect(),
        }
    }
}

/// Broker response to a heartbeat, listing live and unrecognized leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAck {
    pub worker_id: WorkerId,
    pub at_ms: u64,
    pub acknowledged_leases: Vec<String>,
    pub missing_leases: Vec<String>,
}

/// Record written when a leased job is acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckRecord {
    pub job_id: String,
    pub worker_id: WorkerId,
    pub acked_at_ms: u64,
    pub signature_verified: bool,
}

/// Description of a lease that passed its deadline and was requeued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredLease {
    pub job_id: String,
    pub worker_id: WorkerId,
    pub expired_at_ms: u64,
    pub requeued: bool,
}

/// Audit event recorded by the broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrokerEvent {
    WorkerRegistered(WorkerId),
    JobEnqueued(String),
    JobClaimed { job_id: String, worker_id: WorkerId },
    LeaseExpired { job_id: String, worker_id: WorkerId },
    JobAcked { job_id: String, worker_id: WorkerId },
    WorkerRevoked { worker_id: WorkerId, reason: String },
}
