//! In-memory, offline broker: registration, capability negotiation, queuing,
//! leasing, heartbeats, acknowledgements, expiry and revocation. No sockets,
//! threads, or job execution are involved.

use crate::error::{BrokerError, Result};
use crate::protocol::{
    AckRecord, BrokerEvent, Claim, ExpiredLease, Heartbeat, HeartbeatAck, JobEnvelope, Lease,
    Negotiation, WorkerCapability, WorkerId, WorkerRegistration,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Tunable, caller-supplied broker timing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPolicy {
    pub lease_duration_ms: u64,
    pub max_leases_per_worker: usize,
}

impl Default for BrokerPolicy {
    fn default() -> Self {
        Self {
            lease_duration_ms: 30_000,
            max_leases_per_worker: 4,
        }
    }
}

/// Aggregate counts for auditing the broker state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStats {
    pub workers: usize,
    pub enqueued_jobs: usize,
    pub queued_jobs: usize,
    pub active_leases: usize,
    pub completed_jobs: usize,
    pub events: usize,
}

/// Deterministic in-memory broker. Every timestamp comes from the caller.
#[derive(Debug, Clone)]
pub struct Broker {
    key: Vec<u8>,
    policy: BrokerPolicy,
    workers: BTreeMap<WorkerId, WorkerRegistration>,
    last_seen: BTreeMap<WorkerId, u64>,
    envelopes: BTreeMap<String, JobEnvelope>,
    queue: VecDeque<String>,
    leases: BTreeMap<String, Lease>,
    completed: BTreeMap<String, AckRecord>,
    events: Vec<BrokerEvent>,
}

impl Broker {
    pub fn new(key: impl Into<Vec<u8>>) -> Self {
        Self::with_policy(key, BrokerPolicy::default())
    }

    pub fn with_policy(key: impl Into<Vec<u8>>, policy: BrokerPolicy) -> Self {
        Self {
            key: key.into(),
            policy,
            workers: BTreeMap::new(),
            last_seen: BTreeMap::new(),
            envelopes: BTreeMap::new(),
            queue: VecDeque::new(),
            leases: BTreeMap::new(),
            completed: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    pub fn policy(&self) -> &BrokerPolicy {
        &self.policy
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    pub fn register(&mut self, registration: WorkerRegistration) -> Result<()> {
        if registration.worker_id.as_str().trim().is_empty() {
            return Err(BrokerError::Invalid("worker id must not be empty".into()));
        }
        if registration.protocol_version.trim().is_empty() {
            return Err(BrokerError::Invalid(
                "protocol version must not be empty".into(),
            ));
        }
        if self.workers.contains_key(&registration.worker_id) {
            return Err(BrokerError::DuplicateWorker(
                registration.worker_id.to_string(),
            ));
        }
        self.last_seen.insert(
            registration.worker_id.clone(),
            registration.registered_at_ms,
        );
        self.events.push(BrokerEvent::WorkerRegistered(
            registration.worker_id.clone(),
        ));
        self.workers
            .insert(registration.worker_id.clone(), registration);
        Ok(())
    }

    /// Negotiate one requested capability for a registered worker.
    pub fn negotiate(
        &self,
        worker_id: &WorkerId,
        requested: &WorkerCapability,
    ) -> Result<Negotiation> {
        let registration = self
            .workers
            .get(worker_id)
            .ok_or_else(|| BrokerError::UnknownWorker(worker_id.to_string()))?;
        let granted = registration.supports(requested).then(|| requested.clone());
        Ok(Negotiation {
            worker_id: worker_id.clone(),
            requested: requested.clone(),
            granted,
        })
    }

    /// All capabilities a worker advertises, sorted for stable audit output.
    pub fn negotiated_capabilities(&self, worker_id: &WorkerId) -> Result<Vec<WorkerCapability>> {
        let registration = self
            .workers
            .get(worker_id)
            .ok_or_else(|| BrokerError::UnknownWorker(worker_id.to_string()))?;
        Ok(registration.capabilities.iter().cloned().collect())
    }

    /// Enqueue a signed envelope after verifying hash and signature.
    pub fn enqueue(&mut self, envelope: JobEnvelope) -> Result<()> {
        if envelope.id.trim().is_empty() {
            return Err(BrokerError::Invalid("job id must not be empty".into()));
        }
        envelope.verify(&self.key)?;
        let id = envelope.id.clone();
        if self.envelopes.contains_key(&id) {
            return Err(BrokerError::DuplicateJob(id));
        }
        self.events.push(BrokerEvent::JobEnqueued(id.clone()));
        self.envelopes.insert(id.clone(), envelope);
        self.queue.push_back(id);
        Ok(())
    }

    /// Claim the oldest queued job whose capability the worker advertises.
    pub fn claim(&mut self, worker_id: &WorkerId, now_ms: u64) -> Result<Option<Claim>> {
        let capabilities = self
            .workers
            .get(worker_id)
            .ok_or_else(|| BrokerError::UnknownWorker(worker_id.to_string()))?
            .capabilities
            .clone();
        self.expire(now_ms);
        self.claim_matching(worker_id, now_ms, |envelope| {
            capabilities.contains(&envelope.required_capability)
        })
    }

    /// Claim the oldest queued job of exactly `required` capability.
    pub fn claim_capability(
        &mut self,
        worker_id: &WorkerId,
        required: WorkerCapability,
        now_ms: u64,
    ) -> Result<Option<Claim>> {
        let negotiation = self.negotiate(worker_id, &required)?;
        if !negotiation.is_granted() {
            return Err(BrokerError::CapabilityMismatch {
                worker: worker_id.to_string(),
                capability: required.as_str(),
            });
        }
        self.expire(now_ms);
        self.claim_matching(worker_id, now_ms, |envelope| {
            envelope.required_capability == required
        })
    }

    fn claim_matching<F>(
        &mut self,
        worker_id: &WorkerId,
        now_ms: u64,
        matches: F,
    ) -> Result<Option<Claim>>
    where
        F: Fn(&JobEnvelope) -> bool,
    {
        let active = self.leases_per_worker(worker_id);
        if active >= self.policy.max_leases_per_worker {
            return Ok(None);
        }

        let position = self.queue.iter().position(|job_id| {
            self.envelopes
                .get(job_id)
                .is_some_and(|envelope| matches(envelope))
        });
        let Some(position) = position else {
            return Ok(None);
        };
        let job_id = self.queue[position].clone();
        let lease = Lease::new(
            job_id.clone(),
            worker_id.clone(),
            now_ms,
            self.policy.lease_duration_ms,
        );
        let envelope = self
            .envelopes
            .get(&job_id)
            .expect("queued jobs always exist")
            .clone();
        if !lease.is_valid() {
            return Err(BrokerError::Invalid(format!(
                "invalid lease window for job {job_id}"
            )));
        }
        self.queue.remove(position);
        self.leases.insert(job_id.clone(), lease.clone());
        self.events.push(BrokerEvent::JobClaimed {
            job_id: job_id.clone(),
            worker_id: worker_id.clone(),
        });
        Ok(Some(Claim { envelope, lease }))
    }

    /// Record a worker heartbeat and report which claimed jobs are still live.
    pub fn heartbeat(&mut self, beat: Heartbeat) -> Result<HeartbeatAck> {
        if !self.workers.contains_key(&beat.worker_id) {
            return Err(BrokerError::UnknownWorker(beat.worker_id.to_string()));
        }
        if self
            .last_seen
            .get(&beat.worker_id)
            .is_some_and(|previous| beat.at_ms < *previous)
        {
            return Err(BrokerError::Invalid(format!(
                "heartbeat time moved backwards for worker {}",
                beat.worker_id
            )));
        }
        self.expire(beat.at_ms);
        self.last_seen.insert(beat.worker_id.clone(), beat.at_ms);
        let acknowledged_leases: Vec<String> = self
            .leases
            .values()
            .filter(|lease| lease.worker_id == beat.worker_id && lease.is_valid())
            .map(|lease| lease.job_id.clone())
            .collect();
        let missing_leases = beat
            .active_job_ids
            .iter()
            .filter(|job_id| !acknowledged_leases.contains(job_id))
            .cloned()
            .collect();
        Ok(HeartbeatAck {
            worker_id: beat.worker_id,
            at_ms: beat.at_ms,
            acknowledged_leases,
            missing_leases,
        })
    }

    /// Acknowledge a leased job. Acknowledging twice is an error.
    pub fn ack(&mut self, worker_id: &WorkerId, job_id: &str, at_ms: u64) -> Result<AckRecord> {
        let envelope = self
            .envelopes
            .get(job_id)
            .ok_or_else(|| BrokerError::UnknownJob(job_id.to_string()))?;
        let signature_verified = envelope.verify(&self.key).is_ok();
        if self.completed.contains_key(job_id) {
            return Err(BrokerError::DuplicateAck(job_id.to_string()));
        }
        if self
            .leases
            .get(job_id)
            .is_some_and(|lease| lease.is_expired(at_ms))
        {
            // The worker no longer holds a valid lease. Return the job to the
            // queue so it is not stranded, then reject the late ack.
            self.expire(at_ms);
            return Err(BrokerError::LeaseExpired(job_id.to_string()));
        }
        self.expire(at_ms);
        match self.leases.get(job_id) {
            Some(lease) if lease.worker_id == *worker_id && lease.is_valid() => {}
            Some(lease) if !lease.is_valid() => {
                return Err(BrokerError::Invalid(format!(
                    "invalid lease for job {job_id}"
                )));
            }
            _ => {
                return Err(BrokerError::NotLeased {
                    job: job_id.to_string(),
                    worker: worker_id.to_string(),
                });
            }
        }
        self.leases.remove(job_id);
        let record = AckRecord {
            job_id: job_id.to_string(),
            worker_id: worker_id.clone(),
            acked_at_ms: at_ms,
            signature_verified,
        };
        self.events.push(BrokerEvent::JobAcked {
            job_id: job_id.to_string(),
            worker_id: worker_id.clone(),
        });
        self.completed.insert(job_id.to_string(), record.clone());
        Ok(record)
    }

    /// Expire every lease at or past its deadline and requeue its job.
    pub fn expire(&mut self, now_ms: u64) -> Vec<ExpiredLease> {
        let expired: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.is_expired(now_ms))
            .map(|(job_id, _)| job_id.clone())
            .collect();
        let mut result = Vec::new();
        for job_id in expired {
            let Some(lease) = self.leases.remove(&job_id) else {
                continue;
            };
            let requeued = self.requeue(&job_id);
            self.events.push(BrokerEvent::LeaseExpired {
                job_id: job_id.clone(),
                worker_id: lease.worker_id.clone(),
            });
            result.push(ExpiredLease {
                job_id,
                worker_id: lease.worker_id,
                expired_at_ms: now_ms,
                requeued,
            });
        }
        result
    }

    /// Revoke a single lease and return the job to the queue.
    pub fn revoke_lease(&mut self, job_id: &str, now_ms: u64) -> Result<ExpiredLease> {
        let lease = self
            .leases
            .remove(job_id)
            .ok_or_else(|| BrokerError::UnknownJob(job_id.to_string()))?;
        let requeued = self.requeue(job_id);
        self.events.push(BrokerEvent::LeaseExpired {
            job_id: job_id.to_string(),
            worker_id: lease.worker_id.clone(),
        });
        Ok(ExpiredLease {
            job_id: job_id.to_string(),
            worker_id: lease.worker_id,
            expired_at_ms: now_ms,
            requeued,
        })
    }

    /// Revoke a worker: drop its registration, release its leases, requeue jobs.
    pub fn revoke_worker(
        &mut self,
        worker_id: &WorkerId,
        reason: &str,
        _now_ms: u64,
    ) -> Result<Vec<String>> {
        if !self.workers.contains_key(worker_id) {
            return Err(BrokerError::UnknownWorker(worker_id.to_string()));
        }
        let leased: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.worker_id == *worker_id)
            .map(|(job_id, _)| job_id.clone())
            .collect();
        for job_id in &leased {
            self.leases.remove(job_id);
            self.requeue(job_id);
        }
        self.workers.remove(worker_id);
        self.last_seen.remove(worker_id);
        self.events.push(BrokerEvent::WorkerRevoked {
            worker_id: worker_id.clone(),
            reason: reason.to_string(),
        });
        Ok(leased)
    }

    fn requeue(&mut self, job_id: &str) -> bool {
        if self.completed.contains_key(job_id) || self.queue.iter().any(|id| id == job_id) {
            return false;
        }
        self.queue.push_back(job_id.to_string());
        true
    }

    fn leases_per_worker(&self, worker_id: &WorkerId) -> usize {
        self.leases
            .values()
            .filter(|lease| lease.worker_id == *worker_id)
            .count()
    }

    pub fn get_worker(&self, worker_id: &WorkerId) -> Option<&WorkerRegistration> {
        self.workers.get(worker_id)
    }

    pub fn last_seen(&self, worker_id: &WorkerId) -> Option<u64> {
        self.last_seen.get(worker_id).copied()
    }

    pub fn get_envelope(&self, job_id: &str) -> Option<&JobEnvelope> {
        self.envelopes.get(job_id)
    }

    pub fn workers(&self) -> Vec<WorkerRegistration> {
        self.workers.values().cloned().collect()
    }

    pub fn jobs(&self) -> Vec<JobEnvelope> {
        self.envelopes.values().cloned().collect()
    }

    pub fn pending(&self) -> Vec<String> {
        self.queue.iter().cloned().collect()
    }

    pub fn leases(&self) -> Vec<Lease> {
        self.leases.values().cloned().collect()
    }

    pub fn completed(&self) -> Vec<AckRecord> {
        self.completed.values().cloned().collect()
    }

    pub fn events(&self) -> &[BrokerEvent] {
        &self.events
    }

    pub fn stats(&self) -> BrokerStats {
        BrokerStats {
            workers: self.workers.len(),
            enqueued_jobs: self.envelopes.len(),
            queued_jobs: self.queue.len(),
            active_leases: self.leases.len(),
            completed_jobs: self.completed.len(),
            events: self.events.len(),
        }
    }
}
