use super::*;

const KEY: &[u8] = b"offline-broker-key";

fn worker(id: &str, caps: impl IntoIterator<Item = WorkerCapability>) -> WorkerRegistration {
    WorkerRegistration::new(id, format!("{id} worker"), caps, "1.0.0", 100)
}

fn job(id: &str, cap: WorkerCapability, payload: &str) -> JobEnvelope {
    JobEnvelope::new(id, cap, payload, 500, KEY)
}

#[test]
fn signatures_are_deterministic_and_hash_is_independent() {
    let a = job("job-1", WorkerCapability::Http, "payload");
    let b = job("job-1", WorkerCapability::Http, "payload");
    assert_eq!(a, b);
    assert_eq!(a.content_hash, b.content_hash);
    assert_eq!(a.signature, b.signature);
    assert_eq!(a.content_hash.len(), 64);
    assert_eq!(a.signature.digest.len(), 64);
    assert_eq!(sign_bytes(KEY, b"x"), sign_bytes(KEY, b"x"));

    let other = job("job-1", WorkerCapability::Http, "different");
    assert_ne!(a.content_hash, other.content_hash);
    assert_ne!(a.signature.digest, other.signature.digest);
    a.verify(KEY).expect("valid envelope");
}

#[test]
fn capability_mismatch_is_rejected() {
    let mut broker = Broker::new(KEY);
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");

    let negotiation = broker
        .negotiate(&WorkerId::new("w-http"), &WorkerCapability::Http)
        .expect("known worker");
    assert!(negotiation.is_granted());
    assert_eq!(negotiation.granted, Some(WorkerCapability::Http));

    let denied = broker
        .negotiate(&WorkerId::new("w-http"), &WorkerCapability::Browser)
        .expect("known worker");
    assert!(!denied.is_granted());

    broker
        .enqueue(job("browser-job", WorkerCapability::Browser, "{}"))
        .expect("enqueue");
    assert!(
        broker
            .claim(&WorkerId::new("w-http"), 600)
            .expect("claim")
            .is_none()
    );
    assert!(matches!(
        broker.claim_capability(&WorkerId::new("w-http"), WorkerCapability::Browser, 600),
        Err(BrokerError::CapabilityMismatch { .. })
    ));
    assert_eq!(broker.pending(), vec!["browser-job".to_string()]);
}

#[test]
fn lease_expiry_requeues_the_job() {
    let mut broker = Broker::with_policy(
        KEY,
        BrokerPolicy {
            lease_duration_ms: 500,
            max_leases_per_worker: 2,
        },
    );
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");

    let claim = broker
        .claim_capability(&WorkerId::new("w-http"), WorkerCapability::Http, 1000)
        .expect("claim")
        .expect("job available");
    assert_eq!(claim.lease.expires_at_ms, 1500);
    assert!(broker.expire(1499).is_empty());
    assert_eq!(broker.leases().len(), 1);

    let expired = broker.expire(1500);
    assert_eq!(expired.len(), 1);
    assert!(expired[0].requeued);
    assert_eq!(expired[0].job_id, "job-1");
    assert!(broker.leases().is_empty());
    assert_eq!(broker.pending(), vec!["job-1".to_string()]);
    assert!(
        broker
            .claim_capability(&WorkerId::new("w-http"), WorkerCapability::Http, 1600)
            .expect("reclaim")
            .is_some()
    );
}

#[test]
fn duplicate_ack_is_rejected() {
    let mut broker = Broker::new(KEY);
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");
    assert!(
        broker
            .claim(&WorkerId::new("w-http"), 600)
            .expect("claim")
            .is_some()
    );

    assert!(matches!(
        broker.ack(&WorkerId::new("other"), "job-1", 700),
        Err(BrokerError::NotLeased { .. })
    ));

    let record = broker
        .ack(&WorkerId::new("w-http"), "job-1", 700)
        .expect("first ack");
    assert!(record.signature_verified);
    assert_eq!(record.acked_at_ms, 700);
    assert!(matches!(
        broker.ack(&WorkerId::new("w-http"), "job-1", 800),
        Err(BrokerError::DuplicateAck(_))
    ));
    assert_eq!(broker.completed().len(), 1);
    assert!(broker.leases().is_empty());
}

#[test]
fn tampered_envelopes_are_rejected() {
    let mut tampered = job("job-1", WorkerCapability::Http, "original");
    tampered.payload = "modified".into();
    assert!(matches!(
        tampered.verify(KEY),
        Err(BrokerError::InvalidHash(_))
    ));

    // Recompute the hash but keep a forged signature: integrity passes,
    // authenticity fails.
    tampered.content_hash = tampered.content_digest();
    assert!(matches!(
        tampered.verify(KEY),
        Err(BrokerError::InvalidSignature(_))
    ));

    let mut broker = Broker::new(KEY);
    assert!(matches!(
        broker.enqueue(tampered.clone()),
        Err(BrokerError::InvalidHash(_) | BrokerError::InvalidSignature(_))
    ));
    assert!(broker.jobs().is_empty());
    assert!(broker.pending().is_empty());
}

#[test]
fn conformance_flow_register_claim_heartbeat_ack_revoke() {
    let mut broker = Broker::new(KEY);
    broker
        .register(worker(
            "w-http",
            [
                WorkerCapability::Http,
                WorkerCapability::Custom("scan-x".into()),
            ],
        ))
        .expect("register http worker");
    broker
        .register(worker("w-parse", [WorkerCapability::Parsing]))
        .expect("register parse worker");
    assert!(matches!(
        broker.register(worker("w-http", [WorkerCapability::Http])),
        Err(BrokerError::DuplicateWorker(_))
    ));

    broker
        .enqueue(job("job-http", WorkerCapability::Http, "a"))
        .expect("enqueue http");
    broker
        .enqueue(job("job-parse", WorkerCapability::Parsing, "b"))
        .expect("enqueue parse");
    broker
        .enqueue(job("job-http-2", WorkerCapability::Http, "c"))
        .expect("enqueue second http");

    let first = broker
        .claim(&WorkerId::new("w-http"), 1000)
        .expect("claim")
        .expect("http job");
    assert_eq!(first.envelope.id, "job-http");
    let second = broker
        .claim(&WorkerId::new("w-parse"), 1100)
        .expect("claim")
        .expect("parse job");
    assert_eq!(second.envelope.id, "job-parse");

    let ack = broker
        .heartbeat(Heartbeat::new("w-http", 1200, ["job-http", "ghost"]))
        .expect("heartbeat");
    assert_eq!(ack.acknowledged_leases, vec!["job-http".to_string()]);
    assert_eq!(ack.missing_leases, vec!["ghost".to_string()]);
    assert_eq!(broker.last_seen(&WorkerId::new("w-http")), Some(1200));

    broker
        .ack(&WorkerId::new("w-http"), "job-http", 1300)
        .expect("ack http");
    let revoked = broker
        .revoke_worker(&WorkerId::new("w-parse"), "offline", 1400)
        .expect("revoke parse worker");
    assert_eq!(revoked, vec!["job-parse".to_string()]);
    assert!(broker.get_worker(&WorkerId::new("w-parse")).is_none());
    assert_eq!(
        broker.pending(),
        vec!["job-http-2".to_string(), "job-parse".to_string()]
    );

    let stats = broker.stats();
    assert_eq!(stats.workers, 1);
    assert_eq!(stats.enqueued_jobs, 3);
    assert_eq!(stats.queued_jobs, 2);
    assert_eq!(stats.active_leases, 0);
    assert_eq!(stats.completed_jobs, 1);
    assert!(stats.events >= 8);
    assert!(
        broker
            .events()
            .iter()
            .any(|event| matches!(event, BrokerEvent::WorkerRevoked { .. }))
    );
    assert_eq!(
        broker.negotiated_capabilities(&WorkerId::new("w-http")),
        Ok(vec![
            WorkerCapability::Http,
            WorkerCapability::Custom("scan-x".into())
        ])
    );
}

#[test]
fn revoke_lease_requeues_a_single_job() {
    let mut broker = Broker::new(KEY);
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");
    let claim = broker
        .claim(&WorkerId::new("w-http"), 600)
        .expect("claim")
        .expect("job");
    assert_eq!(claim.lease.remaining_ms(700), 29_900);

    let expired = broker.revoke_lease("job-1", 800).expect("revoke lease");
    assert_eq!(expired.worker_id, WorkerId::new("w-http"));
    assert!(expired.requeued);
    assert_eq!(broker.pending(), vec!["job-1".to_string()]);
}

#[test]
fn expired_leases_cannot_be_acked() {
    let mut broker = Broker::with_policy(
        KEY,
        BrokerPolicy {
            lease_duration_ms: 100,
            max_leases_per_worker: 2,
        },
    );
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");
    assert!(
        broker
            .claim(&WorkerId::new("w-http"), 1_000)
            .expect("claim")
            .is_some()
    );
    assert!(matches!(
        broker.ack(&WorkerId::new("w-http"), "job-1", 5_000),
        Err(BrokerError::LeaseExpired(_))
    ));
    assert!(broker.completed().is_empty());
    assert_eq!(broker.pending(), vec!["job-1".to_string()]);
}

#[test]
fn heartbeats_are_monotonic_and_expire_leases() {
    let mut broker = Broker::with_policy(
        KEY,
        BrokerPolicy {
            lease_duration_ms: 100,
            max_leases_per_worker: 2,
        },
    );
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");
    let claim = broker
        .claim(&WorkerId::new("w-http"), 1_000)
        .expect("claim")
        .expect("job");
    let beat = Heartbeat::new(
        WorkerId::new("w-http"),
        1_010,
        vec![claim.lease.job_id.clone()],
    );
    let ack = broker.heartbeat(beat.clone()).expect("first heartbeat");
    assert_eq!(ack.acknowledged_leases, vec!["job-1".to_string()]);
    let backwards = Heartbeat::new(WorkerId::new("w-http"), 1_005, vec!["job-1".to_string()]);
    assert!(matches!(
        broker.heartbeat(backwards),
        Err(BrokerError::Invalid(_))
    ));

    let late = Heartbeat::new(WorkerId::new("w-http"), 5_000, vec!["job-1".to_string()]);
    let ack = broker.heartbeat(late).expect("late heartbeat");
    assert!(ack.acknowledged_leases.is_empty());
    assert_eq!(ack.missing_leases, vec!["job-1".to_string()]);
}

#[test]
fn claiming_with_unknown_worker_does_not_expire_other_leases() {
    let mut broker = Broker::with_policy(
        KEY,
        BrokerPolicy {
            lease_duration_ms: 100,
            max_leases_per_worker: 2,
        },
    );
    broker
        .register(worker("w-http", [WorkerCapability::Http]))
        .expect("register");
    broker
        .enqueue(job("job-1", WorkerCapability::Http, "{}"))
        .expect("enqueue");
    assert!(
        broker
            .claim(&WorkerId::new("w-http"), 1_000)
            .expect("claim")
            .is_some()
    );
    assert!(matches!(
        broker.claim(&WorkerId::new("unknown"), 5_000),
        Err(BrokerError::UnknownWorker(_))
    ));
    assert_eq!(broker.leases().len(), 1);
}

#[test]
fn manually_invalid_lease_is_rejected() {
    let lease = Lease {
        job_id: "job-1".into(),
        worker_id: WorkerId::new("w-http"),
        granted_at_ms: 2_000,
        expires_at_ms: 1_000,
    };
    assert!(!lease.is_valid());
}
