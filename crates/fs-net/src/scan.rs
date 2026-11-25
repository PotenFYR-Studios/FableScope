//! Scope-guarded async TCP connect discovery.
//!
//! Only `tokio::net::TcpStream::connect` is used: no raw sockets, SYN packets,
//! exploit payloads or authentication attempts. Targets are checked against
//! fs-core's `ScopePolicy` before and after resolution.

use crate::error::ScanError;
use crate::model::{PortState, ScanOptions, ScanPlan, ScanReport, ServiceRecord, dedup_records};
use crate::probe::probe_http;
use rand::Rng;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

#[derive(Debug, Clone)]
pub struct Cancellation {
    flag: Arc<AtomicBool>,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for Cancellation {
    fn default() -> Self {
        Self::new()
    }
}

impl Cancellation {
    pub fn new() -> Self {
        let (tx, _) = watch::channel(false);
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            tx: Arc::new(tx),
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Sleep that returns early (false) when cancellation is requested.
    pub async fn sleep_or_cancel(&self, duration: Duration) -> bool {
        if self.is_cancelled() {
            return false;
        }
        let mut rx = self.tx.subscribe();
        tokio::select! {
            _ = tokio::time::sleep(duration) => !self.is_cancelled(),
            _ = rx.changed() => false,
        }
    }
}

#[derive(Debug, Clone)]
struct RateLimiter {
    interval: Duration,
    next: Arc<tokio::sync::Mutex<Instant>>,
    jitter_ms: u64,
}

impl RateLimiter {
    fn new(options: &ScanOptions) -> Self {
        Self {
            interval: Duration::from_secs_f64(1.0 / options.tokens_per_second.max(1) as f64),
            next: Arc::new(tokio::sync::Mutex::new(Instant::now())),
            jitter_ms: options.jitter_ms,
        }
    }

    /// Reserve one token slot, then apply optional jitter. Returns false if
    /// cancelled while waiting.
    async fn acquire(&self, cancel: &Cancellation) -> bool {
        let mut next = self.next.lock().await;
        let now = Instant::now();
        let due = (*next).max(now);
        *next = due + self.interval;
        drop(next);

        if due > now {
            let wait = due.saturating_duration_since(now);
            if !cancel.sleep_or_cancel(wait).await {
                return false;
            }
        }
        if self.jitter_ms > 0 {
            let jitter = rand::thread_rng().gen_range(0..=self.jitter_ms);
            if !cancel.sleep_or_cancel(Duration::from_millis(jitter)).await {
                return false;
            }
        }
        !cancel.is_cancelled()
    }
}

/// Run a scope-guarded connect scan with an externally controlled cancellation.
pub async fn scan_with_cancel(plan: &ScanPlan, cancel: &Cancellation) -> ScanReport {
    let started_at = chrono::Utc::now();
    let mut report = ScanReport {
        id: uuid::Uuid::new_v4(),
        plan_id: plan.id,
        records: Vec::new(),
        errors: Vec::new(),
        started_at,
        finished_at: started_at,
        cancelled: false,
    };

    if let Err(err) = plan.validate() {
        report.errors.push(err.to_string());
        report.finished_at = chrono::Utc::now();
        return report;
    }

    let ports = plan.ports.expand();
    if ports.is_empty() {
        report.errors.push("no ports selected".into());
        report.finished_at = chrono::Utc::now();
        return report;
    }

    let semaphore = Arc::new(Semaphore::new(plan.options.concurrency));
    let limiter = RateLimiter::new(&plan.options);
    let mut tasks: JoinSet<std::result::Result<Option<ServiceRecord>, ScanError>> = JoinSet::new();

    for host in &plan.targets {
        if cancel.is_cancelled() {
            break;
        }
        if let Err(err) = plan.scope.assert_allowed(host) {
            report.errors.push(format!("scope denied: {host} ({err})"));
            continue;
        }
        for port in &ports {
            if cancel.is_cancelled() {
                break;
            }
            let host = host.clone();
            let port = *port;
            let scope = plan.scope.clone();
            let options = plan.options.clone();
            let plan_id = plan.id;
            let semaphore = semaphore.clone();
            let limiter = limiter.clone();
            let cancel = cancel.clone();
            tasks.spawn(async move {
                let _permit = semaphore
                    .acquire_owned()
                    .await
                    .map_err(|_| ScanError::InvalidOptions("semaphore closed".into()))?;
                if !limiter.acquire(&cancel).await {
                    return Ok(None);
                }

                let target = format!("{host}:{port}");
                let connected = timeout(
                    Duration::from_millis(options.connect_timeout_ms),
                    TcpStream::connect(&target),
                )
                .await;
                let mut stream = match connected {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(_)) | Err(_) => return Ok(None),
                };

                // DNS can resolve an in-scope name to an out-of-scope address.
                if let Ok(peer) = stream.peer_addr() {
                    check_peer_scope(&scope, &host, peer.ip())?;
                }

                let mut record = ServiceRecord::new(host.clone(), port, "tcp_connect")
                    .with_state(PortState::Open)
                    .with_service(guess_service(port, None));
                record.confidence = 0.9;
                record.correlation_id = format!("fs-net:{plan_id}:{host}:{port}");
                record.provenance.source_ref = Some(target);

                if options.probe_http {
                    if let Some(banner) = probe_http(
                        &mut stream,
                        &host,
                        &options.user_agent,
                        options.http_timeout_ms,
                    )
                    .await
                    {
                        record.product = banner.server.clone();
                        record.service = guess_service(port, banner.server.as_deref());
                        let status = banner.status.map(|s| s.to_string()).unwrap_or_default();
                        let server = banner.server.unwrap_or_default();
                        record.banner = Some(format!("{status} {server}").trim().to_string());
                    }
                }
                Ok(Some(record))
            });
        }
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(Some(record))) => report.records.push(record),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => report.errors.push(err.to_string()),
            Err(err) => report.errors.push(format!("task failed: {err}")),
        }
    }

    report.records = dedup_records(report.records);
    report.cancelled = cancel.is_cancelled();
    report.finished_at = chrono::Utc::now();
    report
}

pub async fn scan(plan: &ScanPlan) -> ScanReport {
    scan_with_cancel(plan, &Cancellation::new()).await
}

impl ScanPlan {
    pub async fn scan(&self) -> ScanReport {
        scan(self).await
    }

    pub async fn scan_with_cancel(&self, cancel: &Cancellation) -> ScanReport {
        scan_with_cancel(self, cancel).await
    }
}

/// DNS names can resolve outside the textual scope. Re-check the peer address.
fn check_peer_scope(
    scope: &fs_core::ScopePolicy,
    host: &str,
    peer: std::net::IpAddr,
) -> std::result::Result<(), ScanError> {
    scope
        .assert_allowed(&peer.to_string())
        .map_err(|err| ScanError::ScopeDenied(format!("resolved {host} -> {peer} ({err})")))
}

fn guess_service(port: u16, server: Option<&str>) -> Option<String> {
    if let Some(server) = server {
        let lower = server.to_ascii_lowercase();
        if lower.contains("apache") || lower.contains("nginx") || lower.contains("iis") {
            return Some("http".into());
        }
    }
    Some(
        match port {
            21 => "ftp",
            22 => "ssh",
            23 => "telnet",
            25 | 465 | 587 => "smtp",
            53 => "dns",
            80 | 8080 | 8000 | 8888 => "http",
            110 | 995 => "pop3",
            143 | 993 => "imap",
            443 | 8443 | 4443 => "https",
            445 => "smb",
            1433 => "mssql",
            3306 => "mysql",
            3389 => "rdp",
            5432 => "postgres",
            6379 => "redis",
            27017 => "mongodb",
            _ => return None,
        }
        .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fs_core::ScopePolicy;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    fn local_plan(allow: Vec<String>, deny: Vec<String>) -> ScanPlan {
        let mut plan = ScanPlan::new(
            Uuid::new_v4(),
            ScopePolicy { allow, deny },
            vec!["127.0.0.1".into()],
        );
        plan.options.tokens_per_second = 500;
        plan.options.jitter_ms = 0;
        plan
    }

    #[tokio::test]
    async fn scoped_connect_scan_finds_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let mut plan = local_plan(vec!["127.0.0.1".into()], vec![]);
        plan.ports = crate::model::PortSelection::Custom(vec![port]);
        plan.options.probe_http = false;
        let report = plan.scan().await;

        let found = report.records.iter().find(|r| r.port == port);
        assert!(found.is_some(), "no open record: {:?}", report.errors);
        assert_eq!(found.unwrap().state, PortState::Open);
        assert_eq!(found.unwrap().service.as_deref(), None);
        assert_eq!(report.open_ports().len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn cancellation_stops_before_any_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut plan = local_plan(vec!["127.0.0.1".into()], vec![]);
        plan.ports = crate::model::PortSelection::Custom(vec![port]);
        let cancel = Cancellation::new();
        cancel.cancel();
        let report = plan.scan_with_cancel(&cancel).await;
        assert!(report.cancelled);
        assert!(report.records.is_empty());
    }

    #[tokio::test]
    async fn out_of_scope_targets_are_skipped_without_connections() {
        let mut plan = ScanPlan::new(
            Uuid::new_v4(),
            ScopePolicy {
                allow: vec!["127.0.0.1".into()],
                deny: vec![],
            },
            vec!["198.51.100.7".into()],
        );
        plan.ports = crate::model::PortSelection::Custom(vec![80]);
        let report = plan.scan().await;
        assert!(report.records.is_empty());
        assert!(report.errors.iter().any(|e| e.contains("scope denied")));
    }

    #[tokio::test]
    async fn hostname_target_never_yields_out_of_scope_records() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut plan = ScanPlan::new(
            Uuid::new_v4(),
            ScopePolicy {
                allow: vec!["localhost".into()],
                deny: vec!["127.0.0.1".into(), "::1".into()],
            },
            vec!["localhost".into()],
        );
        plan.ports = crate::model::PortSelection::Custom(vec![port]);
        plan.options.tokens_per_second = 500;
        plan.options.jitter_ms = 0;
        let report = plan.scan().await;
        assert!(report.records.is_empty());
        assert!(
            report
                .errors
                .iter()
                .all(|e| e.contains("scope denied") || e.contains("invalid scope"))
        );
    }

    #[test]
    fn resolved_peer_must_be_in_scope() {
        let denied = ScopePolicy {
            allow: vec!["localhost".into()],
            deny: vec!["127.0.0.1".into()],
        };
        let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        assert!(check_peer_scope(&denied, "localhost", peer).is_err());

        let allowed = ScopePolicy {
            allow: vec!["127.0.0.1".into()],
            deny: vec![],
        };
        assert!(check_peer_scope(&allowed, "localhost", peer).is_ok());
    }

    #[tokio::test]
    async fn invalid_options_are_reported_not_panicked() {
        let mut plan = local_plan(vec!["127.0.0.1".into()], vec![]);
        plan.options.concurrency = 0;
        let report = plan.scan().await;
        assert!(report.records.is_empty());
        assert!(report.errors.iter().any(|e| e.contains("concurrency")));
    }

    #[test]
    fn cancellation_signal_is_observable() {
        let cancel = Cancellation::new();
        assert!(!cancel.is_cancelled());
        let observer = cancel.clone();
        cancel.cancel();
        assert!(observer.is_cancelled());
    }

    #[test]
    fn service_guess_uses_port_and_server_header() {
        assert_eq!(guess_service(22, None).as_deref(), Some("ssh"));
        assert_eq!(guess_service(443, None).as_deref(), Some("https"));
        assert_eq!(
            guess_service(9999, Some("nginx/1.2")).as_deref(),
            Some("http")
        );
        assert_eq!(guess_service(9999, None), None);
    }
}
