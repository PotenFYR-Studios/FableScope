//! Shared, scope-aware HTTP client policy for FableScope modules.
//!
//! This crate centralizes timeout, concurrency, rate-limit, retry/backoff and
//! evidence capture that recon/browser integrations should share. It performs
//! ordinary HTTP requests only; it never bypasses scope or authorization.

use fs_core::{FsError, ScopePolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;

pub type Result<T> = std::result::Result<T, HttpError>;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("scope violation: {0}")]
    Scope(#[from] FsError),
    #[error("egress disabled: {0}")]
    EgressDisabled(String),
    #[error("client build failed: {0}")]
    Client(String),
    #[error("request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("header error: {0}")]
    Header(String),
    #[error("rate limited after {0} attempts")]
    RetriesExhausted(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpPolicy {
    pub user_agent: String,
    pub timeout_ms: u64,
    pub connect_timeout_ms: u64,
    pub concurrency: usize,
    pub requests_per_second: u32,
    pub jitter_ms: u64,
    pub max_retries: u32,
    pub retry_base_ms: u64,
    pub retry_cap_ms: u64,
    pub retry_statuses: Vec<u16>,
    pub allow_redirects: bool,
    pub verify_tls: bool,
    pub proxy_url: Option<String>,
    pub egress_allowed: bool,
    pub extra_headers: BTreeMap<String, String>,
}

impl Default for HttpPolicy {
    fn default() -> Self {
        Self {
            user_agent: format!("FableScope/{}", env!("CARGO_PKG_VERSION")),
            timeout_ms: 10_000,
            connect_timeout_ms: 5_000,
            concurrency: 8,
            requests_per_second: 5,
            jitter_ms: 25,
            max_retries: 1,
            retry_base_ms: 250,
            retry_cap_ms: 5_000,
            retry_statuses: vec![429, 500, 502, 503, 504],
            allow_redirects: true,
            verify_tls: true,
            proxy_url: None,
            egress_allowed: true,
            extra_headers: BTreeMap::new(),
        }
    }
}

impl HttpPolicy {
    /// Conservative offline/no-egress profile: only loopback targets are allowed.
    pub fn local_only() -> Self {
        Self {
            egress_allowed: false,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.timeout_ms == 0 || self.connect_timeout_ms == 0 {
            return Err(HttpError::Invalid("timeouts must be > 0".into()));
        }
        if self.concurrency == 0 {
            return Err(HttpError::Invalid("concurrency must be > 0".into()));
        }
        if self.retry_cap_ms < self.retry_base_ms {
            return Err(HttpError::Invalid(
                "retry_cap_ms must be >= retry_base_ms".into(),
            ));
        }
        Ok(())
    }

    pub fn assert_target(&self, url: &str, scope: Option<&ScopePolicy>) -> Result<()> {
        let lower = url.trim().to_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(HttpError::Invalid(
                "only http:// and https:// URLs are supported".into(),
            ));
        }
        if let Some(scope) = scope {
            scope.assert_allowed(url)?;
        }
        if !self.egress_allowed && !is_loopback_url(url) {
            return Err(HttpError::EgressDisabled(url.to_string()));
        }
        Ok(())
    }
}

fn is_loopback_url(url: &str) -> bool {
    let lower = url.to_lowercase();
    ["127.0.0.1", "localhost", "[::1]", "0.0.0.0"]
        .iter()
        .any(|host| lower.contains(&format!("://{host}")) || lower.contains(&format!("://{host}:")))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpRequestSpec {
    pub method: HttpMethod,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub scope: Option<ScopePolicy>,
    pub project_id: Option<String>,
    pub correlation_id: Option<String>,
}

impl HttpRequestSpec {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: BTreeMap::new(),
            body: None,
            scope: None,
            project_id: None,
            correlation_id: None,
        }
    }

    pub fn with_scope(mut self, scope: ScopePolicy) -> Self {
        self.scope = Some(scope);
        self
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HttpResponse {
    pub request_id: uuid::Uuid,
    pub status: u16,
    pub final_url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub body_sha256: String,
    pub duration_ms: u64,
    pub attempts: usize,
    pub project_id: Option<String>,
    pub correlation_id: Option<String>,
}

impl HttpResponse {
    /// Serializes a response as a redacted evidence reference.
    pub fn evidence(&self) -> serde_json::Value {
        serde_json::json!({
            "id": uuid::Uuid::new_v4(),
            "kind": "http_response",
            "path": null,
            "hash": self.body_sha256,
            "caption": format!("HTTP {} {}", self.status, self.final_url),
            "created_at": chrono::Utc::now().to_rfc3339(),
            "metadata": {
                "request_id": self.request_id,
                "status": self.status,
                "final_url": self.final_url,
                "duration_ms": self.duration_ms,
                "attempts": self.attempts,
                "project_id": self.project_id,
                "correlation_id": self.correlation_id,
                "headers": redact_headers(&self.headers),
            }
        })
    }
}

/// Replaces credential-bearing values before logging, export or AI context packing.
pub fn redact_headers(headers: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    headers
        .iter()
        .map(|(key, value)| {
            let lower = key.to_lowercase();
            let sensitive = [
                "authorization",
                "proxy-authorization",
                "cookie",
                "set-cookie",
                "token",
                "api-key",
                "apikey",
            ]
            .iter()
            .any(|needle| lower.contains(needle));
            (
                lower,
                if sensitive {
                    "[REDACTED]".into()
                } else {
                    value.clone()
                },
            )
        })
        .collect()
}

pub fn redact_json(value: &mut serde_json::Value) {
    fs_config::redact_value(value);
}

/// Exponential backoff with deterministic jitter, suitable for reproducible tests.
pub fn retry_delay_ms(attempt: u32, base_ms: u64, cap_ms: u64, jitter_ms: u64, seed: u64) -> u64 {
    if attempt == 0 {
        return 0;
    }
    let shift = (attempt - 1).min(20);
    let exponential = base_ms.saturating_mul(1u64 << shift).min(cap_ms);
    let jitter = if jitter_ms == 0 {
        0
    } else {
        (seed.wrapping_add((attempt as u64).wrapping_mul(6364136223846793005)) >> 33)
            % (jitter_ms + 1)
    };
    exponential.saturating_add(jitter).min(cap_ms)
}

#[derive(Debug)]
struct RateState {
    next_at: Instant,
}

#[derive(Debug)]
pub struct RateLimiter {
    rps: u32,
    jitter_ms: u64,
    state: Mutex<RateState>,
}

impl RateLimiter {
    pub fn new(rps: u32, jitter_ms: u64) -> Self {
        Self {
            rps,
            jitter_ms,
            state: Mutex::new(RateState {
                next_at: Instant::now(),
            }),
        }
    }

    pub async fn acquire(&self) {
        if self.rps == 0 {
            return;
        }
        let interval = Duration::from_nanos(1_000_000_000 / self.rps as u64);
        let wait = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let target = state.next_at.max(now);
            let jitter = if self.jitter_ms == 0 {
                Duration::ZERO
            } else {
                Duration::from_millis((target.elapsed().as_millis() as u64) % (self.jitter_ms + 1))
            };
            state.next_at = target + interval + jitter;
            target.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpClient {
    policy: HttpPolicy,
    limiter: std::sync::Arc<RateLimiter>,
    semaphore: std::sync::Arc<Semaphore>,
    inner: reqwest::Client,
    seed: u64,
}

impl HttpClient {
    pub fn new(policy: HttpPolicy) -> Result<Self> {
        policy.validate()?;
        let mut builder = reqwest::Client::builder()
            .user_agent(&policy.user_agent)
            .timeout(Duration::from_millis(policy.timeout_ms))
            .connect_timeout(Duration::from_millis(policy.connect_timeout_ms))
            .redirect(if policy.allow_redirects {
                reqwest::redirect::Policy::limited(10)
            } else {
                reqwest::redirect::Policy::none()
            })
            .danger_accept_invalid_certs(!policy.verify_tls);
        if let Some(proxy) = &policy.proxy_url {
            builder = builder
                .proxy(reqwest::Proxy::all(proxy).map_err(|e| HttpError::Client(e.to_string()))?);
        }
        let inner = builder
            .build()
            .map_err(|e| HttpError::Client(e.to_string()))?;
        Ok(Self {
            limiter: std::sync::Arc::new(RateLimiter::new(
                policy.requests_per_second,
                policy.jitter_ms,
            )),
            semaphore: std::sync::Arc::new(Semaphore::new(policy.concurrency)),
            policy,
            inner,
            seed: 0x465f_4854_5450,
        })
    }

    pub fn policy(&self) -> &HttpPolicy {
        &self.policy
    }

    pub async fn get(
        &self,
        url: impl Into<String>,
        scope: Option<ScopePolicy>,
    ) -> Result<HttpResponse> {
        self.request(HttpRequestSpec::get(url).with_scope(scope.unwrap_or_default()))
            .await
    }

    pub async fn request(&self, spec: HttpRequestSpec) -> Result<HttpResponse> {
        self.policy.assert_target(&spec.url, spec.scope.as_ref())?;
        let request_id = uuid::Uuid::new_v4();
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| HttpError::Client(e.to_string()))?;
        let mut attempts = 0usize;
        loop {
            attempts += 1;
            self.limiter.acquire().await;
            let attempt_result = self.send_once(&spec, request_id, attempts).await;
            match attempt_result {
                Ok(response) => return Ok(response),
                Err(err) if attempts as u32 <= self.policy.max_retries && should_retry(&err) => {
                    let delay = retry_delay_ms(
                        attempts as u32,
                        self.policy.retry_base_ms,
                        self.policy.retry_cap_ms,
                        self.policy.jitter_ms,
                        self.seed,
                    );
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn send_once(
        &self,
        spec: &HttpRequestSpec,
        request_id: uuid::Uuid,
        attempts: usize,
    ) -> Result<HttpResponse> {
        let started = Instant::now();
        let method = reqwest::Method::from_bytes(spec.method.as_str().as_bytes())
            .map_err(|e| HttpError::Invalid(e.to_string()))?;
        let mut builder = self.inner.request(method, &spec.url);
        for (key, value) in self.policy.extra_headers.iter().chain(spec.headers.iter()) {
            let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
                .map_err(|e| HttpError::Header(e.to_string()))?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|e| HttpError::Header(e.to_string()))?;
            builder = builder.header(name, header_value);
        }
        if let Some(body) = &spec.body {
            builder = builder.body(body.clone());
        }
        let response = builder.send().await?;
        let status = response.status().as_u16();
        let final_url = response.url().to_string();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|v| (name.to_string(), v.to_string()))
            })
            .collect::<BTreeMap<_, _>>();
        let body = response.text().await?;
        let mut hasher = Sha256::new();
        hasher.update(body.as_bytes());
        let body_sha256 = hex::encode(hasher.finalize());
        if self.policy.retry_statuses.contains(&status) {
            return Err(HttpError::RetriesExhausted(attempts));
        }
        Ok(HttpResponse {
            request_id,
            status,
            final_url,
            headers: redact_headers(&headers),
            body,
            body_sha256,
            duration_ms: started_at_millis(started),
            attempts,
            project_id: spec.project_id.clone(),
            correlation_id: spec.correlation_id.clone(),
        })
    }
}

fn started_at_millis(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn should_retry(err: &HttpError) -> bool {
    matches!(err, HttpError::Request(_) | HttpError::RetriesExhausted(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validates_and_local_only_blocks_remote() {
        assert!(HttpPolicy::default().validate().is_ok());
        let mut invalid = HttpPolicy::default();
        invalid.concurrency = 0;
        assert!(matches!(invalid.validate(), Err(HttpError::Invalid(_))));
        let local = HttpPolicy::local_only();
        assert!(local.assert_target("http://127.0.0.1:8080/x", None).is_ok());
        assert!(matches!(
            local.assert_target("https://example.com", None),
            Err(HttpError::EgressDisabled(_))
        ));
    }

    #[test]
    fn scope_is_checked_before_egress() {
        let policy = HttpPolicy::default();
        let scope = ScopePolicy {
            allow: vec!["example.com".into()],
            deny: vec!["admin.example.com".into()],
        };
        assert!(
            policy
                .assert_target("https://api.example.com/x", Some(&scope))
                .is_ok()
        );
        assert!(matches!(
            policy.assert_target("https://evil.test", Some(&scope)),
            Err(HttpError::Scope(_))
        ));
        assert!(matches!(
            policy.assert_target("ftp://example.com", Some(&scope)),
            Err(HttpError::Invalid(_))
        ));
    }

    #[test]
    fn sensitive_headers_are_redacted() {
        let headers = BTreeMap::from([
            ("Authorization".to_string(), "Bearer secret".to_string()),
            ("X-Request-ID".to_string(), "abc".to_string()),
            ("Cookie".to_string(), "session=1".to_string()),
        ]);
        let redacted = redact_headers(&headers);
        assert_eq!(redacted["authorization"], "[REDACTED]");
        assert_eq!(redacted["cookie"], "[REDACTED]");
        assert_eq!(redacted["x-request-id"], "abc");
        assert_eq!(headers["Authorization"], "Bearer secret");
    }

    #[test]
    fn redact_json_removes_secret_values() {
        let mut value = serde_json::json!({"token":"abc","nested":{"api_key":"def"},"safe":1});
        redact_json(&mut value);
        assert_eq!(value["token"], "[REDACTED]");
        assert_eq!(value["nested"]["api_key"], "[REDACTED]");
        assert_eq!(value["safe"], 1);
    }

    #[test]
    fn retry_delay_is_exponential_capped_and_deterministic() {
        assert_eq!(retry_delay_ms(0, 100, 1000, 10, 7), 0);
        assert!(retry_delay_ms(1, 100, 1000, 10, 7) >= 100);
        assert!(retry_delay_ms(2, 100, 1000, 10, 7) >= 200);
        assert!(retry_delay_ms(20, 100, 1000, 10, 7) <= 1000);
        assert_eq!(
            retry_delay_ms(1, 100, 1000, 0, 7),
            retry_delay_ms(1, 100, 1000, 0, 7)
        );
    }

    #[test]
    fn client_builder_accepts_proxy_and_rejects_bad_proxy() {
        let mut policy = HttpPolicy::default();
        policy.proxy_url = Some("http://127.0.0.1:8080".into());
        assert!(HttpClient::new(policy).is_ok());
        let mut policy = HttpPolicy::default();
        policy.proxy_url = Some("not a url".into());
        assert!(matches!(HttpClient::new(policy), Err(HttpError::Client(_))));
    }

    #[test]
    fn request_spec_builder_keeps_scope_and_headers() {
        let spec = HttpRequestSpec::get("https://example.com")
            .with_scope(ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec![],
            })
            .with_header("X-Test", "1");
        assert_eq!(spec.method, HttpMethod::Get);
        assert_eq!(spec.headers["X-Test"], "1");
        assert!(spec.scope.is_some());
    }

    #[tokio::test]
    async fn rate_limiter_allows_unlimited_when_rps_zero() {
        let limiter = RateLimiter::new(0, 0);
        let started = Instant::now();
        limiter.acquire().await;
        limiter.acquire().await;
        assert!(started.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn response_evidence_is_redacted_and_hashed() {
        let response = HttpResponse {
            request_id: uuid::Uuid::new_v4(),
            status: 200,
            final_url: "https://example.com".into(),
            headers: BTreeMap::from([("Set-Cookie".into(), "secret".into())]),
            body: "hello".into(),
            body_sha256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".into(),
            duration_ms: 12,
            attempts: 1,
            project_id: None,
            correlation_id: None,
        };
        let evidence = response.evidence();
        assert_eq!(evidence["hash"], response.body_sha256);
        assert_eq!(evidence["metadata"]["headers"]["set-cookie"], "[REDACTED]");
    }

    #[test]
    fn http_method_serializes_uppercase() {
        assert_eq!(serde_json::to_string(&HttpMethod::Get).unwrap(), "\"GET\"");
        let parsed: HttpMethod = serde_json::from_str("\"POST\"").unwrap();
        assert_eq!(parsed, HttpMethod::Post);
    }
}
