use crate::error::{IntegrationError, Result};
use crate::redaction::Redaction;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    FindingCreated,
    FindingUpdated,
    JobCompleted,
    ChecklistUpdated,
    UpdateApplied,
    Custom(String),
}

impl WebhookEvent {
    pub fn as_str(&self) -> String {
        match self {
            Self::Custom(name) => name.clone(),
            Self::FindingCreated => "finding_created".into(),
            Self::FindingUpdated => "finding_updated".into(),
            Self::JobCompleted => "job_completed".into(),
            Self::ChecklistUpdated => "checklist_updated".into(),
            Self::UpdateApplied => "update_applied".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff_ms: u64,
    pub multiplier: f64,
    pub max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff_ms: 250,
            multiplier: 2.0,
            max_backoff_ms: 30_000,
        }
    }
}

impl RetryPolicy {
    /// Backoff for the *next* attempt; attempt 1 has no delay.
    pub fn backoff_ms(&self, attempt: u32) -> u64 {
        if attempt == 0 {
            return 0;
        }
        let exponent = (attempt - 1) as f64;
        let value = (self.initial_backoff_ms as f64) * self.multiplier.powf(exponent);
        (value as u64).min(self.max_backoff_ms)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Pending,
    Signed,
    Sending,
    Delivered,
    Failed,
    DeadLettered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub signature: String,
}

impl SignedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub id: Uuid,
    pub target_id: String,
    pub event: WebhookEvent,
    pub state: DeliveryState,
    pub attempts: u32,
    pub created_at: DateTime<Utc>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub response_code: Option<u16>,
    pub error: Option<String>,
    pub signature: String,
    pub payload_hash: String,
    pub dry_run: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DeliveryOutcome {
    Success(u16),
    Failure { status: Option<u16>, error: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookTarget {
    pub id: String,
    pub url: String,
    pub secret: String,
    pub events: Vec<WebhookEvent>,
    pub enabled: bool,
    pub redaction: Redaction,
    pub retry: RetryPolicy,
}

impl WebhookTarget {
    pub fn new(id: impl Into<String>, url: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            url: url.into(),
            secret: secret.into(),
            events: Vec::new(),
            enabled: true,
            redaction: Redaction::default(),
            retry: RetryPolicy::default(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(IntegrationError::Invalid(
                "webhook id cannot be empty".into(),
            ));
        }
        if !(self.url.starts_with("https://") || self.url.starts_with("http://")) {
            return Err(IntegrationError::Invalid(
                "webhook URL must be http(s)".into(),
            ));
        }
        if self.secret.trim().is_empty() {
            return Err(IntegrationError::Invalid(
                "webhook secret cannot be empty".into(),
            ));
        }
        Ok(())
    }

    pub fn accepts(&self, event: &WebhookEvent) -> bool {
        self.enabled && (self.events.is_empty() || self.events.contains(event))
    }

    /// Builds the signed JSON body. This never performs network I/O.
    pub fn build_request(&self, event: &WebhookEvent, payload: Value) -> Result<SignedRequest> {
        self.validate()?;
        let wrapper = serde_json::json!({
            "id": Uuid::new_v4(),
            "at": Utc::now().to_rfc3339(),
            "event": event.as_str(),
            "target": self.id,
            "data": self.redaction.redact_value(&payload),
        });
        let body = serde_json::to_string(&wrapper)?;
        let signature = sign_payload(&self.secret, &body);
        Ok(SignedRequest {
            url: self.url.clone(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-fablescope-signature".into(), signature.clone()),
                ("x-fablescope-event".into(), event.as_str()),
            ],
            body,
            signature,
        })
    }

    /// Creates a delivery record. Dry-run records are marked `Signed` and are
    /// intended for previews/tests; no transport is ever invoked here.
    pub fn dispatch(
        &self,
        event: &WebhookEvent,
        payload: Value,
        dry_run: bool,
    ) -> Result<DeliveryRecord> {
        let request = self.build_request(event, payload)?;
        Ok(DeliveryRecord {
            id: Uuid::new_v4(),
            target_id: self.id.clone(),
            event: event.clone(),
            state: if dry_run {
                DeliveryState::Signed
            } else {
                DeliveryState::Pending
            },
            attempts: 0,
            created_at: Utc::now(),
            last_attempt_at: None,
            next_attempt_at: None,
            response_code: None,
            error: None,
            signature: request.signature,
            payload_hash: hex::encode(Sha256::digest(request.body.as_bytes())),
            dry_run,
            note: if dry_run {
                Some("dry-run: no network request sent".into())
            } else {
                None
            },
        })
    }

    /// Advances the delivery state machine for an externally performed send.
    pub fn advance(&self, record: &mut DeliveryRecord, outcome: DeliveryOutcome) -> Result<()> {
        if record.target_id != self.id {
            return Err(IntegrationError::Invalid(
                "delivery belongs to another target".into(),
            ));
        }
        let now = Utc::now();
        record.attempts += 1;
        record.last_attempt_at = Some(now);
        match outcome {
            DeliveryOutcome::Success(status) if (200..300).contains(&status) => {
                record.state = DeliveryState::Delivered;
                record.response_code = Some(status);
                record.error = None;
                record.next_attempt_at = None;
            }
            DeliveryOutcome::Success(status) => {
                record.response_code = Some(status);
                record.error = Some(format!("unexpected status {status}"));
                self.mark_failure(record, now)?;
            }
            DeliveryOutcome::Failure { status, error } => {
                record.response_code = status;
                record.error = Some(error);
                self.mark_failure(record, now)?;
            }
        }
        Ok(())
    }

    fn mark_failure(&self, record: &mut DeliveryRecord, now: DateTime<Utc>) -> Result<()> {
        if record.attempts >= self.retry.max_attempts {
            record.state = DeliveryState::DeadLettered;
            record.next_attempt_at = None;
        } else {
            record.state = DeliveryState::Failed;
            let delay = self.retry.backoff_ms(record.attempts) as i64;
            record.next_attempt_at = Some(now + Duration::milliseconds(delay));
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone)]
pub struct WebhookDispatcher {
    pub targets: Vec<WebhookTarget>,
}

impl WebhookDispatcher {
    pub fn add(&mut self, target: WebhookTarget) {
        self.targets.push(target);
    }

    pub fn dispatch_all(
        &self,
        event: &WebhookEvent,
        payload: Value,
        dry_run: bool,
    ) -> Result<Vec<DeliveryRecord>> {
        self.targets
            .iter()
            .filter(|target| target.accepts(event))
            .map(|target| target.dispatch(event, payload.clone(), dry_run))
            .collect()
    }
}

/// HMAC-SHA256 implemented with `sha2` so no `hmac` dependency is required.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK + message.len());
    let mut outer = Vec::with_capacity(BLOCK + 32);
    for byte in key_block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let inner_hash = Sha256::digest(&inner);
    outer.extend_from_slice(&inner_hash);
    let result = Sha256::digest(&outer);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&result);
    bytes
}

pub fn sign_payload(secret: &str, body: &str) -> String {
    format!(
        "sha256={}",
        hex::encode(hmac_sha256(secret.as_bytes(), body.as_bytes()))
    )
}
