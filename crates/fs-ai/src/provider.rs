//! Provider abstraction, routing, budgets, egress enforcement and adapters.
//!
//! The only network-capable adapter is [`HttpProvider`]. It refuses to send
//! anything unless the provider is enabled *and* [`EgressPolicy`] explicitly
//! permits that endpoint. All other providers are deterministic and offline.

use crate::agents::{PromptTemplate, Scope};
use crate::audit::{AiAuditLog, AiAuditRecord, AuditInput, AuditOutcome};
use crate::redaction::{RedactionPolicy, RedactionReport};
use crate::schema::{JsonSchemaSpec, validate_against};
use crate::{AiError, AiProvider, AiRequest, AiResponse, DisabledProvider, Result};
use async_trait::async_trait;
use fs_config::{AiProviderKind as ConfigProviderKind, AiProviderProfile, WorkspaceConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Provider families supported by the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenCode,
    OpenCodeGo,
    ZaiStandard,
    ZaiCoding,
    OpenAiCompatible,
    Anthropic,
    Gemini,
    AzureOpenAi,
    OpenRouter,
    Ollama,
    LocalOpenAiCompatible,
}

impl ProviderKind {
    /// Map the persisted config enum onto the runtime provider enum.
    pub fn from_config(kind: ConfigProviderKind) -> Self {
        match kind {
            ConfigProviderKind::OpenCode => Self::OpenCode,
            ConfigProviderKind::OpenCodeGo => Self::OpenCodeGo,
            ConfigProviderKind::Zai => Self::ZaiStandard,
            ConfigProviderKind::ZaiCoding => Self::ZaiCoding,
            ConfigProviderKind::OpenAiCompatible => Self::OpenAiCompatible,
            ConfigProviderKind::Anthropic => Self::Anthropic,
            ConfigProviderKind::Gemini => Self::Gemini,
            ConfigProviderKind::AzureOpenAi => Self::AzureOpenAi,
            ConfigProviderKind::OpenRouter => Self::OpenRouter,
            ConfigProviderKind::Ollama => Self::Ollama,
            ConfigProviderKind::LocalCompatible => Self::LocalOpenAiCompatible,
        }
    }

    /// Local families never require internet egress.
    pub fn is_local(self) -> bool {
        matches!(self, Self::Ollama | Self::LocalOpenAiCompatible)
    }

    /// Remote families must pass [`EgressPolicy::permits`] before sending.
    pub fn is_remote(self) -> bool {
        !self.is_local()
    }

    /// Deterministic endpoint mapping for each provider family.
    pub fn endpoint_for(self, base: &str, model: &str, api_version: &str) -> String {
        let base = base.trim_end_matches('/');
        match self {
            Self::Anthropic => format!("{base}/v1/messages"),
            Self::Gemini => format!("{base}/v1beta/models/{model}:generateContent"),
            Self::AzureOpenAi => format!(
                "{base}/openai/deployments/{model}/chat/completions?api-version={}",
                percent_encode(api_version)
            ),
            Self::OpenRouter => format!("{base}/api/v1/chat/completions"),
            Self::Ollama => format!("{base}/api/chat"),
            Self::OpenCode
            | Self::OpenCodeGo
            | Self::ZaiStandard
            | Self::ZaiCoding
            | Self::OpenAiCompatible
            | Self::LocalOpenAiCompatible => {
                if base.ends_with("/chat/completions") {
                    base.to_string()
                } else if base.ends_with("/v1") {
                    format!("{base}/chat/completions")
                } else {
                    format!("{base}/v1/chat/completions")
                }
            }
        }
    }

    /// Default model hint used when no model is configured.
    pub fn default_model(self) -> &'static str {
        match self {
            Self::Anthropic => "claude-3-5-sonnet",
            Self::Gemini => "gemini-1.5-pro",
            Self::Ollama => "llama3.1",
            Self::OpenRouter => "openai/gpt-4o-mini",
            _ => "gpt-4o-mini",
        }
    }
}

fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Declarative provider configuration (no raw secrets are stored here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub kind: ProviderKind,
    pub name: String,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub enabled: bool,
    pub local_only: bool,
    /// Environment variable name holding the credential, never the credential itself.
    pub api_key_env: Option<String>,
    /// Azure deployment API version.
    pub api_version: Option<String>,
    /// Static, non-secret extra headers.
    pub headers: BTreeMap<String, String>,
}

impl ProviderConfig {
    pub fn from_profile(profile: &AiProviderProfile) -> Self {
        Self {
            id: profile.id.clone(),
            kind: ProviderKind::from_config(profile.kind.clone()),
            name: profile.name.clone(),
            endpoint: profile.endpoint.clone(),
            model: profile.model.clone(),
            enabled: profile.enabled,
            local_only: profile.local_only,
            api_key_env: None,
            api_version: None,
            headers: BTreeMap::new(),
        }
    }

    pub fn with_api_key_env(mut self, env_name: impl Into<String>) -> Self {
        self.api_key_env = Some(env_name.into());
        self
    }

    pub fn with_api_version(mut self, version: impl Into<String>) -> Self {
        self.api_version = Some(version.into());
        self
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn model(&self) -> String {
        self.model
            .clone()
            .unwrap_or_else(|| self.kind.default_model().into())
    }

    pub fn endpoint(&self) -> String {
        self.endpoint.clone().unwrap_or_else(|| match self.kind {
            ProviderKind::Ollama => "http://127.0.0.1:11434".into(),
            ProviderKind::LocalOpenAiCompatible => "http://127.0.0.1:1234/v1".into(),
            _ => String::new(),
        })
    }
}

/// Fail-closed policy controlling whether any HTTP request may leave the app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    pub local_only: bool,
    pub egress_allowed: bool,
    /// Explicit host allow-list; an empty list denies all remote endpoints.
    pub allowed_hosts: Vec<String>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::offline()
    }
}

impl EgressPolicy {
    pub fn offline() -> Self {
        Self {
            local_only: true,
            egress_allowed: false,
            allowed_hosts: Vec::new(),
        }
    }

    /// Opt-in policy for the named hosts. Loopback hosts can be included too.
    pub fn allow_hosts(hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            local_only: false,
            egress_allowed: true,
            allowed_hosts: hosts.into_iter().map(Into::into).collect(),
        }
    }

    /// Derive policy from workspace config (`custom.ai` overrides, if present).
    pub fn from_config(cfg: &WorkspaceConfig) -> Self {
        let ai = cfg.custom.get("ai");
        let bool_field = |name: &str, fallback: bool| {
            ai.and_then(|v| v.get(name))
                .and_then(Value::as_bool)
                .unwrap_or(fallback)
        };
        let default_local_only = cfg.ai_providers.iter().all(|p| p.local_only);
        let hosts = ai
            .and_then(|v| v.get("allowed_hosts"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let local_only = bool_field("local_only", default_local_only);
        Self {
            local_only,
            egress_allowed: bool_field("egress_allowed", false) && !local_only,
            allowed_hosts: hosts,
        }
    }

    /// Hard gate used by HTTP adapters before any request is constructed/sent.
    pub fn permits(&self, config: &ProviderConfig) -> Result<()> {
        if !config.enabled {
            return Err(AiError::Disabled);
        }
        if self.local_only || config.local_only {
            return Err(AiError::EgressDenied("local_only mode".into()));
        }
        if !self.egress_allowed {
            return Err(AiError::EgressDenied("egress not allowed".into()));
        }
        if !self.host_allowed(&config.endpoint()) {
            return Err(AiError::EgressDenied(format!(
                "endpoint host '{}' is not allow-listed",
                host_from_endpoint(&config.endpoint()).unwrap_or_default()
            )));
        }
        Ok(())
    }

    fn host_allowed(&self, endpoint: &str) -> bool {
        let Some(host) = host_from_endpoint(endpoint) else {
            return false;
        };
        self.allowed_hosts.iter().any(|allowed| {
            let allowed = allowed.trim().to_ascii_lowercase();
            if let Some(suffix) = allowed.strip_prefix("*.") {
                host.ends_with(suffix) && host.len() > suffix.len()
            } else {
                host == allowed
            }
        })
    }
}

fn host_from_endpoint(endpoint: &str) -> Option<String> {
    let after_scheme = endpoint
        .split_once("://")
        .map_or(endpoint, |(_, rest)| rest);
    let authority = after_scheme
        .split(|c| matches!(c, '/' | '?' | '#'))
        .next()
        .unwrap_or_default();
    let authority = authority.rsplit('@').next().unwrap_or_default();
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or_default()
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Token/cost limits for a route. Estimates are deterministic (chars / 4).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    pub max_input_tokens: u32,
    pub max_output_tokens: u32,
    pub max_cost_usd: f64,
    pub usd_per_1k_input: f64,
    pub usd_per_1k_output: f64,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_input_tokens: 32_000,
            max_output_tokens: 4_000,
            max_cost_usd: 1.0,
            usd_per_1k_input: 0.0,
            usd_per_1k_output: 0.0,
        }
    }
}

impl Budget {
    pub fn estimate(&self, input_tokens: u32, output_tokens: u32) -> CostEstimate {
        CostEstimate {
            input_tokens,
            output_tokens,
            cost_usd: (input_tokens as f64 / 1000.0) * self.usd_per_1k_input
                + (output_tokens as f64 / 1000.0) * self.usd_per_1k_output,
        }
    }

    pub fn check(&self, input_tokens: u32, output_tokens: u32) -> Result<CostEstimate> {
        if input_tokens > self.max_input_tokens {
            return Err(AiError::BudgetExceeded(format!(
                "input tokens {input_tokens} > {}",
                self.max_input_tokens
            )));
        }
        if output_tokens > self.max_output_tokens {
            return Err(AiError::BudgetExceeded(format!(
                "output tokens {output_tokens} > {}",
                self.max_output_tokens
            )));
        }
        let estimate = self.estimate(input_tokens, output_tokens);
        if estimate.cost_usd > self.max_cost_usd {
            return Err(AiError::BudgetExceeded(format!(
                "estimated cost {:.6} > {}",
                estimate.cost_usd, self.max_cost_usd
            )));
        }
        Ok(estimate)
    }
}

/// Deterministic token/cost estimate stored in the audit record.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostEstimate {
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub cost_usd: f64,
}

/// Approximate token count without a tokenizer: four UTF-8 bytes per token.
pub fn estimate_tokens(text: &str) -> u32 {
    text.len()
        .saturating_add(3)
        .div_ceil(4)
        .min(u32::MAX as usize) as u32
}

/// A route rule: when a scope/feature/agent matches, use this primary provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub scope: Scope,
    pub feature: Option<String>,
    pub agent: Option<String>,
    pub primary: String,
    pub fallbacks: Vec<String>,
    pub model: Option<String>,
}

impl RouteRule {
    fn specificity(&self) -> u8 {
        let scope = match &self.scope {
            Scope::Project { .. } => 1,
            Scope::Module { .. } => 2,
            Scope::Feature { .. } => 3,
        };
        scope + u8::from(self.feature.is_some()) + u8::from(self.agent.is_some())
    }

    fn matches(&self, scope: &Scope, feature: Option<&str>, agent: &str) -> bool {
        if !self.scope.matches(scope) {
            return false;
        }
        if self
            .feature
            .as_deref()
            .is_some_and(|want| Some(want) != feature)
        {
            return false;
        }
        self.agent.as_deref().is_none_or(|want| want == agent)
    }
}

/// Resolved provider chain for one completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub primary: String,
    pub fallbacks: Vec<String>,
    pub model: Option<String>,
}

impl Route {
    /// Provider ids in attempt order, with duplicates removed.
    pub fn chain(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.fallbacks.len() + 1);
        for id in std::iter::once(&self.primary).chain(self.fallbacks.iter()) {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }

    fn from_rule(rule: &RouteRule) -> Self {
        Self {
            primary: rule.primary.clone(),
            fallbacks: rule.fallbacks.clone(),
            model: rule.model.clone(),
        }
    }
}

/// Routing, retry and budget settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingConfig {
    pub rules: Vec<RouteRule>,
    pub default_provider: Option<String>,
    pub default_fallbacks: Vec<String>,
    pub timeout_ms: u64,
    pub max_retries: u32,
    pub retry_backoff_ms: u64,
    pub budget: Budget,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_provider: None,
            default_fallbacks: Vec::new(),
            timeout_ms: 30_000,
            max_retries: 1,
            retry_backoff_ms: 0,
            budget: Budget::default(),
        }
    }
}

impl RoutingConfig {
    /// Most specific matching rule wins; otherwise use the configured default.
    pub fn resolve(&self, scope: &Scope, feature: Option<&str>, agent: &str) -> Option<Route> {
        let mut candidates: Vec<&RouteRule> = self
            .rules
            .iter()
            .filter(|r| r.matches(scope, feature, agent))
            .collect();
        candidates.sort_by_key(|r| std::cmp::Reverse(r.specificity()));
        candidates.first().map(|r| Route::from_rule(r)).or_else(|| {
            self.default_provider.as_ref().map(|id| Route {
                primary: id.clone(),
                fallbacks: self.default_fallbacks.clone(),
                model: None,
            })
        })
    }
}

/// Internal metadata attached to a completion (never user-supplied context).
#[derive(Debug, Clone)]
pub struct CompletionContext {
    pub scope: Scope,
    pub feature: Option<String>,
    pub schema: Option<JsonSchemaSpec>,
    pub template: Option<PromptTemplate>,
    pub timeout: Option<Duration>,
}

impl Default for CompletionContext {
    fn default() -> Self {
        Self {
            scope: Scope::project("default"),
            feature: None,
            schema: None,
            template: None,
            timeout: None,
        }
    }
}

/// Everything a caller needs after a completion: response, audit id, cost.
#[derive(Debug, Clone)]
pub struct CompletionOutcome {
    pub response: AiResponse,
    pub audit_id: String,
    pub redaction: RedactionReport,
    pub cost: CostEstimate,
}

/// A serializable, network-free HTTP request description used by tests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

/// Provider response shape independent of the transport implementation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderResponse {
    pub status: u16,
    pub body: String,
}

/// Injectable transport so HTTP adapter behavior can be tested offline.
#[async_trait]
pub trait HttpTransport: Send + Sync {
    async fn send(&self, request: &ProviderRequest, timeout: Duration) -> Result<ProviderResponse>;
}

/// The only real network transport in `fs-ai`.
pub struct ReqwestTransport {
    client: reqwest::Client,
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestTransport {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
        }
    }
}

#[async_trait]
impl HttpTransport for ReqwestTransport {
    async fn send(&self, request: &ProviderRequest, timeout: Duration) -> Result<ProviderResponse> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|e| AiError::Provider(format!("invalid method: {e}")))?;
        let mut builder = self
            .client
            .request(method, &request.url)
            .timeout(timeout)
            .header("content-type", "application/json");
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let body = serde_json::to_string(&request.body)
            .map_err(|e| AiError::Provider(format!("request serialization: {e}")))?;
        let response = builder
            .body(body)
            .send()
            .await
            .map_err(|e| AiError::Provider(format!("http transport: {e}")))?;
        let status = response.status().as_u16();
        let body = response
            .text()
            .await
            .map_err(|e| AiError::Provider(format!("response read: {e}")))?;
        Ok(ProviderResponse { status, body })
    }
}

/// OpenAI-compatible HTTP provider with deterministic request/response mapping.
pub struct HttpProvider {
    config: ProviderConfig,
    egress: EgressPolicy,
    transport: Arc<dyn HttpTransport>,
}

impl HttpProvider {
    pub fn new(config: ProviderConfig, egress: EgressPolicy) -> Self {
        Self::with_transport(config, egress, Arc::new(ReqwestTransport::new()))
    }

    pub fn with_transport(
        config: ProviderConfig,
        egress: EgressPolicy,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            config,
            egress,
            transport,
        }
    }

    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    /// Fully deterministic request construction (no I/O, no network).
    pub fn build_request(
        &self,
        req: &AiRequest,
        credential: Option<&str>,
    ) -> Result<ProviderRequest> {
        let model = internal_string(req, "_fs_model").unwrap_or_else(|| self.config.model());
        let max_tokens = internal_u64(req, "_fs_max_tokens").unwrap_or(1024);
        let system = internal_string(req, "_fs_system_prompt")
            .or_else(|| internal_string(req, "system_prompt"))
            .unwrap_or_default();
        let api_version = self
            .config
            .api_version
            .clone()
            .unwrap_or_else(|| "2024-02-15-preview".into());
        let url = self.config.endpoint_for(&model, &api_version);
        let body = match self.config.kind {
            ProviderKind::Anthropic => json!({
                "model": model,
                "max_tokens": max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": req.prompt}],
            }),
            ProviderKind::Gemini => json!({
                "contents": [{"role": "user", "parts": [{"text": req.prompt}]}],
                "generationConfig": {"maxOutputTokens": max_tokens},
            }),
            ProviderKind::Ollama => json!({
                "model": model,
                "stream": false,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": req.prompt},
                ],
            }),
            _ => json!({
                "model": model,
                "max_tokens": max_tokens,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": req.prompt},
                ],
            }),
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        match self.config.kind {
            ProviderKind::Anthropic => {
                push_header(&mut headers, "x-api-key", credential.unwrap_or_default());
                push_header(&mut headers, "anthropic-version", "2023-06-01");
            }
            ProviderKind::Gemini => {
                push_header(
                    &mut headers,
                    "x-goog-api-key",
                    credential.unwrap_or_default(),
                );
            }
            ProviderKind::AzureOpenAi => {
                push_header(&mut headers, "api-key", credential.unwrap_or_default());
            }
            ProviderKind::Ollama | ProviderKind::LocalOpenAiCompatible => {
                // Local endpoints do not require a credential by default.
            }
            _ => {
                push_header(
                    &mut headers,
                    "authorization",
                    &format!("Bearer {}", credential.unwrap_or_default()),
                );
                if self.config.kind == ProviderKind::OpenRouter {
                    push_header(&mut headers, "HTTP-Referer", "https://fablescope.local");
                    push_header(&mut headers, "X-Title", "FableScope");
                }
            }
        }
        for (name, value) in &self.config.headers {
            push_header(&mut headers, name, value);
        }
        Ok(ProviderRequest {
            method: "POST".into(),
            url,
            headers,
            body,
        })
    }

    /// Deterministic response parser shared by real and fake transports.
    pub fn parse_response(&self, status: u16, body: &str) -> Result<AiResponse> {
        let value: Value = serde_json::from_str(body)
            .map_err(|e| AiError::Provider(format!("invalid provider JSON: {e}")))?;
        if !(200..300).contains(&status) {
            let message = value
                .get("error")
                .and_then(|e| {
                    e.get("message")
                        .and_then(Value::as_str)
                        .or_else(|| e.as_str())
                })
                .unwrap_or("provider error");
            return Err(AiError::Provider(format!(
                "http {status}: {}",
                message.chars().take(200).collect::<String>()
            )));
        }
        let content = match self.config.kind {
            ProviderKind::Anthropic => value
                .get("content")
                .and_then(array_text)
                .unwrap_or_default(),
            ProviderKind::Gemini => value
                .get("candidates")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("content"))
                .and_then(|c| c.get("parts"))
                .and_then(array_text)
                .unwrap_or_default(),
            ProviderKind::Ollama => value
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(json_text)
                .unwrap_or_default(),
            _ => value
                .get("choices")
                .and_then(|c| c.get(0))
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(json_text)
                .unwrap_or_default(),
        };
        if content.trim().is_empty() {
            return Err(AiError::Provider("provider returned empty content".into()));
        }
        Ok(AiResponse {
            provider: self.config.name.clone(),
            model: self.config.model(),
            content,
            redacted: false,
        })
    }

    fn credential(&self) -> Option<String> {
        self.config
            .api_key_env
            .as_ref()
            .and_then(|name| std::env::var(name).ok())
            .filter(|v| !v.is_empty())
    }
}

#[async_trait]
impl AiProvider for HttpProvider {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> ProviderKind {
        self.config.kind
    }

    fn is_remote(&self) -> bool {
        true
    }

    async fn complete(&self, req: &AiRequest) -> Result<AiResponse> {
        // Defense in depth: the gate is checked again at the point of send.
        self.egress.permits(&self.config)?;
        if self.config.kind.is_remote() && self.credential().is_none() {
            return Err(AiError::Provider(format!(
                "missing credential in env var '{}'",
                self.config.api_key_env.as_deref().unwrap_or("<none>")
            )));
        }
        let timeout = internal_u64(req, "_fs_timeout_ms")
            .map(Duration::from_millis)
            .unwrap_or_else(|| Duration::from_secs(30));
        let request = self.build_request(req, self.credential().as_deref())?;
        let response = self.transport.send(&request, timeout).await?;
        self.parse_response(response.status, &response.body)
    }
}

impl ProviderConfig {
    fn endpoint_for(&self, model: &str, api_version: &str) -> String {
        self.kind.endpoint_for(&self.endpoint(), model, api_version)
    }
}

fn push_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value.to_string()));
}

fn internal_string(req: &AiRequest, key: &str) -> Option<String> {
    req.context
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn internal_u64(req: &AiRequest, key: &str) -> Option<u64> {
    req.context.get(key).and_then(Value::as_u64)
}

fn json_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let texts: Vec<String> = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str).map(str::to_string))
                .collect();
            (!texts.is_empty()).then(|| texts.join("\n"))
        }
        _ => None,
    }
}

fn array_text(value: &Value) -> Option<String> {
    value.as_array().and_then(|parts| {
        let texts: Vec<String> = parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str).map(str::to_string))
            .collect();
        (!texts.is_empty()).then(|| texts.join("\n"))
    })
}

/// Deterministic, entirely offline provider. Never constructs a request.
pub struct LocalProvider {
    config: ProviderConfig,
}

impl LocalProvider {
    pub fn new(config: ProviderConfig) -> Self {
        Self { config }
    }

    pub fn from_profile(profile: &AiProviderProfile) -> Self {
        Self::new(ProviderConfig::from_profile(profile))
    }

    pub fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn content(&self, req: &AiRequest) -> String {
        if let Some(schema) = internal_string(req, "_fs_schema") {
            return deterministic_json(&schema, req);
        }
        format!(
            "[deterministic:{:?}] agent={} prompt_summary={}",
            self.config.kind,
            req.agent,
            req.prompt.chars().take(120).collect::<String>()
        )
    }
}

fn deterministic_json(schema: &str, req: &AiRequest) -> String {
    let agent = req.agent.clone();
    let value = match schema {
        "filter_suggestion" => json!({
            "filter": {"advisory": true, "source": agent},
            "rationale": "deterministic advisory suggestion from the local provider",
            "confidence": 0.42,
            "evidence_refs": ["local:deterministic"],
            "advisory": true,
        }),
        "findings_summary" => json!({
            "summary": format!("Deterministic advisory summary for {agent}"),
            "key_points": ["review evidence before applying any action"],
            "confidence": 0.42,
            "evidence_refs": ["local:deterministic"],
            "advisory": true,
        }),
        "report_section_draft" => json!({
            "title": format!("Draft section for {agent}"),
            "body": "Deterministic advisory draft; verify all evidence before publication.",
            "confidence": 0.42,
            "evidence_refs": ["local:deterministic"],
            "advisory": true,
        }),
        "triage_label" => json!({
            "label": "needs-review",
            "reason": "deterministic advisory label; confirm with evidence",
            "confidence": 0.42,
            "evidence_refs": ["local:deterministic"],
            "advisory": true,
        }),
        _ => json!({
            "summary": "deterministic advisory output",
            "confidence": 0.0,
            "evidence_refs": [],
            "advisory": true,
        }),
    };
    value.to_string()
}

#[async_trait]
impl AiProvider for LocalProvider {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> ProviderKind {
        self.config.kind
    }

    fn is_remote(&self) -> bool {
        false
    }

    async fn complete(&self, req: &AiRequest) -> Result<AiResponse> {
        Ok(AiResponse {
            provider: self.config.name.clone(),
            model: internal_string(req, "_fs_model").unwrap_or_else(|| self.config.model()),
            content: self.content(req),
            redacted: true,
        })
    }
}

/// A provider that is known to be blocked by policy.
pub struct DeniedProvider {
    name: String,
    reason: String,
}

impl DeniedProvider {
    pub fn new(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl AiProvider for DeniedProvider {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_remote(&self) -> bool {
        true
    }

    async fn complete(&self, _req: &AiRequest) -> Result<AiResponse> {
        Err(AiError::EgressDenied(self.reason.clone()))
    }
}

/// Named providers available to the router.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Box<dyn AiProvider>>,
}

impl ProviderRegistry {
    /// Build providers from workspace config. Remote adapters are only created
    /// when egress is explicitly permitted; otherwise a denying adapter is used.
    pub fn from_config(cfg: &WorkspaceConfig, egress: &EgressPolicy) -> Self {
        let mut registry = Self::default();
        for profile in &cfg.ai_providers {
            let config = ProviderConfig::from_profile(profile);
            let id = config.id.clone();
            let provider: Box<dyn AiProvider> = if !config.enabled {
                Box::new(DisabledProvider)
            } else if config.kind.is_local() {
                Box::new(LocalProvider::new(config))
            } else {
                match egress.permits(&config) {
                    Ok(()) => Box::new(HttpProvider::new(config, egress.clone())),
                    Err(err) => Box::new(DeniedProvider::new(config.name.clone(), err.to_string())),
                }
            };
            registry.insert(id, provider);
        }
        registry
    }

    pub fn insert(&mut self, id: impl Into<String>, provider: Box<dyn AiProvider>) -> &mut Self {
        self.providers.insert(id.into(), provider);
        self
    }

    pub fn get(&self, id: &str) -> Option<&dyn AiProvider> {
        self.providers.get(id).map(|p| p.as_ref())
    }

    pub fn ids(&self) -> Vec<String> {
        self.providers.keys().cloned().collect()
    }
}

/// Scoped AI runtime: routing, redaction, retries, budgets and audit.
pub struct AiRuntime {
    registry: ProviderRegistry,
    routing: RoutingConfig,
    egress: EgressPolicy,
    redaction: RedactionPolicy,
    audit: AiAuditLog,
}

impl AiRuntime {
    /// Offline runtime: no HTTP provider can ever be constructed.
    pub fn local(cfg: &WorkspaceConfig) -> Self {
        Self::new(cfg, EgressPolicy::offline(), RoutingConfig::default())
    }

    pub fn new(cfg: &WorkspaceConfig, egress: EgressPolicy, routing: RoutingConfig) -> Self {
        let registry = ProviderRegistry::from_config(cfg, &egress);
        Self::with_registry(
            registry,
            routing,
            egress,
            RedactionPolicy::default(),
            AiAuditLog::default(),
        )
    }

    /// Fully injectable constructor used by offline tests.
    pub fn with_registry(
        registry: ProviderRegistry,
        routing: RoutingConfig,
        egress: EgressPolicy,
        redaction: RedactionPolicy,
        audit: AiAuditLog,
    ) -> Self {
        Self {
            registry,
            routing,
            egress,
            redaction,
            audit,
        }
    }

    pub fn audit_log(&self) -> &AiAuditLog {
        &self.audit
    }

    pub fn egress_policy(&self) -> &EgressPolicy {
        &self.egress
    }

    pub fn registry(&self) -> &ProviderRegistry {
        &self.registry
    }

    pub async fn complete(&self, req: &AiRequest) -> Result<AiResponse> {
        self.complete_with(req, &CompletionContext::default())
            .await
            .map(|outcome| outcome.response)
    }

    /// Complete a request with scope, validation and audit metadata.
    pub async fn complete_with(
        &self,
        req: &AiRequest,
        ctx: &CompletionContext,
    ) -> Result<CompletionOutcome> {
        let started = Instant::now();
        let route = self
            .routing
            .resolve(&ctx.scope, ctx.feature.as_deref(), &req.agent)
            .ok_or(AiError::NoProvider)?;
        let context_json = serde_json::to_string(&req.context).unwrap_or_default();
        let input_tokens =
            estimate_tokens(&req.prompt).saturating_add(estimate_tokens(&context_json));
        if let Err(err) = self.routing.budget.check(input_tokens, 0) {
            self.record(
                &route,
                req,
                ctx,
                "",
                0,
                AuditOutcome::BudgetExceeded,
                Some(&err.to_string()),
                0,
                started,
                &RedactionReport::default(),
            );
            return Err(err);
        }

        let red_prompt = self.redaction.redact_text(&req.prompt);
        let red_context = self.redaction.redact_json(&req.context);
        let mut report = red_prompt.report.clone();
        report.merge(&red_context.report);
        let mut context = red_context.value;
        if !context.is_object() {
            context = json!({});
        }
        let object = context.as_object_mut().expect("context is an object");
        object.insert(
            "_fs_max_tokens".into(),
            json!(self.routing.budget.max_output_tokens),
        );
        object.insert("_fs_timeout_ms".into(), json!(self.routing.timeout_ms));
        if let Some(model) = &route.model {
            object.insert("_fs_model".into(), json!(model));
        }
        if let Some(template) = &ctx.template {
            object.insert("_fs_prompt_template".into(), json!(template.id));
        }
        if let Some(schema) = &ctx.schema {
            object.insert("_fs_schema".into(), json!(schema.id));
        }
        let sanitized = AiRequest {
            agent: req.agent.clone(),
            prompt: red_prompt.value,
            context,
        };

        let mut last_error: Option<AiError> = None;
        let mut attempts = 0u32;
        for provider_id in route.chain() {
            let Some(provider) = self.registry.get(&provider_id) else {
                let err = AiError::NoProvider;
                self.record(
                    &route,
                    req,
                    ctx,
                    &provider_id,
                    0,
                    AuditOutcome::NoProvider,
                    Some(&err.to_string()),
                    attempts,
                    started,
                    &report,
                );
                last_error = Some(err);
                continue;
            };
            for attempt in 1..=self.routing.max_retries.saturating_add(1) {
                attempts += 1;
                match provider.complete(&sanitized).await {
                    Ok(mut response) => {
                        let output_tokens = estimate_tokens(&response.content);
                        match self.routing.budget.check(input_tokens, output_tokens) {
                            Ok(cost) => {
                                if let Some(schema) = &ctx.schema {
                                    if let Err(err) = validate_against(&response.content, schema) {
                                        self.record(
                                            &route,
                                            req,
                                            ctx,
                                            provider.name(),
                                            output_tokens,
                                            AuditOutcome::ValidationFailed,
                                            Some(&err.to_string()),
                                            attempts,
                                            started,
                                            &report,
                                        );
                                        last_error = Some(err);
                                        break;
                                    }
                                }
                                response.redacted = report.redacted();
                                let audit_id = self.record(
                                    &route,
                                    req,
                                    ctx,
                                    provider.name(),
                                    output_tokens,
                                    AuditOutcome::Success,
                                    None,
                                    attempts,
                                    started,
                                    &report,
                                );
                                return Ok(CompletionOutcome {
                                    response,
                                    audit_id,
                                    redaction: report,
                                    cost,
                                });
                            }
                            Err(err) => {
                                self.record(
                                    &route,
                                    req,
                                    ctx,
                                    provider.name(),
                                    output_tokens,
                                    AuditOutcome::BudgetExceeded,
                                    Some(&err.to_string()),
                                    attempts,
                                    started,
                                    &report,
                                );
                                return Err(err);
                            }
                        }
                    }
                    Err(err) => {
                        let outcome = classify_error(&err);
                        let retryable = matches!(err, AiError::Provider(_))
                            && attempt <= self.routing.max_retries;
                        self.record(
                            &route,
                            req,
                            ctx,
                            provider.name(),
                            0,
                            outcome,
                            Some(&err.to_string()),
                            attempts,
                            started,
                            &report,
                        );
                        last_error = Some(err);
                        if !retryable {
                            break;
                        }
                        if self.routing.retry_backoff_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(
                                self.routing.retry_backoff_ms,
                            ))
                            .await;
                        }
                    }
                }
            }
        }
        Err(last_error.unwrap_or(AiError::NoProvider))
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        route: &Route,
        req: &AiRequest,
        ctx: &CompletionContext,
        provider: &str,
        output_tokens: u32,
        outcome: AuditOutcome,
        error: Option<&str>,
        attempts: u32,
        started: Instant,
        report: &RedactionReport,
    ) -> String {
        let input_tokens = estimate_tokens(&req.prompt)
            + estimate_tokens(&serde_json::to_string(&req.context).unwrap_or_default());
        let cost = self.routing.budget.estimate(input_tokens, output_tokens);
        let record = AiAuditRecord::new(AuditInput {
            provider: provider.to_string(),
            model: route
                .model
                .clone()
                .unwrap_or_else(|| "provider-default".into()),
            feature: ctx.feature.clone().unwrap_or_else(|| req.agent.clone()),
            scope: ctx.scope.key(),
            agent: req.agent.clone(),
            prompt_template: ctx
                .template
                .as_ref()
                .map(|t| format!("{}@{}", t.id, t.version)),
            redaction_policy: format!("{}:v{}", self.redaction.id, self.redaction.version),
            redacted_fields: report.total(),
            estimated_input_tokens: input_tokens,
            estimated_output_tokens: output_tokens,
            estimated_cost_usd: cost.cost_usd,
            outcome,
            error: error.map(|e| e.chars().take(200).collect()),
            attempts,
            duration_ms: started.elapsed().as_millis() as u64,
        });
        let id = record.id.clone();
        self.audit.record(record);
        id
    }
}

fn classify_error(err: &AiError) -> AuditOutcome {
    match err {
        AiError::EgressDenied(_) => AuditOutcome::Denied,
        AiError::Disabled => AuditOutcome::Disabled,
        AiError::NoProvider => AuditOutcome::NoProvider,
        AiError::BudgetExceeded(_) => AuditOutcome::BudgetExceeded,
        AiError::InvalidOutput(_) => AuditOutcome::ValidationFailed,
        _ => AuditOutcome::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::ModuleKind;
    use std::sync::{Mutex, Once};

    const TEST_CREDENTIAL_ENV: &str = "FS_AI_UNIT_TEST_CREDENTIAL";

    fn ensure_test_credential() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| unsafe { std::env::set_var(TEST_CREDENTIAL_ENV, "unit-test-key") });
    }

    fn profile(kind: ConfigProviderKind, enabled: bool, endpoint: &str) -> AiProviderProfile {
        AiProviderProfile {
            id: "remote".into(),
            kind,
            name: "remote-provider".into(),
            endpoint: Some(endpoint.into()),
            model: Some("test-model".into()),
            enabled,
            local_only: !endpoint.starts_with("http"),
        }
    }

    fn config_for(kind: ProviderKind, endpoint: &str) -> ProviderConfig {
        ProviderConfig {
            id: "p".into(),
            kind,
            name: "test".into(),
            endpoint: Some(endpoint.into()),
            model: Some("model-1".into()),
            enabled: true,
            local_only: false,
            api_key_env: Some(TEST_CREDENTIAL_ENV.into()),
            api_version: Some("2024-05-01-preview".into()),
            headers: BTreeMap::new(),
        }
    }

    fn request() -> AiRequest {
        AiRequest {
            agent: "project".into(),
            prompt: "summarize findings".into(),
            context: json!({}),
        }
    }

    #[derive(Default)]
    struct FakeTransport {
        requests: Mutex<Vec<ProviderRequest>>,
        response: ProviderResponse,
    }

    impl FakeTransport {
        fn with_response(status: u16, body: &str) -> Arc<Self> {
            Arc::new(Self {
                requests: Mutex::new(Vec::new()),
                response: ProviderResponse {
                    status,
                    body: body.into(),
                },
            })
        }

        fn count(&self) -> usize {
            self.requests.lock().map(|r| r.len()).unwrap_or(0)
        }
    }

    #[async_trait]
    impl HttpTransport for FakeTransport {
        async fn send(
            &self,
            request: &ProviderRequest,
            _timeout: Duration,
        ) -> Result<ProviderResponse> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(self.response.clone())
        }
    }

    fn runtime_with(
        provider: Arc<dyn HttpTransport>,
        cfg: ProviderConfig,
        egress: EgressPolicy,
    ) -> AiRuntime {
        let mut registry = ProviderRegistry::default();
        registry.insert(
            "p",
            Box::new(HttpProvider::with_transport(cfg, egress.clone(), provider)),
        );
        let routing = RoutingConfig {
            default_provider: Some("p".into()),
            ..RoutingConfig::default()
        };
        AiRuntime::with_registry(
            registry,
            routing,
            egress,
            RedactionPolicy::default(),
            AiAuditLog::default(),
        )
    }

    #[tokio::test]
    async fn remote_completion_is_denied_without_egress_and_sends_nothing() {
        let transport =
            FakeTransport::with_response(200, "{\"choices\":[{\"message\":{\"content\":\"x\"}}]}");
        let egress = EgressPolicy::offline();
        let runtime = runtime_with(
            transport.clone(),
            config_for(ProviderKind::OpenAiCompatible, "https://api.example.com/v1"),
            egress,
        );
        let err = runtime.complete(&request()).await.unwrap_err();
        assert!(matches!(err, AiError::EgressDenied(_)));
        assert_eq!(transport.count(), 0);
        assert_eq!(
            runtime.audit_log().last().unwrap().outcome,
            AuditOutcome::Denied
        );
    }

    #[tokio::test]
    async fn workspace_provider_registry_never_builds_network_path_when_offline() {
        let mut cfg = WorkspaceConfig::default();
        cfg.ai_providers.push(profile(
            ConfigProviderKind::OpenAiCompatible,
            true,
            "https://api.example.com/v1",
        ));
        let runtime = AiRuntime::local(&cfg);
        assert!(runtime.complete(&request()).await.is_err());
        assert!(runtime.egress_policy().local_only);
    }

    #[test]
    fn build_request_maps_openai_compatible_endpoint_and_headers() {
        let provider = HttpProvider::with_transport(
            config_for(ProviderKind::OpenAiCompatible, "https://api.example.com/v1"),
            EgressPolicy::allow_hosts(["api.example.com"]),
            Arc::new(FakeTransport::default()),
        );
        let req = AiRequest {
            agent: "module".into(),
            prompt: "hello".into(),
            context: json!({"_fs_model": "m2", "_fs_max_tokens": 77}),
        };
        let built = provider.build_request(&req, Some("sk-secret")).unwrap();
        assert_eq!(built.method, "POST");
        assert_eq!(built.url, "https://api.example.com/v1/chat/completions");
        assert!(
            built
                .headers
                .iter()
                .any(|(k, v)| k == "authorization" && v == "Bearer sk-secret")
        );
        assert_eq!(built.body["model"], "m2");
        assert_eq!(built.body["max_tokens"], 77);
        assert_eq!(built.body["messages"][1]["content"], "hello");
    }

    #[test]
    fn endpoint_mapping_covers_native_provider_shapes() {
        let anthropic =
            ProviderKind::Anthropic.endpoint_for("https://api.anthropic.com", "claude-3", "v");
        assert_eq!(anthropic, "https://api.anthropic.com/v1/messages");
        let gemini = ProviderKind::Gemini.endpoint_for(
            "https://generativelanguage.googleapis.com",
            "gemini-1",
            "v",
        );
        assert_eq!(
            gemini,
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-1:generateContent"
        );
        let azure = ProviderKind::AzureOpenAi.endpoint_for(
            "https://x.openai.azure.com",
            "dep",
            "2024-05-01 preview",
        );
        assert!(azure.contains("2024-05-01%20preview"));
        assert_eq!(
            ProviderKind::OpenRouter.endpoint_for("https://openrouter.ai/api", "m", "v"),
            "https://openrouter.ai/api/api/v1/chat/completions"
        );
        assert_eq!(
            ProviderKind::Ollama.endpoint_for("http://127.0.0.1:11434", "llama3", "v"),
            "http://127.0.0.1:11434/api/chat"
        );
    }

    #[test]
    fn parses_openai_anthropic_gemini_and_error_responses() {
        let openai = HttpProvider::with_transport(
            config_for(ProviderKind::OpenAiCompatible, "https://api.example.com/v1"),
            EgressPolicy::allow_hosts(["api.example.com"]),
            Arc::new(FakeTransport::default()),
        );
        let parsed = openai
            .parse_response(200, "{\"choices\":[{\"message\":{\"content\":\"ok\"}}]}")
            .unwrap();
        assert_eq!(parsed.content, "ok");

        let anthropic = HttpProvider::with_transport(
            config_for(ProviderKind::Anthropic, "https://api.anthropic.com"),
            EgressPolicy::allow_hosts(["api.anthropic.com"]),
            Arc::new(FakeTransport::default()),
        );
        let parsed = anthropic
            .parse_response(
                200,
                "{\"content\":[{\"type\":\"text\",\"text\":\"a\"},{\"text\":\"b\"}]}",
            )
            .unwrap();
        assert_eq!(parsed.content, "a\nb");

        let gemini = HttpProvider::with_transport(
            config_for(
                ProviderKind::Gemini,
                "https://generativelanguage.googleapis.com",
            ),
            EgressPolicy::allow_hosts(["generativelanguage.googleapis.com"]),
            Arc::new(FakeTransport::default()),
        );
        let parsed = gemini
            .parse_response(
                200,
                "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"g\"}]}}]}",
            )
            .unwrap();
        assert_eq!(parsed.content, "g");

        let err = openai
            .parse_response(429, "{\"error\":{\"message\":\"rate limited\"}}")
            .unwrap_err();
        assert!(err.to_string().contains("429"));
        assert!(err.to_string().contains("rate limited"));
    }

    #[test]
    fn routing_selects_most_specific_rule_and_fallback_chain() {
        let routing = RoutingConfig {
            rules: vec![
                RouteRule {
                    scope: Scope::project("p1"),
                    feature: None,
                    agent: None,
                    primary: "project-provider".into(),
                    fallbacks: vec!["backup".into()],
                    model: None,
                },
                RouteRule {
                    scope: Scope::feature("p1", ModuleKind::Recon, "noise_triage"),
                    feature: Some("noise_triage".into()),
                    agent: None,
                    primary: "recon-provider".into(),
                    fallbacks: vec![],
                    model: Some("fast-model".into()),
                },
            ],
            default_provider: Some("project-provider".into()),
            ..RoutingConfig::default()
        };
        let route = routing
            .resolve(
                &Scope::feature("p1", ModuleKind::Recon, "noise_triage"),
                Some("noise_triage"),
                "module",
            )
            .unwrap();
        assert_eq!(route.primary, "recon-provider");
        assert_eq!(route.model.as_deref(), Some("fast-model"));

        let fallback = routing
            .resolve(&Scope::project("p1"), None, "project")
            .unwrap();
        assert_eq!(fallback.chain(), vec!["project-provider", "backup"]);
    }

    #[tokio::test]
    async fn fallback_provider_is_used_after_primary_failure() {
        let mut registry = ProviderRegistry::default();
        registry.insert(
            "primary",
            Box::new(DeniedProvider::new("primary", "blocked")),
        );
        registry.insert(
            "backup",
            Box::new(LocalProvider::new(config_for(
                ProviderKind::LocalOpenAiCompatible,
                "http://127.0.0.1:1234/v1",
            ))),
        );
        let routing = RoutingConfig {
            rules: vec![RouteRule {
                scope: Scope::project("p1"),
                feature: None,
                agent: None,
                primary: "primary".into(),
                fallbacks: vec!["backup".into()],
                model: None,
            }],
            ..RoutingConfig::default()
        };
        let runtime = AiRuntime::with_registry(
            registry,
            routing,
            EgressPolicy::offline(),
            RedactionPolicy::default(),
            AiAuditLog::default(),
        );
        let outcome = runtime
            .complete_with(
                &request(),
                &CompletionContext {
                    scope: Scope::project("p1"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(outcome.response.provider, "test");
        assert_eq!(runtime.audit_log().records().len(), 2);
    }

    #[tokio::test]
    async fn redaction_applies_before_egress() {
        ensure_test_credential();
        let transport = FakeTransport::with_response(
            200,
            "{\"choices\":[{\"message\":{\"content\":\"done\"}}]}",
        );
        let runtime = runtime_with(
            transport.clone(),
            config_for(ProviderKind::OpenAiCompatible, "https://api.example.com/v1"),
            EgressPolicy::allow_hosts(["api.example.com"]),
        );
        let req = AiRequest {
            agent: "project".into(),
            prompt: "contact alice@example.com".into(),
            context: json!({"_fs_schema": "filter_suggestion"}),
        };
        runtime.complete(&req).await.unwrap();
        let sent = transport.requests.lock().unwrap()[0].clone();
        assert!(
            !serde_json::to_string(&sent)
                .unwrap()
                .contains("alice@example.com")
        );
        assert!(runtime.audit_log().last().unwrap().redacted_fields >= 1);
    }

    #[tokio::test]
    async fn budget_limits_are_enforced_and_audited() {
        ensure_test_credential();
        let transport = FakeTransport::with_response(
            200,
            "{\"choices\":[{\"message\":{\"content\":\"a long output\"}}]}",
        );
        let mut routing = RoutingConfig {
            default_provider: Some("p".into()),
            ..RoutingConfig::default()
        };
        routing.budget.max_output_tokens = 1;
        let runtime = AiRuntime::with_registry(
            {
                let mut registry = ProviderRegistry::default();
                registry.insert(
                    "p",
                    Box::new(HttpProvider::with_transport(
                        config_for(ProviderKind::OpenAiCompatible, "https://api.example.com/v1"),
                        EgressPolicy::allow_hosts(["api.example.com"]),
                        transport.clone(),
                    )),
                );
                registry
            },
            routing,
            EgressPolicy::allow_hosts(["api.example.com"]),
            RedactionPolicy::default(),
            AiAuditLog::default(),
        );
        assert!(matches!(
            runtime.complete(&request()).await,
            Err(AiError::BudgetExceeded(_))
        ));
        assert_eq!(
            runtime.audit_log().last().unwrap().outcome,
            AuditOutcome::BudgetExceeded
        );
    }

    #[test]
    fn remote_egress_requires_explicit_host_allowlist() {
        let egress = EgressPolicy::allow_hosts(["trusted.example.com"]);
        let mut config = config_for(
            ProviderKind::OpenAiCompatible,
            "https://evil.example.net/v1",
        );
        config.api_key_env = Some("FS_AI_TEST_KEY".into());
        assert!(matches!(
            egress.permits(&config),
            Err(AiError::EgressDenied(_))
        ));
        config.endpoint = Some("https://trusted.example.com/v1".into());
        assert!(egress.permits(&config).is_ok());
        config.enabled = false;
        assert!(matches!(egress.permits(&config), Err(AiError::Disabled)));
    }

    #[tokio::test]
    async fn local_provider_is_deterministic_and_emits_schema_json() {
        let local = LocalProvider::new(config_for(ProviderKind::Ollama, "http://127.0.0.1:11434"));
        let first = local.complete(&request()).await.unwrap();
        let second = local.complete(&request()).await.unwrap();
        assert_eq!(first.content, second.content);
        assert!(first.redacted);
        let structured = local
            .complete(&AiRequest {
                agent: "project".into(),
                prompt: "draft".into(),
                context: json!({"_fs_schema": "filter_suggestion"}),
            })
            .await
            .unwrap();
        let value: Value = serde_json::from_str(&structured.content).unwrap();
        assert_eq!(value["advisory"], true);
    }
}
