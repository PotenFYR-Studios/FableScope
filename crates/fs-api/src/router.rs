use crate::ApiConfig;
use crate::auth::{AuthContext, authenticate_header};
use crate::config::MAX_BODY_BYTES;
use crate::error::{ApiError, Result};
use crate::service::{AuditFilter, ChecklistUpdate, CreateJobRequest, ReportFormat, Service};
use fs_core::AppEvent;
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    pub status: u16,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

impl ApiResponse {
    pub fn json(status: u16, value: impl Serialize) -> Self {
        let body = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
        Self {
            status,
            body,
            headers: vec![(
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            )],
        }
    }

    pub fn text(status: u16, content_type: &str, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
            headers: vec![("content-type".into(), content_type.into())],
        }
    }

    pub fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            serde_json::json!({
                "error": { "code": code, "message": message.into() }
            }),
        )
    }

    pub fn from_api_error(error: &ApiError) -> Self {
        Self::error(error.status(), error.code(), error.to_string())
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn json_value(&self) -> Option<serde_json::Value> {
        serde_json::from_str(&self.body).ok()
    }

    /// Server-sent event frame shape; payloads are JSON lines.
    pub fn sse(events: &[AppEvent]) -> Self {
        let mut body = String::new();
        for event in events {
            let data = serde_json::to_string(&event.payload).unwrap_or_else(|_| "{}".into());
            body.push_str(&format!(
                "id: {}\nevent: {}\ndata: {}\n\n",
                event.id, event.kind, data
            ));
        }
        if events.is_empty() {
            body.push_str(": keep-alive\n\n");
        }
        Self::text(200, "text/event-stream; charset=utf-8", body)
            .with_header("cache-control", "no-cache")
            .with_header("connection", "keep-alive")
    }
}

/// Pure HTTP router over any `Service` implementation. No sockets are used,
/// so all routing/RBAC behavior can be unit tested directly.
pub struct ApiRouter<'a, S: ?Sized> {
    service: &'a S,
    config: &'a ApiConfig,
}

impl<'a, S: Service + ?Sized> ApiRouter<'a, S> {
    pub fn new(service: &'a S, config: &'a ApiConfig) -> Self {
        Self { service, config }
    }

    /// Authenticates the Bearer header, then dispatches. `/health` is public.
    pub fn handle_request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        auth_header: Option<&str>,
    ) -> ApiResponse {
        if method.eq_ignore_ascii_case("GET") && path_without_query(path) == "/health" {
            return self.handle_authenticated(method, path, body, &AuthContext::anonymous());
        }
        let supplied = auth_header
            .map(str::to_string)
            .or_else(|| header_value(headers, "authorization").map(str::to_string));
        match authenticate_header(supplied.as_deref(), &self.config.token) {
            Ok(auth) => self.handle_authenticated(method, path, body, &auth),
            Err(error) => ApiResponse::from_api_error(&error),
        }
    }

    /// Dispatch with an already-resolved principal. Useful for embedding and
    /// for tests that need to exercise Viewer/Operator/Auditor roles.
    pub fn handle_authenticated(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        auth: &AuthContext,
    ) -> ApiResponse {
        if let Err(error) = validate_path(path) {
            return ApiResponse::from_api_error(&error);
        }
        if body.len() > MAX_BODY_BYTES {
            return ApiResponse::from_api_error(&ApiError::PayloadTooLarge);
        }
        let method = method.to_ascii_uppercase();
        let (route_path, query) = split_path(path);

        if let Some(id) = job_cancel_id(route_path) {
            return if method == "POST" {
                json_result(self.service.cancel_job(auth, id))
            } else {
                method_not_allowed(route_path)
            };
        }
        if route_path.starts_with("/checklist/") {
            if let Some(id) = parse_uuid(route_path.trim_start_matches("/checklist/")) {
                return if method == "PATCH" {
                    match parse_json::<ChecklistUpdate>(body) {
                        Ok(update) => json_result(self.service.update_checklist(auth, id, update)),
                        Err(error) => ApiResponse::from_api_error(&error),
                    }
                } else {
                    method_not_allowed(route_path)
                };
            }
            if route_path.trim_start_matches("/checklist/").contains('/') {
                return ApiResponse::error(404, "not_found", format!("unknown path: {route_path}"));
            }
            return ApiResponse::error(
                400,
                "bad_request",
                format!("invalid checklist id in path: {route_path}"),
            );
        }

        match (method.as_str(), route_path) {
            ("GET", "/health") => json_result(self.service.health(auth)),
            ("GET", "/modules") => json_result(self.service.modules(auth)),
            ("GET", "/jobs") => json_result(self.service.list_jobs(auth)),
            ("POST", "/jobs") => match parse_json::<CreateJobRequest>(body) {
                Ok(request) => match self.service.create_job(auth, request) {
                    Ok(job) => ApiResponse::json(201, job),
                    Err(error) => ApiResponse::from_api_error(&error),
                },
                Err(error) => ApiResponse::from_api_error(&error),
            },
            ("GET", "/stats") => json_result(self.service.stats(auth)),
            ("GET", "/findings") => json_result(self.service.list_findings(auth)),
            ("GET", "/checklist") => json_result(self.service.list_checklist(auth)),
            ("GET", "/reports/export") => {
                let format = match ReportFormat::parse(query_get(query, "format").unwrap_or("json"))
                {
                    Ok(format) => format,
                    Err(error) => return ApiResponse::from_api_error(&error),
                };
                json_result(self.service.export_report(auth, format))
            }
            ("GET", "/wordlists") => json_result(self.service.list_wordlists(auth)),
            ("GET", "/audit") => {
                let filter = match audit_filter(query) {
                    Ok(filter) => filter,
                    Err(error) => return ApiResponse::from_api_error(&error),
                };
                json_result(self.service.list_audit(auth, filter))
            }
            ("GET", "/events") => match self.service.events(auth) {
                Ok(events) => ApiResponse::sse(&events),
                Err(error) => ApiResponse::from_api_error(&error),
            },
            (_, known) if allowed_methods(known).is_some() => method_not_allowed(known),
            (_, unknown) => {
                ApiResponse::error(404, "not_found", format!("unknown path: {unknown}"))
            }
        }
    }
}

/// Free-function form of the router for callers that do not need a struct.
pub fn handle_request<S: Service + ?Sized>(
    service: &S,
    config: &ApiConfig,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    auth: Option<&str>,
) -> ApiResponse {
    ApiRouter::new(service, config).handle_request(method, path, headers, body, auth)
}

fn json_result<T: Serialize>(result: Result<T>) -> ApiResponse {
    match result {
        Ok(value) => ApiResponse::json(200, value),
        Err(error) => ApiResponse::from_api_error(&error),
    }
}

fn method_not_allowed(path: &str) -> ApiResponse {
    let allow = allowed_methods(path).unwrap_or("GET");
    ApiResponse::from_api_error(&ApiError::MethodNotAllowed).with_header("allow", allow)
}

fn allowed_methods(path: &str) -> Option<&'static str> {
    if job_cancel_id(path).is_some() {
        return Some("POST");
    }
    if path.starts_with("/checklist/") {
        return Some("PATCH");
    }
    match path {
        "/health" | "/modules" | "/stats" | "/findings" | "/wordlists" | "/audit" | "/events"
        | "/reports/export" => Some("GET"),
        "/jobs" => Some("GET, POST"),
        "/checklist" => Some("GET, PATCH"),
        _ => None,
    }
}

fn parse_json<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    if body.is_empty() {
        return Err(ApiError::BadRequest("empty JSON body".into()));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| ApiError::BadRequest("request body is not valid UTF-8".into()))?;
    serde_json::from_str(text)
        .map_err(|error| ApiError::BadRequest(format!("invalid JSON: {error}")))
}

fn split_path(path: &str) -> (&str, Option<&str>) {
    match path.split_once('?') {
        Some((route, query)) => (route, Some(query)),
        None => (path, None),
    }
}

fn path_without_query(path: &str) -> &str {
    split_path(path).0
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(ApiError::BadRequest("path must start with /".into()));
    }
    if path.len() > 4096 {
        return Err(ApiError::BadRequest("path too long".into()));
    }
    if path.contains('\0') || path.contains("..") {
        return Err(ApiError::BadRequest("invalid path".into()));
    }
    Ok(())
}

fn query_get<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query.and_then(|query| {
        query.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            if name == key { Some(value) } else { None }
        })
    })
}

fn audit_filter(query: Option<&str>) -> Result<AuditFilter> {
    let limit = match query_get(query, "limit") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| ApiError::BadRequest("invalid limit".into()))?,
        None => 100,
    };
    if limit > 1_000 {
        return Err(ApiError::BadRequest("limit must be <= 1000".into()));
    }
    Ok(AuditFilter {
        actor: query_get(query, "actor").map(str::to_string),
        action: query_get(query, "action").map(str::to_string),
        limit,
    })
}

fn parse_uuid(value: &str) -> Option<Uuid> {
    Uuid::parse_str(value).ok()
}

fn job_cancel_id(path: &str) -> Option<Uuid> {
    let raw = path.strip_prefix("/jobs/")?.strip_suffix("/cancel")?;
    if raw.contains('/') || raw.is_empty() {
        return None;
    }
    parse_uuid(raw)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
