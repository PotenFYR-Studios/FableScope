use super::*;
use crate::service::ReportFormat;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn admin() -> AuthContext {
    AuthContext::token()
}

fn viewer() -> AuthContext {
    AuthContext::with_roles("viewer", vec![Role::Viewer])
}

fn operator() -> AuthContext {
    AuthContext::with_roles("operator", vec![Role::Operator])
}

fn auditor() -> AuthContext {
    AuthContext::with_roles("auditor", vec![Role::Auditor])
}

fn create_job_body() -> &'static [u8] {
    br#"{"project_id":"11111111-1111-4111-8111-111111111111","kind":"recon"}"#
}

#[test]
fn config_defaults_to_loopback() {
    let config = ApiConfig::default();
    assert_eq!(config.bind, DEFAULT_BIND);
    assert!(!config.allow_remote);
    assert!(!config.is_remote_bind());
    config.validate().unwrap();
    assert!(is_loopback_bind("localhost:4317"));
    assert!(is_loopback_bind("127.0.0.9:4317"));
    assert!(is_loopback_bind("[::1]:4317"));
    assert!(!is_loopback_bind("0.0.0.0:4317"));
}

#[test]
fn remote_bind_requires_allow_remote() {
    let config = ApiConfig::new("0.0.0.0:4317", "secret", false);
    assert!(config.is_remote_bind());
    let error = config.validate().unwrap_err();
    assert!(error.to_string().contains("allow_remote"));
    assert_eq!(error.status(), 500);
}

#[test]
fn remote_bind_requires_token() {
    let config = ApiConfig::new("0.0.0.0:4317", "", true);
    let error = config.validate().unwrap_err();
    assert!(error.to_string().contains("token"));
}

#[test]
fn remote_bind_with_token_and_flag_is_valid() {
    let config = ApiConfig::new("0.0.0.0:4317", "secret", true);
    config.validate().unwrap();
}

#[test]
fn malformed_bind_is_rejected() {
    assert!(ApiConfig::new("localhost", "t", false).validate().is_err());
    assert!(
        ApiConfig::new("localhost:abc", "t", false)
            .validate()
            .is_err()
    );
    assert!(
        ApiConfig::new("example.com:4317", "t", true)
            .validate()
            .is_err()
    );
}

#[test]
fn viewer_permissions_are_read_only() {
    assert!(viewer().has(Permission::JobsView));
    assert!(viewer().has(Permission::FindingsView));
    assert!(!viewer().has(Permission::JobsStart));
    assert!(!viewer().has(Permission::FindingsWrite));
    viewer().require(Permission::FindingsView).unwrap();
    assert_eq!(
        viewer().require(Permission::JobsStart).unwrap_err().code(),
        "forbidden"
    );
}

#[test]
fn operator_can_run_jobs_but_not_change_settings() {
    let auth = operator();
    for permission in [
        Permission::JobsStart,
        Permission::JobsStop,
        Permission::FindingsWrite,
        Permission::ReportsExport,
        Permission::ToolsRun,
    ] {
        auth.require(permission).unwrap();
    }
    assert!(!auth.has(Permission::SettingsWrite));
    assert!(!auth.has(Permission::AuditView));
}

#[test]
fn admin_has_every_permission() {
    for permission in [
        Permission::JobsView,
        Permission::JobsStart,
        Permission::JobsStop,
        Permission::FindingsView,
        Permission::FindingsWrite,
        Permission::ReportsExport,
        Permission::ToolsRun,
        Permission::SettingsWrite,
        Permission::AuditView,
    ] {
        assert!(admin().has(permission));
        admin().require(permission).unwrap();
    }
}

#[test]
fn auditor_can_view_audit_but_not_write_findings() {
    assert!(auditor().has(Permission::AuditView));
    assert!(auditor().has(Permission::ReportsExport));
    assert!(!auditor().has(Permission::FindingsWrite));
    assert!(!auditor().has(Permission::JobsStop));
}

#[test]
fn bearer_auth_accepts_valid_token_and_rejects_invalid() {
    assert!(authenticate_bearer(Some("Bearer secret"), "secret").is_ok());
    assert!(authenticate_bearer(Some("bearer secret"), "secret").is_ok());
    assert_eq!(
        authenticate_bearer(None, "secret").unwrap_err().status(),
        401
    );
    assert_eq!(
        authenticate_bearer(Some("Bearer wrong"), "secret")
            .unwrap_err()
            .status(),
        401
    );
    assert_eq!(
        authenticate_bearer(Some("Basic secret"), "secret")
            .unwrap_err()
            .status(),
        401
    );
    assert!(authenticate_bearer(Some("Bearer secret extra"), "secret").is_err());
}

#[test]
fn anonymous_loopback_context_is_viewer() {
    let auth = authenticate_header(None, "").unwrap();
    assert_eq!(auth, AuthContext::anonymous());
    assert!(auth.has(Permission::JobsView));
    assert!(!auth.has(Permission::JobsStart));
    assert!(authenticate_header(Some("Bearer nope"), "").is_err());
}

#[test]
fn constant_time_compare_handles_length_differences() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secre"));
    assert!(!constant_time_eq(b"", b"x"));
}

#[test]
fn router_health_is_public_and_returns_json() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let response = router.handle_request("GET", "/health", &[], b"", None);
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("content-type"),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        response.json_value().unwrap()["status"],
        serde_json::json!("ok")
    );
}

#[test]
fn router_requires_bearer_token_when_configured() {
    let service = DemoService::new();
    let config = ApiConfig::new("127.0.0.1:4317", "secret", false);
    let router = ApiRouter::new(&service, &config);
    let missing = router.handle_request("GET", "/jobs", &[], b"", None);
    assert_eq!(missing.status, 401);
    assert_eq!(
        missing.json_value().unwrap()["error"]["code"],
        serde_json::json!("unauthorized")
    );

    let headers = vec![("authorization".into(), "Bearer secret".into())];
    let allowed = router.handle_request("GET", "/jobs", &headers, b"", None);
    assert_eq!(allowed.status, 200);
    assert!(allowed.body.starts_with('['));
}

#[test]
fn router_enforces_rbac_on_job_create() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let denied = router.handle_authenticated("POST", "/jobs", create_job_body(), &viewer());
    assert_eq!(denied.status, 403);
    assert_eq!(
        denied.json_value().unwrap()["error"]["code"],
        serde_json::json!("forbidden")
    );
    let allowed = router.handle_authenticated("POST", "/jobs", create_job_body(), &operator());
    assert_eq!(allowed.status, 201);
    assert!(allowed.json_value().unwrap()["id"].is_string());
}

#[test]
fn router_creates_and_cancels_jobs() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let created = router.handle_authenticated("POST", "/jobs", create_job_body(), &admin());
    let id = created.json_value().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let list = router.handle_authenticated("GET", "/jobs", &[], &admin());
    assert_eq!(list.json_value().unwrap().as_array().unwrap().len(), 1);

    let path = format!("/jobs/{id}/cancel");
    let cancelled = router.handle_authenticated("POST", &path, &[], &admin());
    assert_eq!(
        cancelled.json_value().unwrap()["state"],
        serde_json::json!("cancelled")
    );
    let again = router.handle_authenticated("POST", &path, &[], &admin());
    assert_eq!(again.status, 400);
}

#[test]
fn router_returns_404_for_unknown_paths() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let response = router.handle_authenticated("GET", "/unknown", &[], &admin());
    assert_eq!(response.status, 404);
}

#[test]
fn router_returns_405_with_allow_header() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let response = router.handle_authenticated("DELETE", "/jobs", &[], &admin());
    assert_eq!(response.status, 405);
    assert_eq!(response.header("allow"), Some("GET, POST"));
}

#[test]
fn router_rejects_malformed_json_and_invalid_utf8() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    assert_eq!(
        router
            .handle_authenticated("POST", "/jobs", b"{not json}", &admin())
            .status,
        400
    );
    assert_eq!(
        router
            .handle_authenticated("POST", "/jobs", &[0xff, 0xfe], &admin())
            .status,
        400
    );
    assert_eq!(
        router
            .handle_authenticated("POST", "/jobs", b"", &admin())
            .status,
        400
    );
}

#[test]
fn router_caps_request_body_size() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    let body = vec![b'x'; MAX_BODY_BYTES + 1];
    let response = router.handle_authenticated("POST", "/jobs", &body, &admin());
    assert_eq!(response.status, 413);
}

#[test]
fn router_rejects_malformed_paths() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    assert_eq!(
        router
            .handle_authenticated("GET", "../jobs", &[], &admin())
            .status,
        400
    );
    assert_eq!(
        router
            .handle_authenticated("GET", "/jobs/../stats", &[], &admin())
            .status,
        400
    );
    assert_eq!(
        router
            .handle_authenticated("GET", "/jobs\0", &[], &admin())
            .status,
        400
    );
}

#[test]
fn router_lists_findings_and_updates_checklist() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);

    let findings = router.handle_authenticated("GET", "/findings", &[], &admin());
    assert_eq!(findings.json_value().unwrap().as_array().unwrap().len(), 2);
    assert_eq!(findings.status, 200);
    assert_eq!(
        router
            .handle_authenticated("GET", "/findings", &[], &viewer())
            .status,
        200
    );

    let checklist = router.handle_authenticated("GET", "/checklist", &[], &admin());
    let id = checklist.json_value().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/checklist/{id}");
    let body = br#"{"status":"pass","notes":"verified"}"#;
    assert_eq!(
        router
            .handle_authenticated("PATCH", &path, body, &viewer())
            .status,
        403
    );
    let updated = router.handle_authenticated("PATCH", &path, body, &operator());
    assert_eq!(updated.status, 200);
    assert_eq!(
        updated.json_value().unwrap()["status"],
        serde_json::json!("pass")
    );
}

#[test]
fn router_exports_reports_and_lists_wordlists() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    assert_eq!(ReportFormat::parse("md").unwrap(), ReportFormat::Markdown);
    assert!(ReportFormat::parse("yaml").is_err());

    let report =
        router.handle_authenticated("GET", "/reports/export?format=markdown", &[], &admin());
    assert_eq!(report.status, 200);
    let value = report.json_value().unwrap();
    assert_eq!(value["format"], serde_json::json!("markdown"));
    assert!(
        value["content"]
            .as_str()
            .unwrap()
            .contains("# FableScope Report")
    );

    let invalid = router.handle_authenticated("GET", "/reports/export?format=pdf", &[], &admin());
    assert_eq!(invalid.status, 400);

    let lists = router.handle_authenticated("GET", "/wordlists", &[], &admin());
    assert_eq!(lists.json_value().unwrap().as_array().unwrap().len(), 2);
}

#[test]
fn router_audit_requires_auditor_and_filters_entries() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    router.handle_authenticated("POST", "/jobs", create_job_body(), &operator());

    assert_eq!(
        router
            .handle_authenticated("GET", "/audit", &[], &viewer())
            .status,
        403
    );
    let response = router.handle_authenticated(
        "GET",
        "/audit?action=job.create&actor=operator&limit=5",
        &[],
        &auditor(),
    );
    let entries = response.json_value().unwrap();
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries[0]["actor"], serde_json::json!("operator"));
}

#[test]
fn router_emits_sse_event_frames() {
    let service = DemoService::new();
    let config = ApiConfig::default();
    let router = ApiRouter::new(&service, &config);
    router.handle_authenticated("POST", "/jobs", create_job_body(), &admin());

    let response = router.handle_authenticated("GET", "/events", &[], &admin());
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("content-type"),
        Some("text/event-stream; charset=utf-8")
    );
    assert!(response.body.contains("event: job.create"));
    assert!(response.body.contains("data: {"));

    let empty = ApiRouter::new(&DemoService::new(), &config).handle_authenticated(
        "GET",
        "/events",
        &[],
        &admin(),
    );
    assert!(empty.body.contains(": keep-alive"));
}

#[test]
fn std_server_serves_http_requests() {
    let config = ApiConfig::new("127.0.0.1:0", "secret", false);
    let mut handle = start_server(config, Arc::new(DemoService::new())).unwrap();
    assert!(handle.is_running());

    let mut stream = TcpStream::connect(handle.addr).unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    assert!(response.contains("\"status\":\"ok\""));
    assert!(response.contains("Content-Length:"));

    handle.stop();
    assert!(!handle.is_running());
}
