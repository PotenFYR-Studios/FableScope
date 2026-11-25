use super::*;
use crate::tracker::{cvss_from_finding, map_finding};
use chrono::Utc;
use fs_config::BugBountyProfile;
use fs_core::{Finding, Severity};
use serde_json::json;
use uuid::Uuid;

fn project_id() -> Uuid {
    Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap()
}

fn sample_finding() -> Finding {
    let mut finding = Finding::new(project_id(), "Leaked API credential", Severity::High).unwrap();
    finding.description = "Authorization: Bearer secret123 in logs".into();
    finding.evidence.insert("cvss".into(), json!(8.6));
    finding.evidence.insert("cwe".into(), json!("CWE-798"));
    finding
        .evidence
        .insert("owasp".into(), json!(["WSTG-ATHN-04"]));
    finding
        .evidence
        .insert("api_key".into(), json!("super-secret"));
    finding
}

#[test]
fn hmac_sha256_matches_known_vector() {
    let digest = hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog");
    assert_eq!(
        hex::encode(digest),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
}

#[test]
fn sign_payload_changes_with_secret() {
    let first = sign_payload("secret-a", "{\"event\":\"x\"}");
    let again = sign_payload("secret-a", "{\"event\":\"x\"}");
    let different = sign_payload("secret-b", "{\"event\":\"x\"}");
    assert_eq!(first, again);
    assert_ne!(first, different);
    assert!(first.starts_with("sha256="));
    assert_eq!(first.len(), "sha256=".len() + 64);
}

#[test]
fn redaction_hides_text_and_json_keys() {
    let redaction = Redaction::default();
    let text = redaction.redact("Authorization: Bearer secret123, password=hunter2");
    assert!(!text.to_lowercase().contains("secret123"));
    assert!(!text.to_lowercase().contains("password"));
    assert!(!text.to_lowercase().contains("bearer"));
    let value = json!({ "token": "abc123", "nested": { "password": "pw" }, "safe": "hello" });
    let redacted = redaction.redact_value(&value);
    assert_eq!(redacted["token"], json!("[REDACTED]"));
    assert_eq!(redacted["nested"]["password"], json!("[REDACTED]"));
    assert_eq!(redacted["safe"], json!("hello"));
    assert_eq!(Redaction::disabled().redact("secret"), "secret");
}

#[test]
fn webhook_target_validates_configuration() {
    let mut target = WebhookTarget::new("primary", "ftp://example.com", "s");
    assert!(target.validate().is_err());
    target.url = "https://example.com/hook".into();
    target.secret.clear();
    assert!(target.validate().is_err());
    target.secret = "secret".into();
    target.validate().unwrap();
}

#[test]
fn webhook_dispatch_is_dry_run_and_signed() {
    let target = WebhookTarget::new("primary", "https://example.com/hook", "secret");
    let event = WebhookEvent::FindingCreated;
    let record = target
        .dispatch(&event, json!({ "finding": "x" }), true)
        .unwrap();
    assert_eq!(record.state, DeliveryState::Signed);
    assert!(record.dry_run);
    assert_eq!(record.attempts, 0);
    assert!(record.signature.starts_with("sha256="));
    assert_eq!(record.payload_hash.len(), 64);
    assert!(record.note.unwrap().contains("no network"));

    let request = target.build_request(&event, json!({})).unwrap();
    assert_eq!(
        request.header("x-fablescope-signature"),
        Some(request.signature.as_str())
    );
    assert_eq!(
        request.header("x-fablescope-event"),
        Some("finding_created")
    );
}

#[test]
fn delivery_state_machine_retries_and_dead_letters() {
    let mut target = WebhookTarget::new("primary", "https://example.com/hook", "secret");
    target.retry = RetryPolicy {
        max_attempts: 3,
        initial_backoff_ms: 100,
        multiplier: 2.0,
        max_backoff_ms: 1_000,
    };
    assert_eq!(target.retry.backoff_ms(0), 0);
    assert_eq!(target.retry.backoff_ms(1), 100);
    assert_eq!(target.retry.backoff_ms(2), 200);

    let mut record = target
        .dispatch(&WebhookEvent::JobCompleted, json!({}), false)
        .unwrap();
    assert_eq!(record.state, DeliveryState::Pending);
    target
        .advance(
            &mut record,
            DeliveryOutcome::Failure {
                status: Some(500),
                error: "server error".into(),
            },
        )
        .unwrap();
    assert_eq!(record.state, DeliveryState::Failed);
    assert_eq!(record.attempts, 1);
    assert!(record.next_attempt_at.is_some());
    target
        .advance(
            &mut record,
            DeliveryOutcome::Failure {
                status: Some(503),
                error: "unavailable".into(),
            },
        )
        .unwrap();
    target
        .advance(
            &mut record,
            DeliveryOutcome::Failure {
                status: None,
                error: "timeout".into(),
            },
        )
        .unwrap();
    assert_eq!(record.state, DeliveryState::DeadLettered);
    assert!(record.next_attempt_at.is_none());

    let mut ok = target
        .dispatch(&WebhookEvent::JobCompleted, json!({}), false)
        .unwrap();
    target
        .advance(&mut ok, DeliveryOutcome::Success(204))
        .unwrap();
    assert_eq!(ok.state, DeliveryState::Delivered);
    assert_eq!(ok.response_code, Some(204));
}

#[test]
fn dispatcher_filters_targets_by_enabled_and_events() {
    let mut dispatcher = WebhookDispatcher::default();
    let mut active = WebhookTarget::new("active", "https://example.com/a", "secret");
    active.events = vec![WebhookEvent::FindingCreated];
    let mut disabled = WebhookTarget::new("disabled", "https://example.com/b", "secret");
    disabled.enabled = false;
    dispatcher.add(active);
    dispatcher.add(disabled);

    let records = dispatcher
        .dispatch_all(&WebhookEvent::FindingCreated, json!({}), true)
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target_id, "active");
    assert!(
        dispatcher
            .dispatch_all(&WebhookEvent::JobCompleted, json!({}), true)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn jira_payload_includes_cvss_cwe_and_owasp() {
    let finding = sample_finding();
    assert_eq!(cvss_from_finding(&finding), Some(8.6));
    let mut config = TrackerConfig::new(TrackerKind::Jira, "https://jira.example.com");
    config.project_key = "FS".into();
    let payload = map_finding(&config, &finding).unwrap();
    let fields = &payload.value["fields"];
    assert_eq!(fields["project"]["key"], json!("FS"));
    assert_eq!(fields["customfield_10002"], json!(8.6));
    assert_eq!(fields["customfield_10003"][0], json!("CWE-798"));
    assert_eq!(fields["customfield_10004"][0], json!("WSTG-ATHN-04"));
    assert!(payload.labels.contains(&"severity:high".to_string()));
    assert!(payload.body.contains("Leaked API credential"));
}

#[test]
fn tracker_previews_are_offline_and_redacted() {
    let finding = sample_finding();
    let github = TrackerConfig::new(TrackerKind::GitHub, "https://api.github.com/repos/acme/app");
    let preview = preview_finding(&github, &finding).unwrap();
    assert_eq!(
        preview.endpoint,
        "https://api.github.com/repos/acme/app/issues"
    );
    assert_eq!(preview.method, "POST");
    assert!(preview.dry_run);
    assert!(preview.redacted);
    let body = preview.payload["body"].as_str().unwrap();
    assert!(!body.contains("secret123"));

    let mut slack = TrackerConfig::new(TrackerKind::Slack, "https://hooks.slack.com/services");
    slack.project_key = "#appsec".into();
    let preview = preview_finding(&slack, &finding).unwrap();
    assert_eq!(
        preview.endpoint,
        "https://hooks.slack.com/services/chat.postMessage"
    );
    assert_eq!(preview.payload["channel"], json!("#appsec"));
    assert!(sign_request(&slack, "body").starts_with("sha256="));
}

#[test]
fn custom_template_replaces_all_placeholders() {
    let finding = sample_finding();
    let mut config = TrackerConfig::new(TrackerKind::GitLab, "https://gitlab.example.com/api/v4");
    config.template = Some(
        "{{title}}|{{severity}}|{{cvss}}|{{cwe}}|{{owasp}}|{{finding_id}}|{{project_id}}".into(),
    );
    let payload = map_finding(&config, &finding).unwrap();
    let parts: Vec<&str> = payload.body.split('|').collect();
    assert_eq!(parts.len(), 7);
    assert_eq!(parts[1], "high");
    assert_eq!(parts[2], "8.6");
    assert_eq!(parts[3], "CWE-798");
    assert_eq!(parts[5], finding.id.to_string());
    assert_eq!(parts[6], project_id().to_string());
    assert_eq!(payload.value["labels"][0], json!(format!("severity:high")));
}

#[test]
fn siem_jsonl_and_cef_exports_are_usable() {
    let findings = vec![sample_finding()];
    let redaction = Redaction::default();
    let jsonl = siem_export(SiemFormat::Jsonl, &findings, &redaction);
    let value: serde_json::Value = serde_json::from_str(&jsonl).unwrap();
    assert_eq!(value["event"]["severity"], json!("high"));
    assert_eq!(value["event"]["cvss"], json!(8.6));

    let cef = siem_export(SiemFormat::Cef, &findings, &redaction);
    assert!(cef.starts_with("CEF:0|FableScope|FableScope|0.1|finding|"));
    assert!(cef.contains("|7|"));
    assert!(cef.contains("cs1=CWE-798"));
    assert!(!cef.contains("secret123"));
    assert!(cef.contains("favid="));
}

#[test]
fn evidence_manifest_hashes_files_and_roundtrips() {
    let file_a = EvidenceFile::from_bytes("a.txt", "log", b"alpha");
    let file_b = EvidenceFile::from_bytes("b.txt", "screenshot", b"beta");
    assert_eq!(file_a.size, 5);
    assert_eq!(file_a.sha256.len(), 64);

    let first = build_manifest(
        project_id(),
        vec![file_a.clone(), file_b.clone()],
        vec![Uuid::nil()],
    );
    let second = build_manifest(project_id(), vec![file_b, file_a], vec![Uuid::nil()]);
    assert_eq!(first.aggregate_hash, second.aggregate_hash);
    assert_eq!(first.total_bytes(), 9);
    let json = first.to_json().unwrap();
    let restored = EvidenceBundleManifest::from_json(&json).unwrap();
    assert_eq!(restored, first);
}

#[test]
fn import_findings_from_json_and_csv() {
    let options = ImportOptions::new(project_id());
    let raw = r#"[{"title":"SQL injection","severity":"critical","description":"union query","evidence":{"cwe":"CWE-89"}}]"#;
    let findings = import_findings(ImportFormat::Json, raw, &options).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert_eq!(findings[0].project_id, project_id());
    assert_eq!(enrichment_summary(&findings[0])["cwe"][0], json!("CWE-89"));

    let csv = "title,severity,description\n\"Open redirect, external\",low,Location header\n";
    let imported = import_findings(ImportFormat::Csv, csv, &options).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].title, "Open redirect, external");
    assert_eq!(imported[0].severity, Severity::Low);
    assert_eq!(parse_severity("moderate"), Severity::Medium);
}

#[test]
fn redaction_can_use_bug_bounty_scope() {
    let profile = BugBountyProfile {
        out_of_scope: vec!["internal.example.com".into(), "".into()],
        ..Default::default()
    };
    let redaction = Redaction::from_bug_bounty(&profile);
    assert!(
        redaction
            .patterns
            .contains(&"internal.example.com".to_string())
    );
    assert!(!redaction.patterns.iter().any(|pattern| pattern.is_empty()));
    let cleaned = redaction.redact("visit internal.example.com now");
    assert!(!cleaned.contains("internal.example.com"));
}

#[test]
fn dispatch_timestamp_is_recent() {
    let target = WebhookTarget::new("clock", "https://example.com/hook", "secret");
    let record = target
        .dispatch(&WebhookEvent::UpdateApplied, json!({}), true)
        .unwrap();
    assert!(
        Utc::now()
            .signed_duration_since(record.created_at)
            .num_seconds()
            .abs()
            < 5
    );
}
