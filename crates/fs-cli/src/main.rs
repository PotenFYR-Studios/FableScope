//! FableScope headless CLI — exposes the offline service layer for scripting,
//! CI, and automation without the desktop UI (Phase 4 "headless CLI sharing the
//! same service layer"). Each subcommand prints JSON to stdout.

use fs_config::{AiProviderKind, AiProviderProfile, WorkspaceConfig};
use fs_secrets::SecretStore;
use serde::de::DeserializeOwned;
use std::io::Read;
use std::process::ExitCode;

fn usage() -> &'static str {
    "FableScope CLI\n\
     usage: fablescope <command> [args]\n\n\
     commands:\n\
     \x20 hash-id <hash>              identify likely hash types\n\
     \x20 cvss <vector>              score a CVSS v3.1 vector\n\
     \x20 cvss-v4 <vector>           score a CVSS v4.0 vector\n\
     \x20 passwords <len> <count>    generate algorithmic passwords\n\
     \x20 passphrase <words>         generate a Diceware passphrase\n\
     \x20 mutate <word>              generate fuzz payloads for a seed\n\
     \x20 subdomains <root>          generate subdomain candidates\n\
     \x20 wordlist-sources           list built-in wordlist sources\n\
     \x20 import-adapters            list external-tool import adapters\n\
     \x20 spec-import <openapi|graphql>   read a spec from stdin -> inventory\n\
     \x20 ad-parse                   read an AD dump from stdin -> artifacts\n\
     \x20 import <adapter_id>        read tool output from stdin -> findings\n\
     \x20 modules                    list FableScope modules\n\
     \x20 checklist-templates        list OWASP checklist templates\n\
     \x20 checklist-gate             gate checklist items read from stdin\n\
     \x20 report-export <format>     export findings from stdin (json/md/html/csv/sarif/jsonl)\n\
     \x20 wordlist-smart             build a smart pack from stdin JSON\n\
     \x20 browser-plan               plan an operator-authored flow from stdin JSON\n\
     \x20 net-import <format>        import scanner output from stdin\n\
     \x20 authorize-project          persist a scoped authorization record from stdin JSON\n\
     \x20 list-authorizations        list authorization records from stdin JSON\n\
     \x20 net-scan                   authorization-gated connect scan from stdin plan JSON\n\
     \x20 api-route                  route a demo management API request from stdin JSON\n\
     \x20 webhook-dry-run            sign a webhook delivery from stdin JSON\n\
     \x20 tracker-preview            render a tracker preview from stdin JSON\n\
     \x20 intel-plan                 plan updates from stdin JSON\n\
     \x20 intel-scan                 scan a knowledge pack from stdin JSON\n\
     \x20 ai-local                   offline AI completion from stdin JSON\n\
     \x20 ml-rank                    rank candidates from stdin JSON\n\
     \x20 ml-anomaly                 score an observation from stdin JSON\n\
     \x20 tool-catalog               list offline vetted bundle stanzas\n\
     \x20 tool-approval              evaluate an operator approval decision from stdin JSON\n\
     \x20 tool-sandbox               build a non-executing sandbox command plan from stdin JSON\n\
     \x20 tool-normalize             normalize tool output from stdin into evidence\n\
     \x20 secret-store               encrypted secret store operation from stdin JSON\n\
     \x20 delivery-review            delivery retry policy/review workflow from stdin JSON\n\
     \x20 plugin-verify              verify a signed plugin manifest from stdin JSON\n\
     \x20 plugin-plan                build a planning-only plugin load plan from stdin JSON\n\
     \x20 broker-demo                in-memory distributed broker demo from stdin JSON\n\
     \x20 hardening-fuzz             seeded no-panic corpus checks from stdin JSON\n\
     \x20 installer-check            validate installer artifacts from stdin JSON\n\
     \x20 db-plan                    gated external database connection plan from stdin JSON\n\
     \x20 version                    print version\n"
}

fn read_stdin() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().read_to_string(&mut s);
    s
}

fn parse_json<T: DeserializeOwned>(body: &str) -> Result<T, String> {
    serde_json::from_str(body).map_err(|e| format!("invalid JSON on stdin: {e}"))
}

fn authorization_store(value: &serde_json::Value) -> Result<fs_storage::Storage, String> {
    let db_path = value
        .get("db_path")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .or_else(|| std::env::var("FABLESCOPE_DB_PATH").ok())
        .ok_or_else(|| {
            String::from(
                "db_path is required (or set FABLESCOPE_DB_PATH) for authorization-gated commands",
            )
        })?;
    fs_storage::Storage::open(db_path).map_err(|e| format!("authorization store error: {e}"))
}

/// Parse and gate a CLI scan before any socket is opened. The scan plan's
/// `project_id` must have an active, explicit authorization record covering
/// every target in the local authorization store.
fn authorized_scan_plan(body: &str) -> Result<fs_net::ScanPlan, String> {
    let mut value: serde_json::Value = parse_json(body)?;
    strip_nulls(&mut value);
    let storage = authorization_store(&value)?;
    if let Some(object) = value.as_object_mut() {
        object.remove("db_path");
    }
    let plan: fs_net::ScanPlan =
        serde_json::from_value(value).map_err(|e| format!("invalid scan plan: {e}"))?;
    plan.validate().map_err(|e| e.to_string())?;
    storage
        .assert_authorized_targets(&plan.project_id.to_string(), &plan.targets)
        .map_err(|e| format!("authorization required: {e}"))?;
    Ok(plan)
}

fn string_array(value: &serde_json::Value, key: &str) -> Result<Vec<String>, String> {
    let Some(array) = value.get(key).and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };
    array
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{key} must contain only strings"))
        })
        .collect()
}

/// Hand-edited JSON often contains explicit `null` for "field absent". Treat
/// those as missing so serde defaults apply consistently across commands.
fn strip_nulls(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, child| !child.is_null());
            for child in map.values_mut() {
                strip_nulls(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                strip_nulls(item);
            }
        }
        _ => {}
    }
}

/// Approval tokens are bearer credentials and must never be printed, even
/// after they have been consumed by a gate decision.
fn redacted_approvals(gate: &fs_tools::ApprovalGate) -> Vec<serde_json::Value> {
    gate.approvals()
        .iter()
        .map(|approval| {
            serde_json::json!({
                "id": approval.id,
                "scope": approval.scope,
                "risk_tier": approval.risk_tier,
                "risk_acknowledged": approval.risk_acknowledged,
                "reason": approval.reason,
                "operator": approval.operator,
                "issued_at": approval.issued_at,
                "expires_at": approval.expires_at,
                "consumed": approval.consumed,
                "revoked": approval.revoked,
                "tool_id": approval.tool_id,
                "one_time_token": fs_tools::REDACTED_VALUE,
            })
        })
        .collect()
}

fn parse_intel_policy(value: Option<&serde_json::Value>) -> fs_intel::PlanPolicy {
    let mut policy = fs_intel::PlanPolicy::default();
    let Some(value) = value else { return policy };
    if let Some(v) = value.get("startup_check").and_then(|v| v.as_bool()) {
        policy.startup_check = v;
    }
    if let Some(v) = value.get("startup_done").and_then(|v| v.as_bool()) {
        policy.startup_done = v;
    }
    if let Some(v) = value.get("offline").and_then(|v| v.as_bool()) {
        policy.offline = v;
    }
    if let Some(v) = value.get("jitter_max_seconds").and_then(|v| v.as_u64()) {
        policy.jitter_max_seconds = v;
    }
    if let Some(v) = value.get("backoff_base_seconds").and_then(|v| v.as_u64()) {
        policy.backoff_base_seconds = v;
    }
    if let Some(v) = value.get("backoff_cap_seconds").and_then(|v| v.as_u64()) {
        policy.backoff_cap_seconds = v;
    }
    if let Some(v) = value.get("stale_after_cadences").and_then(|v| v.as_u64()) {
        policy.stale_after_cadences = v;
    }
    if let Some(v) = value.get("manual_source_ids").and_then(|v| v.as_array()) {
        policy.manual_source_ids = v
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
    }
    if let Some(v) = value.get("failure_counts").and_then(|v| v.as_object()) {
        policy.failure_counts = v
            .iter()
            .filter_map(|(k, v)| {
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .map(|n| (k.clone(), n))
            })
            .collect();
    }
    policy
}

fn print_json(v: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into())
    );
}

fn run(args: &[String]) -> Result<serde_json::Value, String> {
    run_with_input(args, &read_stdin())
}

fn run_with_input(args: &[String], stdin_body: &str) -> Result<serde_json::Value, String> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let rest = &args[1.min(args.len())..];

    let result: Result<serde_json::Value, String> = match cmd {
        "hash-id" => rest
            .first()
            .ok_or_else(|| "hash-id requires <hash>".to_string())
            .and_then(|h| {
                serde_json::to_value(fs_tools::identify_hashes(h)).map_err(|e| e.to_string())
            }),
        "cvss" => rest
            .first()
            .ok_or_else(|| "cvss requires <vector>".to_string())
            .and_then(|v| fs_reporting::calculate_cvss_v31(v).map_err(|e| e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| e.to_string())),
        "cvss-v4" => rest
            .first()
            .ok_or_else(|| "cvss-v4 requires <vector>".to_string())
            .and_then(|v| fs_reporting::calculate_cvss_v40(v).map_err(|e| e.to_string()))
            .and_then(|s| serde_json::to_value(s).map_err(|e| e.to_string())),
        "passwords" => {
            let len: usize = rest.first().and_then(|s| s.parse().ok()).unwrap_or(16);
            let count: usize = rest.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
            let policy = fs_tools::PasswordPolicy {
                length: len,
                ..Default::default()
            };
            serde_json::to_value(fs_tools::generate_passwords(&policy, count, None))
                .map_err(|e| e.to_string())
        }
        "passphrase" => {
            let n: usize = rest.first().and_then(|s| s.parse().ok()).unwrap_or(5);
            let words = fs_tools::password::default_passphrase_words();
            serde_json::to_value(fs_tools::generate_passphrase(&words, n, "-", None))
                .map_err(|e| e.to_string())
        }
        "mutate" => rest
            .first()
            .ok_or_else(|| "mutate requires <word>".to_string())
            .map(|w| fs_recon::generate_payloads(w, &fs_recon::default_strategies()))
            .and_then(|p| serde_json::to_value(p).map_err(|e| e.to_string())),
        "subdomains" => rest
            .first()
            .ok_or_else(|| "subdomains requires <root>".to_string())
            .map(|root| {
                let scope = fs_core::ScopePolicy {
                    allow: vec![root.clone()],
                    deny: vec![],
                };
                fs_recon::subdomain_candidates(root, &[], &[], &scope, 500)
            })
            .and_then(|c| serde_json::to_value(c).map_err(|e| e.to_string())),
        "wordlist-sources" => {
            serde_json::to_value(fs_wordlists::builtin_sources()).map_err(|e| e.to_string())
        }
        "import-adapters" => {
            serde_json::to_value(fs_adapters::builtin_adapters()).map_err(|e| e.to_string())
        }
        "modules" => serde_json::to_value(fs_core::builtin_modules()).map_err(|e| e.to_string()),
        "spec-import" => {
            let kind = rest.first().map(|s| s.as_str()).unwrap_or("openapi");
            let body = stdin_body;
            match kind {
                "graphql" => serde_json::to_value(fs_recon::parse_graphql_sdl(&body))
                    .map_err(|e| e.to_string()),
                _ => match serde_json::from_str::<serde_json::Value>(&body) {
                    Ok(doc) => serde_json::to_value(fs_recon::parse_openapi(&doc))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(format!("invalid JSON: {e}")),
                },
            }
        }
        "ad-parse" => {
            let arts = fs_ad::parse_dump(stdin_body);
            let summary = fs_ad::summarize(&arts);
            Ok(serde_json::json!({"summary": summary, "artifacts": arts}))
        }
        "import" => match rest.first() {
            None => Err("import requires <adapter_id>".to_string()),
            Some(id) => {
                let reg = fs_adapters::AdapterRegistry::with_builtins();
                match reg.get(id) {
                    None => Err(format!("unknown adapter: {id}")),
                    Some(m) => {
                        let m = m.clone();
                        serde_json::to_value(fs_adapters::parse_with(&m, stdin_body))
                            .map_err(|e| e.to_string())
                    }
                }
            }
        },
        "checklist-templates" => {
            serde_json::to_value(fs_checklists::builtin_templates()).map_err(|e| e.to_string())
        }
        "checklist-gate" => {
            let items: Vec<fs_core::ChecklistItem> = parse_json(stdin_body)?;
            serde_json::to_value(fs_checklists::evaluate_builtin(
                &items,
                &fs_checklists::GateConfig::default(),
            ))
            .map_err(|e| e.to_string())
        }
        "report-export" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let (project, findings, checklist) = if input.is_array() {
                (
                    "cli".to_string(),
                    input.as_array().cloned().unwrap_or_default(),
                    Vec::new(),
                )
            } else {
                (
                    input
                        .get("project")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cli")
                        .to_string(),
                    input
                        .get("findings")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                    input
                        .get("checklist")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                )
            };
            let format = rest.first().map(|s| s.as_str()).unwrap_or("json");
            match format {
                "json" => Ok(serde_json::json!({
                    "format": format,
                    "value": fs_reporting::render_report_json(&project, &findings, &checklist),
                })),
                "sarif" => Ok(serde_json::json!({
                    "format": format,
                    "value": fs_reporting::render_report_sarif_like(&project, &findings),
                })),
                "md" | "markdown" => Ok(serde_json::json!({
                    "format": format,
                    "output": fs_reporting::render_report_markdown(&project, &findings),
                })),
                "html" => Ok(serde_json::json!({
                    "format": format,
                    "output": fs_reporting::render_report_html(&project, &findings, &checklist),
                })),
                "csv" => Ok(serde_json::json!({
                    "format": format,
                    "output": fs_reporting::render_report_csv(&findings),
                })),
                "jsonl" => Ok(serde_json::json!({
                    "format": format,
                    "output": fs_reporting::render_report_jsonl(&findings),
                })),
                other => Err(format!("unsupported report format: {other}")),
            }
        }
        "wordlist-smart" => {
            let request: fs_wordlists::PackRequest = parse_json(stdin_body)?;
            serde_json::to_value(fs_wordlists::build_smart_pack(request)).map_err(|e| e.to_string())
        }
        "browser-plan" => {
            let flow: fs_browser::RecordedFlow = parse_json(stdin_body)?;
            let engine = fs_browser::ReplayEngine::planned();
            let plan = engine.plan(&flow).map_err(|e| e.to_string())?;
            serde_json::to_value(serde_json::json!({
                "status": format!("{:?}", engine.status()),
                "plan": plan,
            }))
            .map_err(|e| e.to_string())
        }
        "net-import" => {
            let format = match rest.first().map(|s| s.as_str()).unwrap_or("nmap_xml") {
                "nmap_xml" => fs_net::ImportFormat::NmapXml,
                "nmap_grepable" => fs_net::ImportFormat::NmapGrepable,
                "masscan_json" => fs_net::ImportFormat::MasscanJson,
                "naabu_jsonl" => fs_net::ImportFormat::NaabuJsonL,
                other => return Err(format!("unknown import format: {other}")),
            };
            let records = fs_net::parse_import(stdin_body, format).map_err(|e| e.to_string())?;
            serde_json::to_value(records).map_err(|e| e.to_string())
        }
        "authorize-project" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let storage = authorization_store(&input)?;
            let project_id = uuid::Uuid::parse_str(
                input
                    .get("project_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "project_id is required".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let authorized_by = input
                .get("authorized_by")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "authorized_by is required".to_string())?;
            let authorization_ref = input
                .get("authorization_ref")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "authorization_ref is required".to_string())?;
            let mut record = fs_core::AuthorizationRecord::new(
                project_id,
                authorized_by,
                authorization_ref,
                fs_core::ScopePolicy {
                    allow: string_array(&input, "allow")?,
                    deny: string_array(&input, "deny")?,
                },
            );
            if let Some(expires) = input.get("expires_at").and_then(serde_json::Value::as_str) {
                record.expires_at = Some(
                    chrono::DateTime::parse_from_rfc3339(expires)
                        .map_err(|e| e.to_string())?
                        .with_timezone(&chrono::Utc),
                );
            }
            record.validate_for_live_use().map_err(|e| e.to_string())?;
            storage
                .save_authorization(&record)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(record).map_err(|e| e.to_string())
        }
        "list-authorizations" => {
            let input: serde_json::Value = parse_json(stdin_body)?;
            let storage = authorization_store(&input)?;
            let project_id = input
                .get("project_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "project_id is required".to_string())?;
            let records = storage
                .list_authorizations(project_id)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(records).map_err(|e| e.to_string())
        }
        "net-scan" => {
            let plan = authorized_scan_plan(stdin_body)?;
            let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let report = runtime.block_on(plan.scan());
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "api-route" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let config = fs_api::ApiConfig::new(
                input
                    .get("bind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("127.0.0.1:0"),
                input
                    .get("token")
                    .and_then(|v| v.as_str())
                    .unwrap_or("demo-token"),
                input
                    .get("allow_remote")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            );
            let service = fs_api::DemoService::new();
            let body = input.get("body").map(|v| v.to_string()).unwrap_or_default();
            let response = fs_api::handle_request(
                &service,
                &config,
                input
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET"),
                input
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or("/health"),
                &[],
                body.as_bytes(),
                input.get("authorization").and_then(|v| v.as_str()),
            );
            Ok(serde_json::json!({
                "status": response.status,
                "headers": response.headers,
                "body": response.body,
            }))
        }
        "webhook-dry-run" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let target: fs_integrations::WebhookTarget = serde_json::from_value(
                input
                    .get("target")
                    .cloned()
                    .ok_or_else(|| "webhook-dry-run requires target".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let event: fs_integrations::WebhookEvent = serde_json::from_value(
                input
                    .get("event")
                    .cloned()
                    .unwrap_or(serde_json::json!("job_completed")),
            )
            .map_err(|e| e.to_string())?;
            let payload = input
                .get("payload")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            let mut dispatcher = fs_integrations::WebhookDispatcher::default();
            dispatcher.add(target);
            let records = dispatcher
                .dispatch_all(&event, payload, true)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(records).map_err(|e| e.to_string())
        }
        "tracker-preview" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let config: fs_integrations::TrackerConfig = serde_json::from_value(
                input
                    .get("config")
                    .cloned()
                    .ok_or_else(|| "tracker-preview requires config".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let finding: fs_core::Finding = serde_json::from_value(
                input
                    .get("finding")
                    .cloned()
                    .ok_or_else(|| "tracker-preview requires finding".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let preview =
                fs_integrations::preview_finding(&config, &finding).map_err(|e| e.to_string())?;
            serde_json::to_value(preview).map_err(|e| e.to_string())
        }
        "intel-plan" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let sources: Vec<fs_intel::UpdateSource> = serde_json::from_value(
                input
                    .get("sources")
                    .cloned()
                    .ok_or_else(|| "intel-plan requires sources".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let now = input
                .get("now")
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| "now must be an RFC3339 string".to_string())
                })
                .transpose()?
                .map(|s| {
                    chrono::DateTime::parse_from_rfc3339(s)
                        .map(|v| v.with_timezone(&chrono::Utc))
                        .map_err(|e| e.to_string())
                })
                .transpose()?
                .unwrap_or_else(chrono::Utc::now);
            let policy = parse_intel_policy(input.get("policy"));
            serde_json::to_value(fs_intel::plan_updates(&sources, now, &policy))
                .map_err(|e| e.to_string())
        }
        "intel-scan" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let content = input
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let license = input
                .get("license")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            serde_json::to_value(fs_intel::scan_text(content, license)).map_err(|e| e.to_string())
        }
        "ai-local" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let mut cfg: WorkspaceConfig = input
                .get("config")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            if !cfg.ai_providers.iter().any(|p| p.enabled) {
                cfg.ai_providers.push(AiProviderProfile {
                    id: "local".into(),
                    kind: AiProviderKind::LocalCompatible,
                    name: "Local".into(),
                    endpoint: None,
                    model: Some("local".into()),
                    enabled: true,
                    local_only: true,
                });
            }
            let default_provider = cfg
                .ai_providers
                .iter()
                .find(|p| p.enabled)
                .map(|p| p.id.clone())
                .ok_or_else(|| "ai-local requires an enabled provider".to_string())?;
            let routing = fs_ai::RoutingConfig {
                default_provider: Some(default_provider),
                ..Default::default()
            };
            let prompt = input
                .get("prompt")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "ai-local requires prompt".to_string())?
                .to_string();
            let agent = input
                .get("agent")
                .and_then(|v| v.as_str())
                .unwrap_or("project")
                .to_string();
            let context = input
                .get("context")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            let ctx = fs_ai::CompletionContext {
                scope: fs_ai::Scope::project(
                    input
                        .get("project_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default"),
                ),
                feature: input
                    .get("feature")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                ..Default::default()
            };
            let ai_runtime = fs_ai::AiRuntime::new(&cfg, fs_ai::EgressPolicy::offline(), routing);
            let request = fs_ai::AiRequest {
                agent,
                prompt,
                context,
            };
            let tokio_runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let outcome = tokio_runtime
                .block_on(ai_runtime.complete_with(&request, &ctx))
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "provider": outcome.response.provider,
                "model": outcome.response.model,
                "content": outcome.response.content,
                "redacted": outcome.response.redacted,
                "audit_id": outcome.audit_id,
                "redaction": outcome.redaction,
                "cost": outcome.cost,
            }))
        }
        "ml-rank" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let candidates: Vec<fs_ml::ranking::Candidate> = serde_json::from_value(
                input
                    .get("candidates")
                    .cloned()
                    .ok_or_else(|| "ml-rank requires candidates".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let weights: std::collections::BTreeMap<String, f64> = serde_json::from_value(
                input
                    .get("weights")
                    .cloned()
                    .unwrap_or(serde_json::json!({})),
            )
            .map_err(|e| e.to_string())?;
            let limit = input.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            serde_json::to_value(fs_ml::ranking::rank_top(&candidates, &weights, limit))
                .map_err(|e| e.to_string())
        }
        "ml-anomaly" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let observation: fs_ml::anomaly::Observation = serde_json::from_value(
                input
                    .get("observation")
                    .cloned()
                    .ok_or_else(|| "ml-anomaly requires observation".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let baseline: Vec<fs_ml::anomaly::Observation> = serde_json::from_value(
                input
                    .get("baseline")
                    .cloned()
                    .unwrap_or(serde_json::json!([])),
            )
            .map_err(|e| e.to_string())?;
            let config: fs_ml::anomaly::AnomalyConfig = input
                .get("config")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            serde_json::to_value(fs_ml::anomaly::score(observation, &baseline, &config))
                .map_err(|e| e.to_string())
        }
        "tool-catalog" => {
            serde_json::to_value(fs_tools::VettedCatalog::builtin()).map_err(|e| e.to_string())
        }
        "tool-approval" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let risk = fs_tools::RiskTier::parse(
                input.get("risk").and_then(|v| v.as_str()).unwrap_or("low"),
            )
            .ok_or_else(|| "tool-approval requires a low/medium/high risk tier".to_string())?;
            let authorization: Option<fs_tools::RunAuthorization> = input
                .get("authorization")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?;
            let target: fs_tools::ApprovalTarget = input
                .get("target")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            let approvals: Vec<fs_tools::OperatorApproval> =
                if let Some(value) = input.get("approval") {
                    vec![serde_json::from_value(value.clone()).map_err(|e| e.to_string())?]
                } else if let Some(value) = input.get("approvals") {
                    serde_json::from_value(value.clone()).map_err(|e| e.to_string())?
                } else {
                    Vec::new()
                };
            let now = input
                .get("now")
                .and_then(|v| v.as_str())
                .map(|s| {
                    chrono::DateTime::parse_from_rfc3339(s)
                        .map(|v| v.with_timezone(&chrono::Utc))
                        .map_err(|e| e.to_string())
                })
                .transpose()?
                .unwrap_or_else(chrono::Utc::now);
            let mut gate =
                fs_tools::ApprovalGate::with_approvals(approvals).map_err(|e| e.to_string())?;
            let decision = gate.authorize_and_consume(risk, authorization.as_ref(), &target, now);
            Ok(serde_json::json!({
                "decision": decision,
                "approvals": redacted_approvals(&gate),
            }))
        }
        "tool-sandbox" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let profile_value = input.get("profile").unwrap_or(&input);
            let profile: fs_tools::SandboxProfile =
                serde_json::from_value(profile_value.clone()).map_err(|e| e.to_string())?;
            let env: std::collections::BTreeMap<String, String> = input
                .get("env")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            let plan = profile
                .to_command_plan_with_env(&env)
                .map_err(|e| e.to_string())?;
            serde_json::to_value(plan).map_err(|e| e.to_string())
        }
        "tool-normalize" => serde_json::to_value(fs_tools::normalize_tool_output(stdin_body))
            .map_err(|e| e.to_string()),
        "secret-store" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let path = input
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret-store requires path".to_string())?;
            let passphrase = input
                .get("passphrase")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "secret-store requires passphrase".to_string())?;
            let mut store =
                fs_secrets::FileSecretStore::open(path, passphrase).map_err(|e| e.to_string())?;
            let action = input
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("list");
            match action {
                "set" => {
                    let label = input
                        .get("label")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "secret-store set requires label".to_string())?;
                    let kind = input
                        .get("kind")
                        .and_then(|v| v.as_str())
                        .unwrap_or("api_key");
                    let kind = match kind {
                        "api_key" => fs_secrets::SecretKind::ApiKey,
                        "password" => fs_secrets::SecretKind::Password,
                        "token" => fs_secrets::SecretKind::Token,
                        "certificate" => fs_secrets::SecretKind::Certificate,
                        "note" => fs_secrets::SecretKind::Note,
                        other => fs_secrets::SecretKind::Other(other.to_string()),
                    };
                    let metadata = input
                        .get("metadata")
                        .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                        .transpose()?
                        .unwrap_or_default();
                    let reference = fs_secrets::SecretRef::new(label, kind, metadata);
                    let value = input
                        .get("value")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "secret-store set requires value".to_string())?;
                    store
                        .set(reference.clone(), &fs_secrets::SecretValue::new(value))
                        .map_err(|e| e.to_string())?;
                    serde_json::to_value(serde_json::json!({
                        "reference": reference.redacted(),
                        "stored": true,
                    }))
                    .map_err(|e| e.to_string())
                }
                "get" => {
                    let id = input
                        .get("id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "secret-store get requires id".to_string())?;
                    let id = uuid::Uuid::parse_str(id).map_err(|e| e.to_string())?;
                    let present = store.get(id).map_err(|e| e.to_string())?.is_some();
                    let mut output = serde_json::json!({ "id": id, "present": present });
                    if present {
                        output["value"] = serde_json::json!(fs_secrets::REDACTED);
                    }
                    Ok(output)
                }
                "delete" => {
                    let id = input
                        .get("id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "secret-store delete requires id".to_string())?;
                    let id = uuid::Uuid::parse_str(id).map_err(|e| e.to_string())?;
                    let deleted = store.delete(id).map_err(|e| e.to_string())?;
                    Ok(serde_json::json!({ "id": id, "deleted": deleted }))
                }
                "audit" | "audit_trail" => {
                    serde_json::to_value(store.audit_trail()).map_err(|e| e.to_string())
                }
                "list" => serde_json::to_value(
                    store
                        .list()
                        .map_err(|e| e.to_string())?
                        .iter()
                        .map(fs_secrets::SecretRef::redacted)
                        .collect::<Vec<_>>(),
                )
                .map_err(|e| e.to_string()),
                other => Err(format!("unknown secret-store action: {other}")),
            }
        }
        "delivery-review" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let policy: fs_integrations::DeliveryPolicy = input
                .get("policy")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            policy.validate().map_err(|e| e.to_string())?;
            let schedule = policy.schedule();
            let mut review: Option<fs_integrations::DeliveryReview> = input
                .get("record")
                .map(|v| {
                    let record: fs_integrations::DeliveryRecord =
                        serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
                    fs_integrations::DeliveryReview::from_record(&record, &policy)
                        .map_err(|e| e.to_string())
                })
                .transpose()?;
            if input.get("action").is_some() && review.is_none() {
                return Err("delivery-review action requires record".into());
            }
            if let Some(review) = review.as_mut() {
                if let Some(action) = input.get("action") {
                    let action: fs_integrations::ReviewAction =
                        serde_json::from_value(action.clone()).map_err(|e| e.to_string())?;
                    let actor = input
                        .get("actor")
                        .and_then(|v| v.as_str())
                        .unwrap_or("operator");
                    let note = input
                        .get("note")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    review
                        .apply(action, actor, note)
                        .map_err(|e| e.to_string())?;
                }
            }
            Ok(serde_json::json!({
                "schedule": schedule,
                "review": review,
                "can_retry": review.as_ref().is_some_and(|r| r.can_retry()),
            }))
        }
        "plugin-verify" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let mut manifest: fs_plugins::PluginManifest = serde_json::from_value(
                input
                    .get("manifest")
                    .cloned()
                    .ok_or_else(|| "plugin-verify requires manifest".to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let key = input
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("fablescope-dev-key")
                .as_bytes()
                .to_vec();
            // Verification must never manufacture a signature: that would make
            // every manifest appear trusted. Signing is an explicit test-fixture
            // helper, never a default.
            let self_signed = input.get("sign").and_then(|v| v.as_bool()).unwrap_or(false);
            if self_signed {
                manifest.sign(&key).map_err(|e| e.to_string())?;
            }
            let host_version = input
                .get("host_version")
                .and_then(|v| v.as_str())
                .unwrap_or(env!("CARGO_PKG_VERSION"));
            let capabilities: Vec<fs_plugins::Capability> = input
                .get("capabilities")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_else(|| {
                    vec![
                        fs_plugins::Capability::ReadFiles,
                        fs_plugins::Capability::Reporting,
                        fs_plugins::Capability::UiExtension,
                    ]
                });
            let host = fs_plugins::HostContext::new(host_version, capabilities);
            let report =
                fs_plugins::verify_manifest(&manifest, &host, &key).map_err(|e| e.to_string())?;
            let mut output = serde_json::to_value(report).map_err(|e| e.to_string())?;
            if let Some(map) = output.as_object_mut() {
                map.insert("self_signed".into(), serde_json::json!(self_signed));
            }
            Ok(output)
        }
        "plugin-plan" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let key = input
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("fablescope-dev-key")
                .as_bytes()
                .to_vec();
            let host_version = input
                .get("host_version")
                .and_then(|v| v.as_str())
                .unwrap_or(env!("CARGO_PKG_VERSION"));
            let capabilities: Vec<fs_plugins::Capability> = input
                .get("capabilities")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_else(|| {
                    vec![
                        fs_plugins::Capability::ReadFiles,
                        fs_plugins::Capability::Reporting,
                        fs_plugins::Capability::UiExtension,
                    ]
                });
            let host = fs_plugins::HostContext::new(host_version, capabilities);
            let mut registry = fs_plugins::PluginRegistry::new(host, key.clone());
            let manifests: Vec<fs_plugins::PluginManifest> = input
                .get("manifests")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            // A planning pass never signs a manifest on the operator's behalf.
            // Unsigned or wrongly signed manifests fail registration.
            for manifest in manifests {
                registry.register(manifest).map_err(|e| e.to_string())?;
            }
            let enabled: Vec<String> = input
                .get("enable")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            for id in enabled {
                registry.enable(&id).map_err(|e| e.to_string())?;
            }
            Ok(serde_json::json!({
                "plugins": registry.list(),
                "plan": registry.build_plan(),
                "audit": registry.audit(),
            }))
        }
        "broker-demo" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let key = input
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("fablescope-dev-key")
                .as_bytes()
                .to_vec();
            let policy: fs_distributed::BrokerPolicy = input
                .get("policy")
                .map(|v| serde_json::from_value(v.clone()).map_err(|e| e.to_string()))
                .transpose()?
                .unwrap_or_default();
            let mut broker = fs_distributed::Broker::with_policy(key, policy);
            let now_ms = input.get("now_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            let worker_id: fs_distributed::WorkerId = input
                .get("worker_id")
                .and_then(|v| v.as_str())
                .unwrap_or("worker-1")
                .into();
            let registrations: Vec<fs_distributed::WorkerRegistration> = serde_json::from_value(
                input
                    .get("workers")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([])),
            )
            .map_err(|e| e.to_string())?;
            let has_worker = registrations.iter().any(|r| r.worker_id == worker_id);
            for registration in registrations {
                broker.register(registration).map_err(|e| e.to_string())?;
            }
            if !has_worker {
                broker
                    .register(fs_distributed::WorkerRegistration::new(
                        worker_id.clone(),
                        "cli-demo",
                        [
                            fs_distributed::WorkerCapability::Http,
                            fs_distributed::WorkerCapability::Network,
                            fs_distributed::WorkerCapability::Browser,
                            fs_distributed::WorkerCapability::Wordlist,
                            fs_distributed::WorkerCapability::Parsing,
                            fs_distributed::WorkerCapability::Reporting,
                        ],
                        env!("CARGO_PKG_VERSION"),
                        now_ms,
                    ))
                    .map_err(|e| e.to_string())?;
            }
            let job_specs: Vec<serde_json::Value> = serde_json::from_value(
                input
                    .get("jobs")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([])),
            )
            .map_err(|e| e.to_string())?;
            for spec in job_specs {
                let envelope = fs_distributed::JobEnvelope::new(
                    spec.get("id")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| "broker-demo job requires id".to_string())?,
                    serde_json::from_value(
                        spec.get("required_capability")
                            .cloned()
                            .ok_or_else(|| "broker-demo job requires capability".to_string())?,
                    )
                    .map_err(|e| e.to_string())?,
                    spec.get("payload").and_then(|v| v.as_str()).unwrap_or("{}"),
                    spec.get("created_at_ms")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    broker.key(),
                );
                broker.enqueue(envelope).map_err(|e| e.to_string())?;
            }
            let claim = broker
                .claim(&worker_id, now_ms)
                .map_err(|e| e.to_string())?;
            let heartbeat = broker
                .heartbeat(fs_distributed::Heartbeat::new(
                    worker_id.clone(),
                    now_ms.saturating_add(1),
                    claim
                        .as_ref()
                        .map(|c| vec![c.lease.job_id.clone()])
                        .unwrap_or_default(),
                ))
                .map_err(|e| e.to_string())?;
            let ack = claim
                .as_ref()
                .map(|c| {
                    broker
                        .ack(&worker_id, &c.lease.job_id, now_ms.saturating_add(2))
                        .map_err(|e| e.to_string())
                })
                .transpose()?;
            let mut safe_claim = serde_json::to_value(&claim).map_err(|e| e.to_string())?;
            if let Some(payload) = safe_claim
                .get_mut("envelope")
                .and_then(|envelope| envelope.get_mut("payload"))
            {
                *payload = serde_json::json!(fs_tools::REDACTED_VALUE);
            }
            Ok(serde_json::json!({
                "claim": safe_claim,
                "heartbeat": heartbeat,
                "ack": ack,
                "stats": broker.stats(),
                "events": broker.events(),
            }))
        }
        "hardening-fuzz" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let seed = input.get("seed").and_then(|v| v.as_u64()).unwrap_or(7);
            let requested = match input.get("cases") {
                None => 64usize,
                Some(value) => usize::try_from(value.as_u64().ok_or_else(|| {
                    "hardening-fuzz cases must be a non-negative integer".to_string()
                })?)
                .map_err(|_| "hardening-fuzz cases is too large".to_string())?,
            };
            if requested == 0 {
                return Err("hardening-fuzz cases must be greater than zero".into());
            }
            let capped = requested > 10_000;
            let cases = requested.min(10_000);
            let summary = fs_hardening::fuzz_no_panics(seed, cases);
            Ok(serde_json::json!({
                "cases": summary.cases,
                "capped": capped,
                "checks": summary.checks,
                "rejected": summary.rejected,
                "failures": summary.failures,
                "ok": summary.is_ok(),
            }))
        }
        "installer-check" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let manifest_value = input
                .get("manifest")
                .ok_or_else(|| "installer-check requires manifest".to_string())?;
            let mut manifest = fs_hardening::InstallerManifest::new(
                manifest_value
                    .get("product")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                manifest_value
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
            for file in manifest_value
                .get("files")
                .and_then(|v| v.as_array())
                .unwrap_or(&Vec::new())
            {
                manifest = manifest.with_file(fs_hardening::InstallerFile::new(
                    file.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                    usize::try_from(file.get("min_bytes").and_then(|v| v.as_u64()).unwrap_or(0))
                        .map_err(|_| "installer-check min_bytes is too large".to_string())?,
                    file.get("sha256")
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                ));
            }
            for pattern in manifest_value
                .get("forbidden_patterns")
                .and_then(|v| v.as_array())
                .unwrap_or(&Vec::new())
                .iter()
                .filter_map(|v| v.as_str())
            {
                manifest = manifest.with_forbidden_pattern(pattern);
            }
            let artifacts: Vec<fs_hardening::InstallerArtifact> = input
                .get("artifacts")
                .and_then(|v| v.as_array())
                .unwrap_or(&Vec::new())
                .iter()
                .map(|item| -> Result<fs_hardening::InstallerArtifact, String> {
                    let path = item
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let bytes = if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                        text.as_bytes().to_vec()
                    } else if let Some(encoded) = item.get("bytes_hex").and_then(|v| v.as_str()) {
                        hex::decode(encoded)
                            .map_err(|e| format!("invalid bytes_hex for {path}: {e}"))?
                    } else {
                        Vec::new()
                    };
                    Ok(fs_hardening::InstallerArtifact::new(path, bytes))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let checks = fs_hardening::validate_installer(&manifest, &artifacts);
            let issues: Vec<String> = checks.iter().map(|c| c.to_string()).collect();
            Ok(serde_json::json!({ "ok": issues.is_empty(), "issues": issues }))
        }
        "db-plan" => {
            let mut input: serde_json::Value = parse_json(stdin_body)?;
            strip_nulls(&mut input);
            let kind = match input
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("postgres")
            {
                "postgres" | "postgresql" => fs_db::DbKind::Postgres,
                "mysql" => fs_db::DbKind::Mysql,
                other => return Err(format!("unsupported db kind: {other}")),
            };
            let mut config = fs_db::ExternalStoreConfig::new(
                kind,
                input
                    .get("dsn")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "db-plan requires dsn".to_string())?,
                input
                    .get("schema")
                    .and_then(|v| v.as_str())
                    .unwrap_or("fablescope"),
            );
            if input.get("require_tls").and_then(|v| v.as_bool()) == Some(false) {
                config = config.without_tls();
            }
            if input.get("explicit_approval").and_then(|v| v.as_bool()) == Some(true) {
                config = config.with_explicit_approval();
            }
            let gate = fs_db::ConnectionGate::new(
                input
                    .get("gate_approved")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
            );
            let plan = gate.authorize(&config).map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "kind": plan.kind.as_str(),
                "host": plan.host,
                "port": plan.port,
                "database": plan.database,
                "username": plan.username,
                "tls_mode": plan.tls_mode,
                "redacted_dsn": plan.redacted_dsn,
                "schema": plan.schema,
                "schema_sql": plan.schema_sql,
                "executes_sql": false,
            }))
        }
        "version" => {
            Ok(serde_json::json!({"name": "fablescope", "version": env!("CARGO_PKG_VERSION")}))
        }
        "help" | "-h" | "--help" => Ok(serde_json::Value::Null),
        other => Err(format!("unknown command: {other}\n\n{}", usage())),
    };

    result
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    if matches!(cmd, "help" | "-h" | "--help") {
        print!("{}", usage());
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(v) => {
            print_json(&v);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn version_returns_package_metadata() {
        let out = run_with_input(&args(&["version"]), "").unwrap();
        assert_eq!(out["name"], "fablescope");
        assert!(out["version"].as_str().is_some_and(|v| !v.is_empty()));
    }

    #[test]
    fn unknown_command_reports_error() {
        let err = run_with_input(&args(&["nope"]), "").unwrap_err();
        assert!(err.starts_with("unknown command"));
    }

    #[test]
    fn cvss_does_not_require_stdin() {
        let out = run_with_input(
            &args(&["cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]),
            "",
        )
        .unwrap();
        assert!(out["base_score"].as_f64().is_some_and(|score| score > 9.0));
    }

    #[test]
    fn json_commands_use_supplied_body() {
        let gate = run_with_input(&args(&["checklist-gate"]), "[]").unwrap();
        assert!(gate.is_object() || gate.is_array());

        let report = run_with_input(&args(&["report-export", "html"]), "[]").unwrap();
        let output = report["output"].as_str().unwrap_or_default();
        assert!(output.contains('<') && output.contains('>'));
    }

    #[test]
    fn invalid_json_is_reported() {
        let err = run_with_input(&args(&["wordlist-smart"]), "not-json").unwrap_err();
        assert!(err.contains("invalid JSON"));
    }

    #[test]
    fn secret_store_round_trip_redacts_values() {
        let path = std::env::temp_dir().join(format!(
            "fablescope-cli-secret-{}.json",
            uuid::Uuid::new_v4()
        ));
        let base = serde_json::json!({
            "path": path.to_string_lossy().to_string(),
            "passphrase": "local-pass",
        });
        let mut set = base.clone();
        set["action"] = serde_json::json!("set");
        set["label"] = serde_json::json!("api");
        set["value"] = serde_json::json!("s3cr3t");
        let stored = run_with_input(&args(&["secret-store"]), &set.to_string()).unwrap();
        assert_eq!(stored["stored"], true);

        let mut list = base.clone();
        list["action"] = serde_json::json!("list");
        let listed = run_with_input(&args(&["secret-store"]), &list.to_string()).unwrap();
        let rendered = listed.to_string();
        assert!(rendered.contains("api"));
        assert!(!rendered.contains("s3cr3t"));

        let mut delete = base.clone();
        delete["action"] = serde_json::json!("delete");
        delete["id"] = stored["reference"]["id"].clone();
        let deleted = run_with_input(&args(&["secret-store"]), &delete.to_string()).unwrap();
        assert_eq!(deleted["deleted"], true);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn delivery_review_returns_default_schedule() {
        let out = run_with_input(&args(&["delivery-review"]), "{}").unwrap();
        let delays = out["schedule"]["delays_ms"].as_array().unwrap();
        assert_eq!(delays.len(), 2);
        assert_eq!(delays[0], 0);
        assert_eq!(delays[1], 250);
    }

    #[test]
    fn plugin_verify_signs_and_checks_manifest() {
        let payload = serde_json::json!({
            "manifest": {
                "id": "demo",
                "name": "Demo",
                "version": "1.0.0",
                "min_host_version": "0.1.0",
                "max_host_version": null,
                "capabilities": ["reporting"],
                "signature": { "algorithm": "hmac-sha256", "digest": "" }
            },
            "sign": true
        });
        let out = run_with_input(&args(&["plugin-verify"]), &payload.to_string()).unwrap();
        assert_eq!(out["signature_valid"], true);
        assert_eq!(out["compatible"], true);
        assert_eq!(out["self_signed"], true);
    }

    #[test]
    fn broker_demo_is_offline() {
        let out = run_with_input(&args(&["broker-demo"]), "{}").unwrap();
        assert!(out["claim"].is_null());
        assert!(out["stats"].is_object());
    }

    #[test]
    fn hardening_and_installer_checks_are_local() {
        let fuzz = run_with_input(&args(&["hardening-fuzz"]), "{\"seed\":7,\"cases\":8}").unwrap();
        assert_eq!(fuzz["cases"], 8);
        assert_eq!(fuzz["ok"], true);

        let installer = run_with_input(
            &args(&["installer-check"]),
            "{\"manifest\":{\"product\":\"demo\",\"version\":\"1.0.0\",\"files\":[{\"path\":\"bin/demo\",\"min_bytes\":2}]},\"artifacts\":[{\"path\":\"bin/demo\",\"text\":\"ok\"}]}",
        )
        .unwrap();
        assert_eq!(installer["ok"], true);
    }

    #[test]
    fn db_plan_requires_both_approval_flags() {
        let denied = run_with_input(
            &args(&["db-plan"]),
            "{\"kind\":\"postgres\",\"dsn\":\"postgres://u:pw@localhost/db?sslmode=require\"}",
        )
        .unwrap_err();
        assert!(denied.contains("approval"));

        let plan = run_with_input(
            &args(&["db-plan"]),
            "{\"kind\":\"postgres\",\"dsn\":\"postgres://u:pw@localhost/db?sslmode=require\",\"gate_approved\":true,\"explicit_approval\":true}",
        )
        .unwrap();
        assert_eq!(plan["executes_sql"], false);
        assert!(
            plan["schema_sql"]
                .as_str()
                .is_some_and(|sql| sql.contains("CREATE"))
        );
    }

    #[test]
    fn net_scan_requires_persisted_authorization_before_network() {
        let db_path = std::env::temp_dir().join(format!("fs-cli-auth-{}.db", uuid::Uuid::new_v4()));
        let db = db_path.to_string_lossy().to_string();
        let project_id = uuid::Uuid::new_v4();
        let scope = fs_core::ScopePolicy {
            allow: vec!["example.com".into()],
            deny: Vec::new(),
        };
        let mut value = serde_json::to_value(fs_net::ScanPlan::new(
            project_id,
            scope,
            vec!["https://example.com".into()],
        ))
        .unwrap();
        value["db_path"] = serde_json::json!(db);
        let body = value.to_string();

        // No authorization record: fail before any scan is attempted.
        assert!(authorized_scan_plan(&body).is_err());

        let auth = serde_json::json!({
            "db_path": db,
            "project_id": project_id.to_string(),
            "allow": ["example.com"],
            "deny": [],
            "authorized_by": "client",
            "authorization_ref": "ROE-1",
        });
        let saved = run_with_input(&args(&["authorize-project"]), &auth.to_string()).unwrap();
        assert_eq!(saved["project_id"], project_id.to_string());
        assert!(authorized_scan_plan(&body).is_ok());

        value["targets"] = serde_json::json!(["https://elsewhere.invalid"]);
        assert!(authorized_scan_plan(&value.to_string()).is_err());

        let listed = run_with_input(
            &args(&["list-authorizations"]),
            &serde_json::json!({"db_path": db, "project_id": project_id.to_string()}).to_string(),
        )
        .unwrap();
        assert_eq!(listed.as_array().map(Vec::len), Some(1));

        let _ = std::fs::remove_file(&db_path);
    }

    #[test]
    fn stdin_import_commands_use_the_supplied_body() {
        let spec = r#"{"openapi":"3.0.0","info":{"title":"Spec title","version":"1"}}"#;
        let out = run_with_input(&args(&["spec-import"]), spec).unwrap();
        assert_eq!(out["title"], "Spec title");

        let dump = "alice::DOM:aaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:blob";
        let out = run_with_input(&args(&["ad-parse"]), dump).unwrap();
        assert!(out.to_string().contains("alice"));

        let nuclei = r#"{"template-id":"demo-template","matched-at":"http://localhost"}"#;
        let out = run_with_input(&args(&["import", "import.nuclei"]), nuclei).unwrap();
        assert!(out.to_string().contains("demo-template"));

        let xml = "<host>\n<address addr=\"10.0.0.1\"/>\n<port protocol=\"tcp\" portid=\"80\">\n<state state=\"open\"/>\n<service name=\"http\"/>\n</port>\n</host>";
        let out = run_with_input(&args(&["net-import"]), xml).unwrap();
        assert!(out.to_string().contains("10.0.0.1"));
    }

    #[test]
    fn plugin_verify_does_not_sign_an_unsigned_manifest_by_default() {
        let payload = serde_json::json!({
            "manifest": {
                "id": "evil",
                "name": "Evil",
                "version": "1.0.0",
                "min_host_version": "0.1.0",
                "capabilities": ["reporting"],
                "signature": { "algorithm": "hmac-sha256", "digest": "0000" }
            }
        });
        assert!(run_with_input(&args(&["plugin-verify"]), &payload.to_string()).is_err());

        let plan = serde_json::json!({
            "manifests": [{
                "id": "unsigned",
                "name": "Unsigned",
                "version": "1.0.0",
                "min_host_version": "0.1.0",
                "capabilities": ["reporting"],
                "signature": { "algorithm": "hmac-sha256", "digest": "" }
            }]
        });
        assert!(run_with_input(&args(&["plugin-plan"]), &plan.to_string()).is_err());
    }

    #[test]
    fn plugin_plan_accepts_explicitly_signed_manifest() {
        let mut manifest: fs_plugins::PluginManifest = serde_json::from_value(serde_json::json!({
            "id": "signed-demo",
            "name": "Signed Demo",
            "version": "1.0.0",
            "min_host_version": "0.1.0",
            "capabilities": ["reporting"],
            "signature": { "algorithm": "hmac-sha256", "digest": "" }
        }))
        .unwrap();
        manifest.sign(b"fablescope-dev-key").unwrap();
        let payload = serde_json::json!({
            "manifests": [manifest],
            "enable": ["signed-demo"],
        });
        let out = run_with_input(&args(&["plugin-plan"]), &payload.to_string()).unwrap();
        assert_eq!(out["plan"]["loaded_modules"], 0);
        assert_eq!(out["plan"]["execution_enabled"], false);
        assert_eq!(out["plan"]["planned"][0]["id"], "signed-demo");
    }

    #[test]
    fn approval_tokens_are_never_printed() {
        let payload = serde_json::json!({
            "risk": "high",
            "approval": {
                "id": "11111111-1111-4111-8111-111111111111",
                "scope": {
                    "job": {
                        "project_id": "22222222-2222-4222-8222-222222222222",
                        "job_id": "job-1"
                    }
                },
                "risk_tier": "high",
                "risk_acknowledged": true,
                "reason": "authorized test",
                "operator": "ops",
                "issued_at": "2020-01-01T00:00:00Z",
                "expires_at": "2099-01-01T00:00:00Z",
                "one_time_token": "SUPER-SECRET-ONE-TIME-TOKEN"
            }
        });
        let out = run_with_input(&args(&["tool-approval"]), &payload.to_string()).unwrap();
        let rendered = out.to_string();
        assert!(!rendered.contains("SUPER-SECRET-ONE-TIME-TOKEN"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn broker_demo_accepts_maximum_time_without_panicking() {
        let payload = r#"{"now_ms":18446744073709551615,"workers":[],"jobs":[]}"#;
        let out = run_with_input(&args(&["broker-demo"]), payload).unwrap();
        assert!(out["stats"].is_object());
    }

    #[test]
    fn malformed_hex_and_missing_record_are_rejected() {
        let hex = r#"{"manifest":{"product":"demo","version":"1.0.0","files":[]},"artifacts":[{"path":"bin/demo","bytes_hex":"zz-not-hex"}]}"#;
        assert!(
            run_with_input(&args(&["installer-check"]), hex)
                .unwrap_err()
                .contains("bytes_hex")
        );
        assert!(
            run_with_input(
                &args(&["delivery-review"]),
                r#"{"action":"claim","actor":"alice"}"#
            )
            .unwrap_err()
            .contains("requires record")
        );
    }

    #[test]
    fn null_fields_use_service_defaults() {
        let root = std::env::temp_dir().join("fablescope-cli-defaults-test");
        let sandbox_payload = serde_json::json!({
            "profile": null,
            "env": null,
            "executable": "ffuf",
            "isolation_root": root,
            "cwd": root.join("job"),
        });
        let sandbox =
            run_with_input(&args(&["tool-sandbox"]), &sandbox_payload.to_string()).unwrap();
        assert!(sandbox["env"].is_object());

        let delivery = run_with_input(&args(&["delivery-review"]), r#"{"policy":null}"#).unwrap();
        assert!(delivery["schedule"]["delays_ms"].is_array());
    }

    #[test]
    fn hardening_fuzz_rejects_invalid_case_counts() {
        assert!(
            run_with_input(&args(&["hardening-fuzz"]), r#"{"cases":0}"#)
                .unwrap_err()
                .contains("greater than zero")
        );
        assert!(
            run_with_input(&args(&["hardening-fuzz"]), r#"{"cases":-1}"#)
                .unwrap_err()
                .contains("non-negative")
        );
        let capped =
            run_with_input(&args(&["hardening-fuzz"]), r#"{"cases":20000,"seed":1}"#).unwrap();
        assert_eq!(capped["capped"], true);
        assert_eq!(capped["cases"], 10_000);
    }
}
