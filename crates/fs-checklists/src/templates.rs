//! Built-in OWASP-aligned checklist templates and instantiation helpers.
//!
//! Legacy `FS-WEB-*` / `FS-API-*` IDs are preserved in the minimal templates
//! so existing projects and call sites keep working; the richer templates use
//! their own stable IDs.

use fs_core::{ChecklistItem, OwaspRef};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistTemplate {
    pub id: String,
    pub name: String,
    /// web, api, mobile, cloud, ad, wifi
    pub domain: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub items: Vec<ChecklistTemplateItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistTemplateItem {
    pub check_id: String,
    pub title: String,
    pub description: String,
    pub owasp: Vec<OwaspRef>,
    pub default_tools: Vec<String>,
    pub default_profiles: Vec<String>,
    /// Critical checks participate in report/release gating.
    #[serde(default)]
    pub critical: bool,
}

fn reference(standard: &str, id: &str, title: &str) -> OwaspRef {
    OwaspRef {
        standard: standard.into(),
        id: id.into(),
        title: Some(title.into()),
    }
}

fn item(
    check_id: &str,
    title: &str,
    description: &str,
    owasp: Vec<OwaspRef>,
    tools: &[&str],
    profiles: &[&str],
    critical: bool,
) -> ChecklistTemplateItem {
    ChecklistTemplateItem {
        check_id: check_id.into(),
        title: title.into(),
        description: description.into(),
        owasp,
        default_tools: tools.iter().map(|t| (*t).into()).collect(),
        default_profiles: profiles.iter().map(|p| (*p).into()).collect(),
        critical,
    }
}

fn safe() -> Vec<&'static str> {
    vec!["safe"]
}

/// Legacy four-item web checklist (kept for compatibility).
pub fn builtin_web_minimal() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-web-minimal".into(),
        name: "OWASP Web Minimal".into(),
        domain: "web".into(),
        version: "1.0".into(),
        description: "Legacy minimal web checklist with stable FS-WEB IDs.".into(),
        items: vec![
            item(
                "FS-WEB-001",
                "Fingerprint web server and technologies",
                "Identify server, framework, headers",
                vec![reference("WSTG", "WSTG-INFO-02", "Fingerprint Web Server")],
                &["nmap", "httpx"],
                &safe(),
                false,
            ),
            item(
                "FS-WEB-002",
                "Check security headers and TLS config",
                "CSP, HSTS, XFO, TLS/ciphers",
                vec![reference(
                    "WSTG",
                    "WSTG-CONF-07",
                    "Test HTTP Strict Transport Security",
                )],
                &["nikto", "nuclei"],
                &safe(),
                false,
            ),
            item(
                "FS-WEB-003",
                "Test for SQL injection candidates",
                "Validate params/forms/API inputs safely",
                vec![reference("WSTG", "WSTG-INPV-05", "SQL Injection")],
                &["sqlmap"],
                &["detect-safe"],
                true,
            ),
            item(
                "FS-WEB-004",
                "Test for SSRF/OOB interactions",
                "Use public OOB provider with correlation IDs",
                vec![reference(
                    "WSTG",
                    "WSTG-INPV-19",
                    "Server-Side Request Forgery",
                )],
                &["nuclei"],
                &["oob-safe"],
                true,
            ),
        ],
    }
}

/// Legacy two-item API checklist (kept for compatibility).
pub fn builtin_api_minimal() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-api-minimal".into(),
        name: "OWASP API Minimal".into(),
        domain: "api".into(),
        version: "1.0".into(),
        description: "Legacy minimal API checklist with stable FS-API IDs.".into(),
        items: vec![
            item(
                "FS-API-001",
                "Inventory API endpoints and auth",
                "Enumerate endpoints and auth schemes",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API9:2023",
                    "Improper Inventory Management",
                )],
                &["httpx"],
                &safe(),
                false,
            ),
            item(
                "FS-API-002",
                "Test BOLA/IDOR candidates",
                "Object-level auth checks with scope/safety",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API1:2023",
                    "Broken Object Level Authorization",
                )],
                &["nuclei"],
                &safe(),
                true,
            ),
        ],
    }
}

/// Expanded web checklist aligned to OWASP WSTG categories.
pub fn builtin_web_wstg() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-wstg-web".into(),
        name: "OWASP WSTG Web".into(),
        domain: "web".into(),
        version: "4.2-subset".into(),
        description: "WSTG-aligned web checklist covering recon, config, identity, authz, sessions, input, errors, crypto and logic.".into(),
        items: vec![
            item("FS-WSTG-001", "Test information disclosure", "Review metadata, comments, banners and error pages for sensitive data.", vec![reference("WSTG", "WSTG-INFO-01", "Test Information Disclosure")], &["httpx", "nuclei"], &safe(), false),
            item("FS-WSTG-002", "Fingerprint web server", "Identify server product, version and exposed management interfaces.", vec![reference("WSTG", "WSTG-INFO-02", "Fingerprint Web Server")], &["nmap", "httpx"], &safe(), false),
            item("FS-WSTG-003", "Review webserver metafiles", "Check robots.txt, sitemap.xml, .well-known and metadata files.", vec![reference("WSTG", "WSTG-INFO-03", "Review Webserver Metafiles")], &["httpx"], &safe(), false),
            item("FS-WSTG-004", "Enumerate applications on webserver", "Map virtual hosts, ports and applications in scope.", vec![reference("WSTG", "WSTG-INFO-04", "Enumerate Applications on Webserver")], &["httpx", "nmap"], &safe(), false),
            item("FS-WSTG-005", "Review webpage content for information leakage", "Inspect HTML/JS for secrets, paths and internal identifiers.", vec![reference("WSTG", "WSTG-INFO-05", "Review Webpage Content for Information Leakage")], &["katana", "nuclei"], &safe(), false),
            item("FS-WSTG-006", "Identify application entry points", "Enumerate parameters, forms, headers and API calls.", vec![reference("WSTG", "WSTG-INFO-06", "Identify Application Entry Points")], &["katana", "httpx"], &safe(), false),
            item("FS-WSTG-007", "Map execution paths", "Trace multi-step flows and state transitions for business logic tests.", vec![reference("WSTG", "WSTG-INFO-07", "Map Execution Paths Through Application")], &["manual"], &["assisted"], false),
            item("FS-WSTG-008", "Fingerprint web application framework", "Detect framework, library and component versions.", vec![reference("WSTG", "WSTG-INFO-08", "Fingerprint Web Application Framework")], &["nuclei", "httpx"], &safe(), false),
            item("FS-WSTG-009", "Map application architecture", "Document client, server, storage and third-party boundaries.", vec![reference("WSTG", "WSTG-INFO-10", "Map Application Architecture")], &["manual"], &["assisted"], false),
            item("FS-WSTG-010", "Test network infrastructure configuration", "Review exposed services, trust boundaries and network ACLs.", vec![reference("WSTG", "WSTG-CONF-01", "Test Network Infrastructure Configuration")], &["nmap"], &safe(), false),
            item("FS-WSTG-011", "Test application platform configuration", "Check debug modes, default accounts and management consoles.", vec![reference("WSTG", "WSTG-CONF-02", "Test Application Platform Configuration")], &["nuclei"], &safe(), true),
            item("FS-WSTG-012", "Review old, backup and unreferenced files", "Probe for backups, source archives and stale endpoints.", vec![reference("WSTG", "WSTG-CONF-04", "Review Old, Backup and Unreferenced Files")], &["ffuf", "httpx"], &safe(), false),
            item("FS-WSTG-013", "Enumerate HTTP methods and XST", "Test allowed verbs, TRACE and method override behavior.", vec![reference("WSTG", "WSTG-CONF-05", "Enumerate HTTP Methods and XST")], &["nuclei"], &safe(), false),
            item("FS-WSTG-014", "Test HTTP headers", "Inspect headers for policy, caching and disclosure weaknesses.", vec![reference("WSTG", "WSTG-CONF-06", "Test HTTP Headers")], &["httpx", "nuclei"], &safe(), false),
            item("FS-WSTG-015", "Test HTTP Strict Transport Security", "Validate HSTS presence, max-age and preload scope.", vec![reference("WSTG", "WSTG-CONF-07", "Test HTTP Strict Transport Security")], &["nuclei"], &safe(), false),
            item("FS-WSTG-016", "Test for subdomain takeover", "Compare DNS/CNAME records with hosted service fingerprints.", vec![reference("WSTG", "WSTG-CONF-10", "Test for Subdomain Takeover")], &["dnsx", "httpx"], &safe(), true),
            item("FS-WSTG-017", "Test Content Security Policy", "Review CSP directives, sources and bypass indicators.", vec![reference("WSTG", "WSTG-CONF-12", "Test for Content Security Policy")], &["nuclei", "manual"], &safe(), false),
            item("FS-WSTG-018", "Test user registration and account provisioning", "Check enumeration, lifecycle and role assignment controls.", vec![reference("WSTG", "WSTG-IDNT-02", "Test User Registration Process"), reference("ASVS", "V2.1.1", "User Registration")], &["manual"], &["assisted"], false),
            item("FS-WSTG-019", "Test credentials over encrypted channel", "Verify login, reset and admin flows cannot leak credentials.", vec![reference("WSTG", "WSTG-ATHN-01", "Testing for Credentials Transported over an Encrypted Channel")], &["httpx", "manual"], &safe(), true),
            item("FS-WSTG-020", "Test weak lockout and password policy", "Assess lockout, rate limits, password complexity and reuse rules.", vec![reference("WSTG", "WSTG-ATHN-03", "Testing for Weak Lock Out Mechanism"), reference("ASVS", "V2.1.7", "Password Policy")], &["manual"], &["detect-safe"], true),
            item("FS-WSTG-021", "Test authentication bypass and reset flows", "Replay auth flows, reset tokens and alternative channels.", vec![reference("WSTG", "WSTG-ATHN-04", "Testing for Bypassing Authentication Schema")], &["manual"], &["assisted"], true),
            item("FS-WSTG-022", "Test authorization schema and IDOR", "Use role matrices and object ID mutation for BOLA/BFLA.", vec![reference("WSTG", "WSTG-ATHZ-02", "Testing for Bypassing Authorization Schema"), reference("WSTG", "WSTG-ATHZ-04", "Testing for Insecure Direct Object References")], &["nuclei", "manual"], &["authz-safe"], true),
            item("FS-WSTG-023", "Test privilege escalation", "Check horizontal and vertical privilege boundaries.", vec![reference("WSTG", "WSTG-ATHZ-03", "Testing for Privilege Escalation")], &["manual"], &["authz-safe"], true),
            item("FS-WSTG-024", "Test session cookies and fixation", "Inspect cookie flags, rotation, fixation and logout invalidation.", vec![reference("WSTG", "WSTG-SESS-02", "Testing for Cookies Attributes"), reference("WSTG", "WSTG-SESS-03", "Testing for Session Fixation")], &["manual", "nuclei"], &safe(), true),
            item("FS-WSTG-025", "Test CSRF and session timeout", "Validate anti-CSRF tokens and idle/absolute timeouts.", vec![reference("WSTG", "WSTG-SESS-05", "Testing for Cross Site Request Forgery"), reference("WSTG", "WSTG-SESS-07", "Test Session Timeout")], &["manual"], &safe(), true),
            item("FS-WSTG-026", "Test SQL injection candidates", "Use safe detection first; confirm only with explicit authorization.", vec![reference("WSTG", "WSTG-INPV-05", "SQL Injection")], &["sqlmap", "nuclei"], &["detect-safe"], true),
            item("FS-WSTG-027", "Test reflected and stored XSS", "Probe contexts with encoded payloads and DOM validation.", vec![reference("WSTG", "WSTG-INPV-01", "Testing for Reflected Cross Site Scripting"), reference("WSTG", "WSTG-INPV-02", "Testing for Stored Cross Site Scripting")], &["nuclei", "manual"], &safe(), true),
            item("FS-WSTG-028", "Test command and template injection", "Use non-destructive markers and differential responses.", vec![reference("WSTG", "WSTG-INPV-10", "Testing for Command Injection"), reference("WSTG", "WSTG-INPV-09", "Testing for Template Injection")], &["nuclei", "manual"], &["detect-safe"], true),
            item("FS-WSTG-029", "Test SSRF with public OOB correlation", "Validate server-side fetches using public OOB callbacks.", vec![reference("WSTG", "WSTG-INPV-19", "Server-Side Request Forgery")], &["nuclei", "oob"], &["oob-safe"], true),
            item("FS-WSTG-030", "Test XML, XXE and deserialization", "Use safe parsers and inert payloads; confirm with bounded impact.", vec![reference("WSTG", "WSTG-INPV-07", "Testing for XML Injection"), reference("WSTG", "WSTG-INPV-18", "Testing for Deserialization Vulnerabilities")], &["nuclei", "manual"], &["detect-safe"], true),
            item("FS-WSTG-031", "Test verbose errors and debug leaks", "Trigger controlled errors and normalize responses.", vec![reference("WSTG", "WSTG-ERR-01", "Testing for Error Handling")], &["nuclei", "manual"], &safe(), false),
            item("FS-WSTG-032", "Test business logic and rate limits", "Replay state transitions, race windows and abuse cases.", vec![reference("WSTG", "WSTG-BUSL-01", "Test Business Logic Data Validation")], &["manual"], &["assisted"], true),
        ],
    }
}

/// Reduced ASVS 4.0 verification checklist for web applications.
pub fn builtin_asvs_subset() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-asvs-subset".into(),
        name: "OWASP ASVS 4.0 Subset".into(),
        domain: "web".into(),
        version: "4.0-subset".into(),
        description: "Verification-focused subset used for depth and confidence tracking.".into(),
        items: vec![
            item(
                "FS-ASVS-001",
                "ASVS user registration controls",
                "Verify registration, uniqueness and enumeration resistance.",
                vec![reference("ASVS", "V2.1.1", "User Registration")],
                &["manual"],
                &["assisted"],
                false,
            ),
            item(
                "FS-ASVS-002",
                "ASVS password policy",
                "Verify length, complexity, breach checks and rotation.",
                vec![reference("ASVS", "V2.1.7", "Password Policy")],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-ASVS-003",
                "ASVS credential recovery",
                "Verify reset tokens, expiry and notification controls.",
                vec![reference("ASVS", "V2.4.1", "Password Recovery")],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-ASVS-004",
                "ASVS token session handling",
                "Verify session token generation, storage and renewal.",
                vec![reference("ASVS", "V3.2.1", "Token Generation")],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-ASVS-005",
                "ASVS cookie attributes",
                "Verify Secure, HttpOnly, SameSite and path/domain scope.",
                vec![reference("ASVS", "V3.4.1", "Cookies")],
                &["nuclei", "manual"],
                &safe(),
                true,
            ),
            item(
                "FS-ASVS-006",
                "ASVS access control",
                "Verify least privilege and object-level authorization.",
                vec![reference("ASVS", "V4.1.1", "Access Control")],
                &["manual"],
                &["authz-safe"],
                true,
            ),
            item(
                "FS-ASVS-007",
                "ASVS input validation",
                "Verify context-aware validation and sanitization.",
                vec![reference("ASVS", "V5.1.1", "Input Validation")],
                &["nuclei", "manual"],
                &safe(),
                true,
            ),
            item(
                "FS-ASVS-008",
                "ASVS output encoding",
                "Verify encoding for HTML, JS, URL and attribute contexts.",
                vec![reference("ASVS", "V5.2.1", "Output Encoding")],
                &["manual"],
                &safe(),
                true,
            ),
            item(
                "FS-ASVS-009",
                "ASVS cryptography at rest",
                "Verify approved algorithms and key management.",
                vec![reference("ASVS", "V6.2.1", "Algorithms")],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-ASVS-010",
                "ASVS error handling",
                "Verify generic errors and safe logging.",
                vec![reference("ASVS", "V7.2.1", "Error Handling")],
                &["nuclei", "manual"],
                &safe(),
                false,
            ),
            item(
                "FS-ASVS-011",
                "ASVS data protection",
                "Verify sensitive data handling, retention and redaction.",
                vec![reference("ASVS", "V8.3.1", "Sensitive Data")],
                &["manual"],
                &safe(),
                true,
            ),
            item(
                "FS-ASVS-012",
                "ASVS business logic limits",
                "Verify rate limits, workflow validation and abuse controls.",
                vec![reference("ASVS", "V11.1.1", "Business Logic")],
                &["manual"],
                &["assisted"],
                true,
            ),
        ],
    }
}

/// OWASP API Security Top 10 (2023) checklist.
pub fn builtin_api_top10_2023() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-api-top10-2023".into(),
        name: "OWASP API Security Top 10 2023".into(),
        domain: "api".into(),
        version: "2023".into(),
        description: "All ten OWASP API Security Top 10 categories as executable check items."
            .into(),
        items: vec![
            item(
                "FS-API-T10-001",
                "Broken Object Level Authorization",
                "Mutate object identifiers across users and tenants.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API1:2023",
                    "Broken Object Level Authorization",
                )],
                &["nuclei", "manual"],
                &["authz-safe"],
                true,
            ),
            item(
                "FS-API-T10-002",
                "Broken Authentication",
                "Test token validation, replay, expiry and auth flows.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API2:2023",
                    "Broken Authentication",
                )],
                &["manual", "nuclei"],
                &safe(),
                true,
            ),
            item(
                "FS-API-T10-003",
                "Broken Object Property Level Authorization",
                "Probe hidden properties and mass assignment.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API3:2023",
                    "Broken Object Property Level Authorization",
                )],
                &["manual"],
                &["authz-safe"],
                true,
            ),
            item(
                "FS-API-T10-004",
                "Unrestricted Resource Consumption",
                "Test rate limits, pagination and payload-size controls safely.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API4:2023",
                    "Unrestricted Resource Consumption",
                )],
                &["manual"],
                &["rate-safe"],
                true,
            ),
            item(
                "FS-API-T10-005",
                "Broken Function Level Authorization",
                "Switch verbs, paths and roles to test function access.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API5:2023",
                    "Broken Function Level Authorization",
                )],
                &["manual", "nuclei"],
                &["authz-safe"],
                true,
            ),
            item(
                "FS-API-T10-006",
                "Unrestricted Access to Sensitive Business Flows",
                "Review automated access to high-value workflows.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API6:2023",
                    "Unrestricted Access to Sensitive Business Flows",
                )],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-API-T10-007",
                "Server Side Request Forgery",
                "Use public OOB correlation for URL-parameter fetches.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API7:2023",
                    "Server Side Request Forgery",
                )],
                &["nuclei", "oob"],
                &["oob-safe"],
                true,
            ),
            item(
                "FS-API-T10-008",
                "Security Misconfiguration",
                "Check CORS, headers, verbose errors and debug endpoints.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API8:2023",
                    "Security Misconfiguration",
                )],
                &["nuclei", "httpx"],
                &safe(),
                false,
            ),
            item(
                "FS-API-T10-009",
                "Improper Inventory Management",
                "Compare documented specs with discovered endpoints and versions.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API9:2023",
                    "Improper Inventory Management",
                )],
                &["httpx", "katana"],
                &safe(),
                false,
            ),
            item(
                "FS-API-T10-010",
                "Unsafe Consumption of APIs",
                "Review third-party API trust, validation and data flows.",
                vec![reference(
                    "OWASP_API_TOP10",
                    "API10:2023",
                    "Unsafe Consumption of APIs",
                )],
                &["manual"],
                &["assisted"],
                false,
            ),
        ],
    }
}

/// MASVS verification subset for mobile applications.
pub fn builtin_masvs_subset() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-masvs-subset".into(),
        name: "OWASP MASVS Subset".into(),
        domain: "mobile".into(),
        version: "2.1-subset".into(),
        description:
            "Mobile verification controls for storage, crypto, auth, network and resilience.".into(),
        items: vec![
            item(
                "FS-MASVS-001",
                "MASVS storage of sensitive data",
                "Verify no secrets in local storage, logs or backups.",
                vec![reference(
                    "MASVS",
                    "MASVS-STORAGE-1",
                    "Sensitive Data Storage",
                )],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASVS-002",
                "MASVS cryptography",
                "Verify approved algorithms and platform keystore usage.",
                vec![reference("MASVS", "MASVS-CRYPTO-1", "Cryptography")],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASVS-003",
                "MASVS authentication",
                "Verify local auth, biometrics and session lifecycle.",
                vec![reference("MASVS", "MASVS-AUTH-1", "Authentication")],
                &["manual"],
                &["assisted"],
                true,
            ),
            item(
                "FS-MASVS-004",
                "MASVS network communication",
                "Verify TLS, hostname validation and certificate pinning.",
                vec![reference(
                    "MASVS",
                    "MASVS-NETWORK-1",
                    "Network Communication",
                )],
                &["manual", "mobsf"],
                &["proxy-safe"],
                true,
            ),
            item(
                "FS-MASVS-005",
                "MASVS platform interaction",
                "Verify permissions, intents and exported components.",
                vec![reference(
                    "MASVS",
                    "MASVS-PLATFORM-1",
                    "Platform Interaction",
                )],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASVS-006",
                "MASVS resilience and code quality",
                "Verify debug flags, obfuscation and tamper signals.",
                vec![reference("MASVS", "MASVS-RESILIENCE-1", "Resilience")],
                &["manual", "mobsf"],
                &["static"],
                false,
            ),
        ],
    }
}

/// MASTG test-case subset for mobile applications.
pub fn builtin_mastg_subset() -> ChecklistTemplate {
    ChecklistTemplate {
        id: "owasp-mastg-subset".into(),
        name: "OWASP MASTG Subset".into(),
        domain: "mobile".into(),
        version: "1.0-subset".into(),
        description: "MASTG test cases linked to MASVS controls for static and dynamic workflows."
            .into(),
        items: vec![
            item(
                "FS-MASTG-001",
                "MASTG AndroidManifest review",
                "Inspect manifest for permissions, exported components and debug flags.",
                vec![
                    reference("MASTG", "MASTG-TECH-0001", "AndroidManifest Analysis"),
                    reference("MASVS", "MASVS-PLATFORM-1", "Platform Interaction"),
                ],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASTG-002",
                "MASTG local storage inspection",
                "Inspect app data, logs and backups for sensitive values.",
                vec![reference("MASTG", "MASTG-TEST-0101", "Data Storage")],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASTG-003",
                "MASTG hardcoded secrets",
                "Scan binaries and resources for keys, tokens and credentials.",
                vec![reference("MASTG", "MASTG-TEST-0201", "Hardcoded Secrets")],
                &["manual", "mobsf"],
                &["static"],
                true,
            ),
            item(
                "FS-MASTG-004",
                "MASTG WebView configuration",
                "Review JavaScript bridges, file access and mixed content.",
                vec![reference(
                    "MASTG",
                    "MASTG-TEST-0204",
                    "WebView Configuration",
                )],
                &["manual"],
                &["static"],
                true,
            ),
            item(
                "FS-MASTG-005",
                "MASTG TLS and pinning",
                "Validate cleartext traffic, hostname checks and pinning behavior.",
                vec![reference(
                    "MASTG",
                    "MASTG-TEST-0011",
                    "Network Communication",
                )],
                &["manual"],
                &["proxy-safe"],
                true,
            ),
            item(
                "FS-MASTG-006",
                "MASTG deep link and IPC fuzzing",
                "Exercise deeplinks and exported components with benign inputs.",
                vec![reference("MASTG", "MASTG-TEST-0202", "Deep Links and IPC")],
                &["manual"],
                &["assisted"],
                false,
            ),
        ],
    }
}

/// All built-in templates, with legacy templates first.
pub fn builtin_templates() -> Vec<ChecklistTemplate> {
    vec![
        builtin_web_minimal(),
        builtin_api_minimal(),
        builtin_web_wstg(),
        builtin_asvs_subset(),
        builtin_api_top10_2023(),
        builtin_masvs_subset(),
        builtin_mastg_subset(),
    ]
}

pub fn template_by_id(id: &str) -> Option<ChecklistTemplate> {
    builtin_templates().into_iter().find(|t| t.id == id)
}

pub fn template_ids() -> Vec<String> {
    builtin_templates().into_iter().map(|t| t.id).collect()
}

pub fn check_count() -> usize {
    builtin_templates().iter().map(|t| t.items.len()).sum()
}

pub fn all_check_ids() -> Vec<String> {
    builtin_templates()
        .iter()
        .flat_map(|t| t.items.iter().map(|i| i.check_id.clone()))
        .collect()
}

/// Critical check IDs across all built-in templates.
pub fn critical_check_ids() -> Vec<String> {
    critical_check_ids_for(&builtin_templates())
}

pub fn critical_check_ids_for(templates: &[ChecklistTemplate]) -> Vec<String> {
    let mut ids: Vec<String> = templates
        .iter()
        .flat_map(|t| {
            t.items
                .iter()
                .filter(|i| i.critical)
                .map(|i| i.check_id.clone())
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Instantiate a template as project checklist items.
pub fn instantiate(template: &ChecklistTemplate, project_id: Uuid) -> Vec<ChecklistItem> {
    template
        .items
        .iter()
        .map(|i| {
            let mut item = ChecklistItem::new(project_id, &i.check_id, &i.title);
            item.owasp = i.owasp.clone();
            item
        })
        .collect()
}

pub fn template_for_check(check_id: &str) -> Option<ChecklistTemplateItem> {
    builtin_templates()
        .iter()
        .flat_map(|t| t.items.iter())
        .find(|i| i.check_id == check_id)
        .cloned()
}

pub fn owasp_refs_for_check(check_id: &str) -> Vec<OwaspRef> {
    template_for_check(check_id)
        .map(|i| i.owasp)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_templates_have_unique_ids_and_expected_coverage() {
        let templates = builtin_templates();
        assert_eq!(templates.len(), 7);
        assert_eq!(template_ids().len(), templates.len());
        let ids = all_check_ids();
        let mut unique = ids.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(ids.len(), unique.len(), "check IDs must be unique");
        assert!(builtin_web_wstg().items.len() >= 20);
        assert_eq!(builtin_api_top10_2023().items.len(), 10);
        assert!(check_count() >= 70);
        assert!(!critical_check_ids().is_empty());
    }

    #[test]
    fn legacy_and_new_checks_resolve_with_owasp_refs() {
        let legacy = template_for_check("FS-WEB-003").expect("legacy web check");
        assert!(legacy.critical);
        assert_eq!(legacy.owasp[0].id, "WSTG-INPV-05");
        let api = template_for_check("FS-API-002").expect("legacy API check");
        assert_eq!(api.owasp[0].standard, "OWASP_API_TOP10");
        let wstg = template_for_check("FS-WSTG-029").expect("WSTG check");
        assert!(wstg.default_tools.iter().any(|t| t == "oob"));
        assert_eq!(owasp_refs_for_check("FS-API-T10-010")[0].id, "API10:2023");
        assert!(template_by_id("owasp-mastg-subset").is_some());
        assert!(template_for_check("does-not-exist").is_none());
    }

    #[test]
    fn instantiate_keeps_owasp_mapping_and_default_status() {
        let template = builtin_web_wstg();
        let items = instantiate(&template, Uuid::new_v4());
        assert_eq!(items.len(), template.items.len());
        assert_eq!(items[0].check_id, "FS-WSTG-001");
        assert_eq!(items[0].status, fs_core::CheckStatus::NotStarted);
        assert!(!items[0].owasp.is_empty());
        assert!(items[0].finding_id.is_none());
    }
}
