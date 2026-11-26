# FableScope Security Review (working document)

This is a concise engineering review of the current offline-first design, not a
production security certification, penetration test, or compliance audit. No
claim is made that the project is safe for hostile multi-tenant deployment.

## Threat model

Assets: engagement scope definitions, discovered targets/evidence, findings and
reports, credentials/tokens referenced by adapters, and local workspace state.

Relevant adversaries and failure modes:

| Threat | Example | Primary concern |
| --- | --- | --- |
| Out-of-scope activity | Malformed scope entry, wildcard or CIDR misparse | Unauthorized scanning/navigation |
| Credential leakage | Tokens in JSON payloads, headers, logs, exported reports | Secret disclosure |
| Unauthorized execution | Expired/revoked authorization, gated modules invoked directly | Action without approval |
| Malicious input data | Hostile JSON, wordlist lines, installer manifests | Panics, path traversal, tampered payloads |
| Local process / misconfiguration | Remote API bind, plaintext DSN, permissive egress | Local privilege abuse or data exfiltration |
| Supply-chain / operator error | Unverified installer, unreviewed external database | Running untrusted artifacts or storing data off-host |

Anything that requires live network access or destructive action is expected to
stay behind an explicit, per-engagement authorization decision made by the
operator.

## Current mitigations

* **Scope checks.** `fs-core::ScopePolicy` applies allow/deny matching (deny
  wins) and `AuthorizationRecord::assert_active` rejects expired or revoked
  authorizations before scope evaluation. `fs-http::HttpPolicy` checks scope
  before constructing a request and offers a `local_only` profile that blocks
  non-loopback targets; `fs-browser` re-checks scope before replay steps.
* **Redaction.** `fs-config::redact_value` masks sensitive JSON keys and
  credential-like strings; `fs-http::redact_headers` and evidence helpers scrub
  headers; `fs-ai` and `fs-reporting` include redaction paths before export.
  `fs-db` plans carry only a redacted DSN, never a password.
* **Authorization gates.** Offline analysis is separate from execution:
  wireless/credential-audit and red-team/checklist helpers produce reviewed
  plans and require explicit authorization flags; `fs-db::ConnectionGate`
  requires *both* a gate flag and a per-configuration approval flag before it
  will even render a connection plan, and never connects. Desktop live probes,
  scans/checks, web fetches, fuzzing, crawls and optional cloud/subdomain
  probing call `fs-storage::assert_authorized_targets`, which is fail-closed
  (missing project, empty target set, expired/revoked record, blank allow list,
  or any out-of-scope target denies the whole batch). CLI `net-scan` uses the
  same check against a local SQLite authorization store and opens no socket
  without a matching active record. Desktop tool runs require an explicit,
  non-blank `RunAuthorization`; the required risk tier comes from the selected
  profile or the highest tier declared by the manifest, so a caller cannot
  downgrade a high-risk tool by claiming "low" or omitting the profile. Implicit
  low-risk runs and implicit provisioning are no longer used by host commands,
  and bundle provisioning requires an explicit confirmation flag.
* **Bounded bus.** `fs-bus::EventBus` uses bounded channels/history with
  configurable backpressure (`DropOldest` / `Error`) and metrics, and
  `JobManager` limits concurrent jobs.
* **Loopback API.** `fs-api` defaults to `127.0.0.1:4317`, caps request/header
  sizes, uses a bearer token, and requires `allow_remote = true` plus a
  non-empty token for any non-loopback bind.
* **Local-only AI.** `fs-ai` provider policy defaults to local-only and refuses
  egress (including for remote OpenAI-compatible/Ollama-style endpoints)
  unless explicitly permitted.
* **Hardening tooling.** `fs-hardening` provides deterministic seeded
  corpora and checks for scope strings, JSON payloads and wordlist lines,
  installer manifest validation (required files, minimum sizes, SHA-256
  checksums, forbidden path patterns), and a dependency-free timing helper.
  These are offline validation aids; they do not enforce policy at runtime.
* **Secret storage.** `fs-secrets::FileSecretStore` encrypts the vault with
  AES-256-GCM using a fresh random salt/nonce per write and PBKDF2-HMAC-SHA256
  key derivation (at least 100,000 iterations, parameters authenticated). Writes
  use a same-directory temp file plus atomic rename. CLI and desktop `get`/`list`
  paths return redacted descriptors only, mutations append a bounded audit
  trail, and read-only operations never rewrite the vault.
* **Plugin and broker surfaces.** `fs-plugins` verifies HMAC-SHA256 manifests,
  host-version ranges, and explicitly granted capabilities before producing a
  load plan; it loads no plugin code. `fs-distributed` signs job envelopes and
  models leases/heartbeats/acks in memory with no network transport.
* **Delivery review.** `fs-integrations::DeliveryPolicy` uses integer-only,
  capped backoff and `DeliveryReview` records legal state transitions with an
  actor and note; no delivery is sent from these helpers.

## Residual risks

* Scope matching is conservative string/prefix/CIDR logic, not full DNS or URL
  canonicalization; redirects, aliases, IPv6 and domain fronting need operator
  review. Fuzz corpora show absence of sampled failures, not absence of bugs.
* Redaction is heuristic. Unusual key names, encoded secrets, free-text notes
  or binary evidence may still contain sensitive data.
* Gated modules are not sandboxed. Once an operator supplies approval, the
  surrounding host process still has its normal filesystem/process privileges.
* The local API is only as strong as its token and bind configuration; any
  local user or malware on the host may be able to reach a loopback listener.
* External database support is planning-only here: TLS requirements and schema
  rendering are checked, but certificate validation, migrations, backups and
  access control belong to the deployment, not this crate.
* Installer validation verifies declared artifacts against a manifest; it does
  not establish that the manifest itself came from a trusted source or that an
  installed binary behaves as described.
* Plugins, adapters and external tools can widen the effective attack surface;
  this review does not cover their third-party dependencies.
* PBKDF2-HMAC-SHA256 is not a memory-hard KDF. Use a long unique passphrase,
  restrict file permissions, and do not treat the vault as a replacement for an
  OS keychain or HSM. Vault files written by earlier versions are not readable
  by the current format.
* Plugin verification uses a caller-supplied HMAC key, not a public-key trust
  chain. Key distribution, revocation, and provenance are operator
  responsibilities; a valid signature alone does not establish trust. CLI and
  desktop `verify`/`plan` paths never sign a manifest implicitly; the explicit
  `sign: true` option is a fixture-generation aid only.
* The distributed broker is an offline protocol simulator. A future transport
  must add peer authentication, replay protection, clock/timestamp validation,
  and lease revocation before any real workers are attached.

## Operator responsibilities

1. Record a written authorization with an explicit scope and expiry; keep deny
   entries current and verify targets before enabling any execution adapter.
2. Keep the management API on loopback; if remote access is unavoidable, use a
   strong unique token, a protected network and reviewed `allow_remote` config.
3. Leave AI providers local-only unless egress is specifically approved; never
   paste credentials or customer data into untrusted models.
4. Review generated plans (including `fs-db` plans) before execution; enable
   TLS with verified certificates, restrict database accounts to least
   privilege, and store DSN passwords outside exported workspace files.
5. Validate installer manifests and checksums from a trusted channel; reject
   forbidden paths and unexpected files rather than ignoring findings.
6. Treat all exported reports/evidence as potentially sensitive: review
   redaction, encrypt storage, and control retention and sharing.
7. Isolate engagements, rotate credentials, and keep the OS, Rust toolchain
   and third-party dependencies patched.

## Desktop webview surface (v1.0)

The UI runs in the system webview from bundled local assets only.

* **Strict CSP.** `app.security.csp` allows `script-src 'self'`,
  `style-src 'self' 'unsafe-inline'` (the UI sets element styles and ships one
  stylesheet), `img-src 'self' data:`, `connect-src 'self' ipc:
  http://ipc.localhost` for the Tauri IPC bridge, and `frame-src blob:` for the
  in-app HTML report preview. `object-src`, `base-uri` and `form-action` are
  disabled. There is no `unsafe-eval`.
* **No remote assets.** No CDN, webfont fetch, or analytics call is made; the
  design system is hand-written CSS and the icons are an inline SVG sprite.
* **No HTML injection from data.** Results render through DOM construction
  (`textContent`, `setAttribute`); `innerHTML` is used only to clear containers
  and inject static icon markup, never with backend data. A hostile payload or
  response body therefore cannot become markup. The only HTML rendered as HTML
  is a report the operator explicitly generated, and it is isolated in a
  `sandbox`ed blob iframe.
* **Bounded blast radius of the renderer.** The webview holds no credentials;
  every privileged action is a named IPC command that re-validates scope,
  authorization and risk tier in Rust, so a compromised renderer still cannot
  exceed the command surface it is granted.
* **Preview mode.** Opening the UI in a plain browser switches to a labelled
  fixture backend. It performs no filesystem or network work and states
  "preview (no backend)" in the shell; it is a design-review aid, not a
  supported operating mode.
