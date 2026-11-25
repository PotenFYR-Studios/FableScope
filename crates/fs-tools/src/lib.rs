use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::time::{Duration, timeout};
use uuid::Uuid;

pub mod approval;
pub mod codec;
pub mod credential_audit;
pub mod export;
pub mod hashid;
pub mod password;
pub mod profiles;
pub mod safety;

pub use approval::{
    ApprovalDecision, ApprovalGate, ApprovalScope, ApprovalTarget, CommandPlan, EvidenceRecord,
    OperatorApproval, REDACTED_VALUE, SandboxProfile, VettedBundle, VettedCatalog,
    generate_approval_token, is_sensitive_output_key, looks_like_secret, normalize_tool_output,
};
pub use codec::{Codec, decode as codec_decode, encode as codec_encode};
pub use credential_audit::{
    AttackMode, CredentialAuditJob, build_hashcat_args, build_john_args, parse_hashcat_potfile,
    parse_john_show, validate_extra_args,
};
pub use export::{CandidateExportFormat, export_candidates, export_csv, export_json, export_txt};
pub use hashid::{HashCandidate, best as identify_hash, identify as identify_hashes};
pub use password::{
    Candidate, PasswordPolicy, Provenance, estimate_entropy, generate as generate_passwords,
    generate_passphrase, mangle,
};
pub use profiles::{
    TemplateAction, TemplateAuditRecord, TemplateError, TemplateManager, ToolTemplate,
};
pub use safety::{
    ChecksumTarget, GateResult, ManifestValidation, ResourceLimits, RiskTier, RunAuditRecord,
    RunAuthorization, ToolRunPolicy, ToolVersion, default_env_allowlist, evaluate_risk_gate,
    parse_version_output, sanitize_env, sha256_hex, truncate_output, validate_manifest,
    verify_bundle_bytes, version_drift,
};

pub type Result<T> = std::result::Result<T, ToolError>;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("tool not found: {0}")]
    NotFound(String),
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("execution failed: {0}")]
    Execution(String),
    #[error("timeout after {0}ms")]
    Timeout(u64),
    #[error("network error: {0}")]
    Network(String),
    #[error("archive error: {0}")]
    Archive(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    PortableBundle,
    ManagedRuntime,
    SystemOverride,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Ready,
    Missing,
    Invalid,
    Unsupported,
    Override,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ToolBundleSource {
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub license: Option<String>,
    pub provenance: Option<String>,
    #[serde(default)]
    pub format: Option<String>, // "zip" | "raw"
}

pub fn current_platform_key() -> String {
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    };
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        std::env::consts::ARCH
    };
    format!("{os}-{arch}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub args: Vec<String>,
    pub checklist_ids: Vec<String>, // mapped OWASP/FableScope check IDs
    pub risk_tier: String,          // low/medium/high
    pub template_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: ToolKind,
    pub executable: String, // relative to bundle dir or absolute for override
    pub bundle: ToolBundleSource,
    #[serde(default)]
    pub platform_bundles: BTreeMap<String, ToolBundleSource>,
    pub supported_os: Vec<String>,
    pub profiles: BTreeMap<String, ToolProfile>,
}

impl ToolManifest {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() || self.name.trim().is_empty() {
            return Err(ToolError::InvalidManifest("id/name required".into()));
        }
        if self.executable.trim().is_empty() {
            return Err(ToolError::InvalidManifest("executable required".into()));
        }
        for (k, p) in &self.profiles {
            if k.trim().is_empty() || p.id.trim().is_empty() {
                return Err(ToolError::InvalidManifest("profile id required".into()));
            }
        }
        Ok(())
    }

    /// Strict, non-destructive schema/platform validation. The legacy
    /// `validate()` remains permissive for backward compatibility.
    pub fn validate_detailed(&self, platform_key: Option<&str>) -> safety::ManifestValidation {
        safety::validate_manifest(self, platform_key)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRunRequest {
    pub tool_id: String,
    pub profile: Option<String>,
    pub args: Vec<String>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    pub cwd: Option<PathBuf>,
    pub timeout_ms: u64,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRunResult {
    pub run_id: Uuid,
    pub tool_id: String,
    pub profile: Option<String>,
    pub args: Vec<String>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default)]
    pub check_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub artifact_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRecord {
    pub manifest: ToolManifest,
    pub status: ToolStatus,
    pub resolved_path: Option<PathBuf>,
    pub last_validated_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

pub struct ToolManager {
    tools_dir: PathBuf,
    artifacts_dir: PathBuf,
    records: BTreeMap<String, ToolRecord>,
    audit_log: Vec<RunAuditRecord>,
}

impl ToolManager {
    pub fn new(tools_dir: impl Into<PathBuf>, artifacts_dir: impl Into<PathBuf>) -> Self {
        Self {
            tools_dir: tools_dir.into(),
            artifacts_dir: artifacts_dir.into(),
            records: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    /// Append-only authorization decisions for guarded runs (including denials).
    pub fn audit_log(&self) -> &[RunAuditRecord] {
        &self.audit_log
    }

    /// Path used to cache a downloaded bundle for re-validation. Zip bundles
    /// hash the archive; raw bundles hash the extracted executable.
    pub fn bundle_path(&self, tool_id: &str, target: ChecksumTarget) -> PathBuf {
        let name = match target {
            ChecksumTarget::Archive => "bundle.zip",
            ChecksumTarget::Executable => "bundle.bin",
        };
        self.tools_dir.join(tool_id).join(name)
    }

    pub fn register(&mut self, manifest: ToolManifest) -> Result<()> {
        manifest.validate()?;
        let record = ToolRecord {
            status: ToolStatus::Missing,
            resolved_path: None,
            last_validated_at: None,
            last_error: None,
            manifest,
        };
        self.records.insert(record.manifest.id.clone(), record);
        Ok(())
    }

    pub fn list(&self) -> Vec<ToolRecord> {
        self.records.values().cloned().collect()
    }

    pub fn get(&self, id: &str) -> Option<&ToolRecord> {
        self.records.get(id)
    }

    pub fn resolve_path(&self, manifest: &ToolManifest) -> PathBuf {
        let p = PathBuf::from(&manifest.executable);
        if p.is_absolute() {
            p
        } else {
            self.tools_dir.join(&manifest.id).join(p)
        }
    }

    pub fn tools_dir(&self) -> &Path {
        &self.tools_dir
    }
    pub fn artifacts_dir(&self) -> &Path {
        &self.artifacts_dir
    }

    pub fn effective_bundle(&self, manifest: &ToolManifest) -> ToolBundleSource {
        let key = current_platform_key();
        manifest
            .platform_bundles
            .get(&key)
            .cloned()
            .unwrap_or_else(|| manifest.bundle.clone())
    }

    pub async fn provision(&mut self, id: &str) -> Result<ToolRecord> {
        let (manifest, dest) = {
            let rec = self
                .records
                .get(id)
                .ok_or_else(|| ToolError::NotFound(id.into()))?;
            (rec.manifest.clone(), self.tools_dir.join(&rec.manifest.id))
        };
        let bundle = self.effective_bundle(&manifest);
        if let Some(url) = bundle.url.clone() {
            tokio::fs::create_dir_all(&dest).await?;
            let resp = reqwest::get(&url)
                .await
                .map_err(|e| ToolError::Network(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(ToolError::Network(format!(
                    "download failed: {}",
                    resp.status()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| ToolError::Network(e.to_string()))?;
            // A zip bundle's SHA-256 covers the archive, a raw bundle's covers
            // the executable bytes. Keeping the declared target explicit avoids
            // hashing the wrong artifact during validation.
            verify_bundle_bytes(&bundle, &bytes, bundle.checksum_target())?;
            let fmt = bundle.format.clone().unwrap_or_else(|| {
                if url.ends_with(".zip") {
                    "zip".into()
                } else {
                    "raw".into()
                }
            });
            if fmt.eq_ignore_ascii_case("zip") {
                tokio::fs::write(self.bundle_path(id, ChecksumTarget::Archive), &bytes).await?;
                extract_zip(&bytes, &dest)?;
            } else {
                tokio::fs::write(self.bundle_path(id, ChecksumTarget::Executable), &bytes).await?;
                let exe = dest.join(&manifest.executable);
                if let Some(p) = exe.parent() {
                    tokio::fs::create_dir_all(p).await?;
                }
                let mut f = tokio::fs::File::create(&exe).await?;
                f.write_all(&bytes).await?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = tokio::fs::metadata(&exe).await?.permissions();
                    perms.set_mode(0o755);
                    tokio::fs::set_permissions(&exe, perms).await?;
                }
            }
        }
        self.detect(id).await
    }

    pub async fn detect(&mut self, id: &str) -> Result<ToolRecord> {
        let (path, kind) = {
            let record = self
                .records
                .get(id)
                .ok_or_else(|| ToolError::NotFound(id.into()))?;
            (
                self.resolve_path(&record.manifest),
                record.manifest.kind.clone(),
            )
        };
        let record = self
            .records
            .get_mut(id)
            .ok_or_else(|| ToolError::NotFound(id.into()))?;
        if path.exists() {
            record.status = match kind {
                ToolKind::SystemOverride => ToolStatus::Override,
                _ => ToolStatus::Ready,
            };
            record.resolved_path = Some(path);
            record.last_error = None;
        } else {
            record.status = ToolStatus::Missing;
            record.resolved_path = None;
            record.last_error = Some(format!("missing {}", path.display()));
        }
        Ok(record.clone())
    }

    pub async fn validate(&mut self, id: &str) -> Result<ToolRecord> {
        let record = self.detect(id).await?;
        let path = record
            .resolved_path
            .clone()
            .ok_or_else(|| ToolError::Validation("tool missing".into()))?;
        let bundle = self.effective_bundle(&record.manifest);
        let archive_bytes = if bundle.checksum_target() == ChecksumTarget::Archive {
            tokio::fs::read(self.bundle_path(id, ChecksumTarget::Archive))
                .await
                .ok()
        } else {
            None
        };
        let exe_bytes = tokio::fs::read(&path).await?;
        if let Err(err) = verify_installed_bundle(&bundle, archive_bytes.as_deref(), &exe_bytes) {
            let rec = self.records.get_mut(id).unwrap();
            rec.status = ToolStatus::Invalid;
            rec.last_error = Some(err.to_string());
            return Ok(rec.clone());
        }
        let dry = Command::new(&path)
            .arg("--version")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await;
        let ok = dry.is_ok();
        let rec = self.records.get_mut(id).unwrap();
        rec.last_validated_at = Some(Utc::now());
        if ok {
            if rec.status == ToolStatus::Missing {
                rec.status = ToolStatus::Ready;
            }
            rec.last_error = None;
        } else {
            rec.status = ToolStatus::Invalid;
            rec.last_error = Some("failed to execute for validation".into());
        }
        Ok(rec.clone())
    }

    /// Legacy entry point. Signature is unchanged; runs now use a sanitized
    /// environment and default output limits. For explicit authorization use
    /// [`ToolManager::run_guarded`].
    pub async fn run(&mut self, req: ToolRunRequest) -> Result<ToolRunResult> {
        self.run_with_policy(
            req,
            RunAuthorization::implicit_low(),
            ToolRunPolicy::default(),
        )
        .await
    }

    /// Run with an explicit risk-tier gate, reason, actor and audit record.
    pub async fn run_guarded(
        &mut self,
        req: ToolRunRequest,
        auth: RunAuthorization,
    ) -> Result<ToolRunResult> {
        self.run_with_policy(req, auth, ToolRunPolicy::default())
            .await
    }

    /// Fully configurable guarded run (environment allowlist + resource limits).
    pub async fn run_with_policy(
        &mut self,
        req: ToolRunRequest,
        auth: RunAuthorization,
        policy: ToolRunPolicy,
    ) -> Result<ToolRunResult> {
        let run_id = Uuid::new_v4();
        // Unknown/omitted profiles must not downgrade a tool to the tier the
        // caller claims. Use the selected profile's tier, otherwise the highest
        // tier declared by the manifest. Tools without risk metadata retain the
        // legacy behavior for compatibility.
        let manifest_max_tier = self.records.get(&req.tool_id).and_then(|record| {
            record
                .manifest
                .profiles
                .values()
                .filter_map(|profile| RiskTier::parse(&profile.risk_tier))
                .max()
        });
        let required_tier = req
            .profile
            .as_deref()
            .and_then(|profile| {
                self.records
                    .get(&req.tool_id)
                    .and_then(|r| r.manifest.profiles.get(profile))
            })
            .and_then(|p| RiskTier::parse(&p.risk_tier))
            .or(manifest_max_tier)
            .unwrap_or(auth.tier);
        let gate = evaluate_risk_gate(required_tier, Some(&auth));
        let audit = RunAuditRecord {
            run_id,
            at: Utc::now(),
            tool_id: req.tool_id.clone(),
            profile: req.profile.clone(),
            required_tier,
            authorization: Some(auth.clone()),
            allowed: gate.allowed,
            reason: gate.reason.clone(),
            project_id: req.project_id,
            check_id: req.check_id.clone(),
            correlation_id: req.correlation_id.clone(),
        };
        self.audit_log.push(audit.clone());
        if !gate.allowed {
            return Err(ToolError::Execution(format!(
                "risk gate denied: {}",
                gate.reason
            )));
        }

        let rec = self.detect(&req.tool_id).await?;
        let exe = rec
            .resolved_path
            .ok_or_else(|| ToolError::NotFound(req.tool_id.clone()))?;
        let started_at = Utc::now();
        let artifact_dir = self
            .artifacts_dir
            .join(&req.tool_id)
            .join(run_id.to_string());
        tokio::fs::create_dir_all(&artifact_dir).await?;

        let mut args = req.args.clone();
        if let Some(profile) = &req.profile {
            if let Some(tpl) = rec.manifest.profiles.get(profile) {
                let mut merged = tpl.args.clone();
                merged.extend(args);
                args = merged;
            }
        }

        let mut env = inherited_env(&policy.env_allowlist);
        env.extend(sanitize_env(&req.env, &policy.env_allowlist));
        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .envs(&env);
        if let Some(cwd) = &req.cwd {
            cmd.current_dir(cwd);
        }

        let timeout_ms = policy.limits.effective_timeout_ms(req.timeout_ms);
        let out = timeout(Duration::from_millis(timeout_ms), cmd.output())
            .await
            .map_err(|_| ToolError::Timeout(timeout_ms))?
            .map_err(ToolError::Io)?;
        let finished_at = Utc::now();
        let duration_ms = (finished_at - started_at).num_milliseconds().max(0) as u64;
        let stdout = truncate_output(&out.stdout, policy.limits.max_output_bytes);
        let stderr = truncate_output(&out.stderr, policy.limits.max_output_bytes);
        tokio::fs::write(artifact_dir.join("stdout.log"), &stdout).await?;
        tokio::fs::write(artifact_dir.join("stderr.log"), &stderr).await?;
        tokio::fs::write(
            artifact_dir.join("authorization.json"),
            serde_json::to_vec_pretty(&audit).unwrap_or_default(),
        )
        .await?;
        tokio::fs::write(
            artifact_dir.join("policy.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "limits": policy.limits,
                "env_keys": env.keys().collect::<Vec<_>>(),
            }))
            .unwrap_or_default(),
        )
        .await?;
        let result = ToolRunResult {
            run_id,
            tool_id: req.tool_id,
            profile: req.profile,
            args,
            project_id: req.project_id,
            check_id: req.check_id,
            correlation_id: req.correlation_id,
            status: out.status.code().unwrap_or(-1),
            stdout,
            stderr,
            started_at,
            finished_at,
            duration_ms,
            artifact_dir: artifact_dir.clone(),
        };
        tokio::fs::write(
            artifact_dir.join("result.json"),
            serde_json::to_vec_pretty(&result).unwrap_or_default(),
        )
        .await?;
        Ok(result)
    }
}

/// Verify the installed tool against its manifest using the correct artifact:
/// the cached archive for zip bundles, the executable for raw/override tools.
pub fn verify_installed_bundle(
    bundle: &ToolBundleSource,
    archive_bytes: Option<&[u8]>,
    executable_bytes: &[u8],
) -> Result<()> {
    match bundle.checksum_target() {
        ChecksumTarget::Archive => match archive_bytes {
            Some(bytes) => verify_bundle_bytes(bundle, bytes, ChecksumTarget::Archive),
            // No cached archive: skip re-verification (offline/last-known-good)
            // rather than mistakenly hashing the executable.
            None => Ok(()),
        },
        ChecksumTarget::Executable => {
            verify_bundle_bytes(bundle, executable_bytes, ChecksumTarget::Executable)
        }
    }
}

/// Inherit only allowlisted environment variables from the host process.
pub fn inherited_env(allowlist: &BTreeSet<String>) -> BTreeMap<String, String> {
    std::env::vars()
        .filter(|(key, _)| {
            allowlist
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(key))
                && !safety::is_sensitive_env_key(key)
        })
        .collect()
}

fn extract_zip(bytes: &[u8], dest: &Path) -> Result<()> {
    let reader = std::io::Cursor::new(bytes);
    let mut zip = zip::ZipArchive::new(reader).map_err(|e| ToolError::Archive(e.to_string()))?;
    for i in 0..zip.len() {
        let mut file = zip
            .by_index(i)
            .map_err(|e| ToolError::Archive(e.to_string()))?;
        let Some(enclosed) = file.enclosed_name() else {
            continue;
        };
        let outpath = dest.join(enclosed);
        if file.is_dir() {
            std::fs::create_dir_all(&outpath)?;
        } else {
            if let Some(p) = outpath.parent() {
                std::fs::create_dir_all(p)?;
            }
            let mut outfile = std::fs::File::create(&outpath)?;
            std::io::copy(&mut file, &mut outfile)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(mode) = file.unix_mode() {
                    std::fs::set_permissions(&outpath, std::fs::Permissions::from_mode(mode))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn register_detect_run_echo_like() {
        let tmp = std::env::temp_dir().join(format!("fs-tools-{}", Uuid::new_v4()));
        let tools_dir = tmp.join("tools");
        let artifacts = tmp.join("artifacts");
        tokio::fs::create_dir_all(&tools_dir).await.unwrap();
        let mut mgr = ToolManager::new(&tools_dir, &artifacts);
        // Use system cmd as override for test portability on Windows
        let cmd_path = if cfg!(windows) {
            "C:\\Windows\\System32\\cmd.exe"
        } else {
            "/bin/sh"
        };
        mgr.register(ToolManifest {
            id: "cmd".into(),
            name: "Cmd".into(),
            version: "test".into(),
            kind: ToolKind::SystemOverride,
            executable: cmd_path.into(),
            bundle: ToolBundleSource::default(),
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into()],
            profiles: BTreeMap::new(),
        })
        .unwrap();
        let rec = mgr.detect("cmd").await.unwrap();
        assert!(matches!(
            rec.status,
            ToolStatus::Override | ToolStatus::Ready
        ));
        let args = if cfg!(windows) {
            vec!["/C".into(), "echo".into(), "hello".into()]
        } else {
            vec!["-c".into(), "echo hello".into()]
        };
        let res = mgr
            .run(ToolRunRequest {
                tool_id: "cmd".into(),
                profile: None,
                args,
                project_id: None,
                check_id: None,
                correlation_id: None,
                cwd: None,
                timeout_ms: 10_000,
                env: BTreeMap::new(),
            })
            .await
            .unwrap();
        assert_eq!(res.status, 0);
        assert!(res.stdout.to_lowercase().contains("hello"));
    }

    #[tokio::test]
    async fn detect_missing() {
        let tmp = std::env::temp_dir().join(format!("fs-tools-{}", Uuid::new_v4()));
        let mut mgr = ToolManager::new(tmp.join("tools"), tmp.join("artifacts"));
        mgr.register(ToolManifest {
            id: "x".into(),
            name: "x".into(),
            version: "1".into(),
            kind: ToolKind::PortableBundle,
            executable: "x.exe".into(),
            bundle: ToolBundleSource::default(),
            platform_bundles: BTreeMap::new(),
            supported_os: vec![],
            profiles: BTreeMap::new(),
        })
        .unwrap();
        let rec = mgr.detect("x").await.unwrap();
        assert_eq!(rec.status, ToolStatus::Missing);
    }

    #[test]
    fn extract_zip_writes_files() {
        let mut buf = Vec::new();
        {
            let cursor = std::io::Cursor::new(&mut buf);
            let mut zip = zip::ZipWriter::new(cursor);
            let opts = zip::write::SimpleFileOptions::default();
            zip.start_file("tool/bin.txt", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"hello").unwrap();
            zip.finish().unwrap();
        }
        let tmp = std::env::temp_dir().join(format!("fs-tools-zip-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        extract_zip(&buf, &tmp).unwrap();
        let got = std::fs::read_to_string(tmp.join("tool/bin.txt")).unwrap();
        assert_eq!(got, "hello");
    }

    fn cmd_request(env: BTreeMap<String, String>) -> ToolRunRequest {
        let args = if cfg!(windows) {
            vec![
                "/C".into(),
                "echo".into(),
                "%FS_PROJECT_ID% %AWS_SECRET_ACCESS_KEY%".into(),
            ]
        } else {
            vec![
                "-c".into(),
                "echo $FS_PROJECT_ID $AWS_SECRET_ACCESS_KEY".into(),
            ]
        };
        ToolRunRequest {
            tool_id: "cmd".into(),
            profile: None,
            args,
            project_id: None,
            check_id: None,
            correlation_id: None,
            cwd: None,
            timeout_ms: 10_000,
            env,
        }
    }

    fn register_cmd(mgr: &mut ToolManager, profiles: BTreeMap<String, ToolProfile>) {
        let cmd_path = if cfg!(windows) {
            "C:\\Windows\\System32\\cmd.exe"
        } else {
            "/bin/sh"
        };
        mgr.register(ToolManifest {
            id: "cmd".into(),
            name: "Cmd".into(),
            version: "1.0.0".into(),
            kind: ToolKind::SystemOverride,
            executable: cmd_path.into(),
            bundle: ToolBundleSource::default(),
            platform_bundles: BTreeMap::new(),
            supported_os: vec!["windows".into(), "linux".into(), "macos".into()],
            profiles,
        })
        .unwrap();
    }

    #[tokio::test]
    async fn run_with_policy_sanitizes_environment() {
        let tmp = std::env::temp_dir().join(format!("fs-tools-env-{}", Uuid::new_v4()));
        let mut mgr = ToolManager::new(tmp.join("tools"), tmp.join("artifacts"));
        register_cmd(&mut mgr, BTreeMap::new());
        let env = BTreeMap::from([
            ("FS_PROJECT_ID".into(), "project-A".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "leak-me".into()),
        ]);
        let result = mgr
            .run_with_policy(
                cmd_request(env),
                RunAuthorization::implicit_low(),
                ToolRunPolicy::default(),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 0);
        assert!(result.stdout.contains("project-A"));
        assert!(!result.stdout.contains("leak-me"));
        let policy: serde_json::Value = serde_json::from_slice(
            &tokio::fs::read(result.artifact_dir.join("policy.json"))
                .await
                .unwrap(),
        )
        .unwrap();
        let keys = policy["env_keys"].as_array().unwrap();
        assert!(keys.iter().any(|k| k == "FS_PROJECT_ID"));
        assert!(!keys.iter().any(|k| k == "AWS_SECRET_ACCESS_KEY"));
    }

    #[tokio::test]
    async fn run_guarded_denies_unauthorized_medium_and_records_audit() {
        let tmp = std::env::temp_dir().join(format!("fs-tools-gate-{}", Uuid::new_v4()));
        let mut mgr = ToolManager::new(tmp.join("tools"), tmp.join("artifacts"));
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "medium".into(),
            ToolProfile {
                id: "medium".into(),
                name: "Medium".into(),
                description: "Requires authorization".into(),
                args: vec![],
                checklist_ids: vec!["FS-WEB-001".into()],
                risk_tier: "medium".into(),
                template_ids: vec![],
            },
        );
        register_cmd(&mut mgr, profiles);
        let auth = RunAuthorization::new(RiskTier::Low, true, "", "");
        let mut req = cmd_request(BTreeMap::new());
        req.profile = Some("medium".into());
        let denied = mgr.run_guarded(req, auth).await;
        assert!(denied.is_err());
        assert_eq!(mgr.audit_log().len(), 1);
        assert!(!mgr.audit_log()[0].allowed);
        assert_eq!(mgr.audit_log()[0].required_tier, RiskTier::Medium);

        let auth = RunAuthorization::new(RiskTier::Medium, true, "approved web test", "alice");
        let mut req = cmd_request(BTreeMap::new());
        req.profile = Some("medium".into());
        assert!(mgr.run_guarded(req, auth).await.is_ok());
        assert_eq!(mgr.audit_log().len(), 2);
        assert!(mgr.audit_log()[1].allowed);
    }

    #[tokio::test]
    async fn guarded_runs_use_manifest_risk_when_profile_is_omitted() {
        let tmp = std::env::temp_dir().join(format!("fs-tools-gate-{}", Uuid::new_v4()));
        let mut mgr = ToolManager::new(tmp.join("tools"), tmp.join("artifacts"));
        let profiles = BTreeMap::from([(
            "crack".into(),
            ToolProfile {
                id: "crack".into(),
                name: "Crack".into(),
                description: "High-risk operation".into(),
                args: vec![],
                checklist_ids: vec![],
                risk_tier: "high".into(),
                template_ids: vec![],
            },
        )]);
        register_cmd(&mut mgr, profiles);

        let low = RunAuthorization::new(RiskTier::Low, true, "claimed low", "alice");
        assert!(
            mgr.run_guarded(cmd_request(BTreeMap::new()), low)
                .await
                .is_err()
        );
        assert_eq!(mgr.audit_log()[0].required_tier, RiskTier::High);
        assert!(!mgr.audit_log()[0].allowed);

        let high = RunAuthorization::new(RiskTier::High, true, "approved audit", "alice");
        assert!(
            mgr.run_guarded(cmd_request(BTreeMap::new()), high)
                .await
                .is_ok()
        );
        assert!(mgr.audit_log()[1].allowed);
    }

    #[test]
    fn detailed_manifest_validation_selects_platform_bundle() {
        let platform = "windows-x86_64";
        let mut platform_bundles = BTreeMap::new();
        platform_bundles.insert(
            platform.to_string(),
            ToolBundleSource {
                url: Some("https://example.invalid/tool.zip".into()),
                sha256: Some(sha256_hex(b"archive")),
                format: Some("zip".into()),
                ..Default::default()
            },
        );
        let manifest = ToolManifest {
            id: "tool".into(),
            name: "Tool".into(),
            version: "v1.2.3".into(),
            kind: ToolKind::PortableBundle,
            executable: "tool.exe".into(),
            bundle: ToolBundleSource::default(),
            platform_bundles,
            supported_os: vec!["windows".into()],
            profiles: BTreeMap::new(),
        };
        let result = manifest.validate_detailed(Some(platform));
        assert!(result.valid, "{:?}", result.issues);
        assert_eq!(result.parsed_version.unwrap().to_string(), "1.2.3");
        assert_eq!(
            result.selected_bundle.unwrap().format.as_deref(),
            Some("zip")
        );
        assert!(
            manifest
                .validate_detailed(Some("linux-x86_64"))
                .issues
                .iter()
                .any(|i| i.contains("not in supported_os"))
        );

        let bad = ToolManifest {
            version: "garbage".into(),
            ..manifest
        };
        let result = bad.validate_detailed(Some(platform));
        assert!(!result.valid);
        assert!(
            result
                .issues
                .iter()
                .any(|i| i.contains("unparseable version"))
        );
    }

    #[test]
    fn installed_checksum_uses_archive_for_zip_bundles() {
        let zip_bytes = b"PK\x03\x04archive-bytes";
        let exe_bytes = b"extracted executable bytes";
        let zip_bundle = ToolBundleSource {
            sha256: Some(sha256_hex(zip_bytes)),
            format: Some("zip".into()),
            ..Default::default()
        };
        assert!(verify_installed_bundle(&zip_bundle, Some(zip_bytes), exe_bytes).is_ok());
        assert!(verify_installed_bundle(&zip_bundle, Some(exe_bytes), exe_bytes).is_err());
        assert!(verify_installed_bundle(&zip_bundle, None, exe_bytes).is_ok()); // no archive cached

        let raw_bundle = ToolBundleSource {
            sha256: Some(sha256_hex(exe_bytes)),
            format: Some("raw".into()),
            ..Default::default()
        };
        assert!(verify_installed_bundle(&raw_bundle, None, exe_bytes).is_ok());
        assert!(verify_installed_bundle(&raw_bundle, None, zip_bytes).is_err());
    }
}
