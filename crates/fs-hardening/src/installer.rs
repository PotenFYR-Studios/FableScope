//! Installer manifest validation: required files, minimum sizes, SHA-256
//! checksums and forbidden path patterns. Validation is pure data checking
//! except for the optional [`validate_installer_dir`] helper, which reads a
//! caller-supplied directory and never writes to it.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Path patterns that are refused even if a file of that name is present.
pub fn default_forbidden_patterns() -> Vec<String> {
    [
        "..",
        "/etc/",
        "/proc/",
        "/root/",
        "/.ssh/",
        "/.aws/",
        "/windows/",
        "\\?\\",
    ]
    .iter()
    .map(|pattern| (*pattern).to_string())
    .collect()
}

/// One required file in an installer manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerFile {
    pub path: String,
    pub min_bytes: usize,
    pub sha256: Option<String>,
}

impl InstallerFile {
    pub fn new(path: impl Into<String>, min_bytes: usize, sha256: Option<String>) -> Self {
        Self {
            path: path.into(),
            min_bytes,
            sha256,
        }
    }
}

/// Declarative description of what an installer package must contain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerManifest {
    pub product: String,
    pub version: String,
    pub files: Vec<InstallerFile>,
    pub forbidden_patterns: Vec<String>,
}

impl InstallerManifest {
    pub fn new(product: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            product: product.into(),
            version: version.into(),
            files: Vec::new(),
            forbidden_patterns: default_forbidden_patterns(),
        }
    }

    pub fn with_file(mut self, file: InstallerFile) -> Self {
        self.files.push(file);
        self
    }

    pub fn with_forbidden_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.forbidden_patterns.push(pattern.into());
        self
    }
}

/// Observed installer payload, keyed by manifest-relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerArtifact {
    pub path: String,
    pub bytes: Vec<u8>,
}

impl InstallerArtifact {
    pub fn new(path: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.into(),
            bytes: bytes.into(),
        }
    }
}

/// A single validation finding. An empty vector from [`validate_installer`]
/// means the installer passed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InstallerCheck {
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    #[error("forbidden path {path}: {pattern}")]
    ForbiddenPath { path: String, pattern: String },
    #[error("missing required file: {path}")]
    MissingFile { path: String },
    #[error("file {path} is too small: {actual_bytes} < {min_bytes}")]
    BelowMinSize {
        path: String,
        min_bytes: usize,
        actual_bytes: usize,
    },
    #[error("checksum mismatch for {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("could not read {path}: {message}")]
    ReadError { path: String, message: String },
}

fn forbidden_pattern_for(path: &str, patterns: &[String]) -> Option<String> {
    let normalized = path.to_ascii_lowercase().replace('\\', "/");
    if normalized.contains("..") {
        return Some("parent traversal".into());
    }
    if normalized.starts_with('/') {
        return Some("absolute path".into());
    }
    if normalized.as_bytes().get(1) == Some(&b':') {
        return Some("drive-qualified path".into());
    }
    if normalized.contains("//") {
        return Some("UNC or double-separator path".into());
    }
    for pattern in patterns {
        let needle = pattern.to_ascii_lowercase().replace('\\', "/");
        if !needle.is_empty() && normalized.contains(&needle) {
            return Some(pattern.clone());
        }
    }
    None
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates observed artifacts against the manifest. Findings are returned
/// in a deterministic order: manifest errors, forbidden paths, missing files,
/// undersized files, then checksum mismatches.
pub fn validate_installer(
    manifest: &InstallerManifest,
    artifacts: &[InstallerArtifact],
) -> Vec<InstallerCheck> {
    let mut checks = Vec::new();

    if manifest.product.trim().is_empty() {
        checks.push(InstallerCheck::InvalidManifest("empty product".into()));
    }
    if manifest.version.trim().is_empty() {
        checks.push(InstallerCheck::InvalidManifest("empty version".into()));
    }
    if manifest.files.is_empty() {
        checks.push(InstallerCheck::InvalidManifest("no required files".into()));
    }

    let mut seen_paths = BTreeSet::new();
    for file in &manifest.files {
        if file.path.trim().is_empty() {
            checks.push(InstallerCheck::InvalidManifest("empty file path".into()));
        }
        if !seen_paths.insert(file.path.to_ascii_lowercase()) {
            checks.push(InstallerCheck::InvalidManifest(format!(
                "duplicate required path: {}",
                file.path
            )));
        }
        if let Some(expected) = &file.sha256 {
            if !valid_sha256(expected) {
                checks.push(InstallerCheck::InvalidManifest(format!(
                    "invalid sha256 for {}: expected 64 hex digits",
                    file.path
                )));
            }
        }
    }

    let mut observed: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for artifact in artifacts {
        if observed.insert(&artifact.path, &artifact.bytes).is_some() {
            checks.push(InstallerCheck::InvalidManifest(format!(
                "duplicate artifact path: {}",
                artifact.path
            )));
        }
    }

    for path in manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .chain(artifacts.iter().map(|artifact| artifact.path.as_str()))
    {
        if let Some(pattern) = forbidden_pattern_for(path, &manifest.forbidden_patterns)
            && !checks.contains(&InstallerCheck::ForbiddenPath {
                path: path.to_string(),
                pattern: pattern.clone(),
            })
        {
            checks.push(InstallerCheck::ForbiddenPath {
                path: path.to_string(),
                pattern,
            });
        }
    }

    for file in &manifest.files {
        let Some(bytes) = observed.get(file.path.as_str()) else {
            checks.push(InstallerCheck::MissingFile {
                path: file.path.clone(),
            });
            continue;
        };
        if bytes.len() < file.min_bytes {
            checks.push(InstallerCheck::BelowMinSize {
                path: file.path.clone(),
                min_bytes: file.min_bytes,
                actual_bytes: bytes.len(),
            });
        }
        if let Some(expected) = &file.sha256
            && valid_sha256(expected)
        {
            let actual = sha256_hex(bytes);
            if actual != expected.to_ascii_lowercase() {
                checks.push(InstallerCheck::ChecksumMismatch {
                    path: file.path.clone(),
                    expected: expected.clone(),
                    actual,
                });
            }
        }
    }
    checks
}

/// Resolves a relative path inside `root`, rejecting symlinks and any path
/// whose canonical target escapes the installer directory.
fn resolve_inside_root(root: &Path, relative: &str) -> std::io::Result<Option<PathBuf>> {
    let base = root.canonicalize()?;
    let candidate = base.join(relative);
    let metadata = match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symlink targets are not allowed",
        ));
    }
    let resolved = candidate.canonicalize()?;
    if !resolved.starts_with(&base) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path escapes the installer root",
        ));
    }
    Ok(Some(resolved))
}

/// Reads `root/<path>` for each required file and validates the result. Paths
/// are checked against the forbidden-pattern list before any file is opened,
/// and again after canonicalization to prevent symlink escapes.
pub fn validate_installer_dir(
    manifest: &InstallerManifest,
    root: &Path,
) -> std::io::Result<Vec<InstallerCheck>> {
    let mut artifacts = Vec::new();
    if !root.exists() {
        return Ok(validate_installer(manifest, &artifacts));
    }
    for file in &manifest.files {
        if forbidden_pattern_for(&file.path, &manifest.forbidden_patterns).is_some() {
            continue;
        }
        let target = match resolve_inside_root(root, &file.path) {
            Ok(Some(target)) => target,
            Ok(None) => continue,
            Err(error) => {
                let mut checks = vec![InstallerCheck::ReadError {
                    path: file.path.clone(),
                    message: error.to_string(),
                }];
                checks.extend(validate_installer(manifest, &artifacts));
                return Ok(checks);
            }
        };
        match std::fs::read(&target) {
            Ok(bytes) => artifacts.push(InstallerArtifact::new(file.path.clone(), bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                let mut checks = vec![InstallerCheck::ReadError {
                    path: file.path.clone(),
                    message: error.to_string(),
                }];
                checks.extend(validate_installer(manifest, &artifacts));
                return Ok(checks);
            }
        }
    }
    Ok(validate_installer(manifest, &artifacts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_manifest() -> InstallerManifest {
        InstallerManifest::new("FableScope", "0.1.0")
            .with_file(InstallerFile::new(
                "bin/fable",
                8,
                Some(sha256_hex(b"fable-bin")),
            ))
            .with_file(InstallerFile::new("share/wordlists/base.txt", 3, None))
    }

    fn fixture_artifacts() -> Vec<InstallerArtifact> {
        vec![
            InstallerArtifact::new("bin/fable", b"fable-bin"),
            InstallerArtifact::new("share/wordlists/base.txt", b"admin"),
        ]
    }

    #[test]
    fn valid_installer_passes() {
        let checks = validate_installer(&fixture_manifest(), &fixture_artifacts());
        assert!(checks.is_empty(), "{checks:?}");
    }

    #[test]
    fn missing_undersized_and_bad_checksum_are_reported() {
        let manifest = fixture_manifest().with_file(InstallerFile::new("missing.dll", 1, None));
        let mut artifacts = fixture_artifacts();
        artifacts[1].bytes = b"a".to_vec();
        artifacts[0].bytes = b"tampered".to_vec();
        let checks = validate_installer(&manifest, &artifacts);
        assert!(checks.iter().any(
            |check| matches!(check, InstallerCheck::MissingFile { path } if path == "missing.dll")
        ));
        assert!(checks.iter().any(|check| matches!(check, InstallerCheck::BelowMinSize { path, .. } if path == "share/wordlists/base.txt")));
        assert!(checks.iter().any(|check| matches!(check, InstallerCheck::ChecksumMismatch { path, .. } if path == "bin/fable")));
    }

    #[test]
    fn forbidden_paths_and_manifest_errors_are_reported() {
        let mut artifacts = fixture_artifacts();
        artifacts.push(InstallerArtifact::new("../escape", b"x"));
        let checks = validate_installer(&fixture_manifest(), &artifacts);
        assert!(checks.iter().any(|check| matches!(check, InstallerCheck::ForbiddenPath { path, .. } if path == "../escape")));

        let invalid = InstallerManifest::new(" ", "")
            .with_file(InstallerFile::new("a", 1, Some("not-a-hash".into())))
            .with_file(InstallerFile::new("a", 1, None));
        let checks = validate_installer(&invalid, &[]);
        assert!(
            checks
                .iter()
                .any(|check| matches!(check, InstallerCheck::InvalidManifest(_)))
        );
        assert!(
            checks
                .iter()
                .any(|check| matches!(check, InstallerCheck::MissingFile { .. }))
        );
    }

    #[test]
    fn directory_helper_reads_only_required_files() {
        let root = std::env::temp_dir().join(format!(
            "fs-hardening-installer-{}-{}",
            std::process::id(),
            sha256_hex(format!("{:?}", std::thread::current().id()).as_bytes())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin/fable"), b"fable-bin").unwrap();
        std::fs::write(root.join("share.txt"), b"admin").unwrap();
        let manifest = InstallerManifest::new("FableScope", "0.1.0")
            .with_file(InstallerFile::new(
                "bin/fable",
                8,
                Some(sha256_hex(b"fable-bin")),
            ))
            .with_file(InstallerFile::new("share.txt", 3, None));
        let checks = validate_installer_dir(&manifest, &root).unwrap();
        assert!(checks.is_empty(), "{checks:?}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn drive_relative_paths_are_forbidden() {
        assert!(forbidden_pattern_for("C:secret", &[]).is_some());
        assert!(forbidden_pattern_for("C:/secret", &[]).is_some());
        assert!(forbidden_pattern_for("bin/fable", &[]).is_none());
    }

    #[test]
    fn symlink_targets_are_rejected() {
        let root = std::env::temp_dir().join(format!(
            "fs-hardening-symlink-{}-{}",
            std::process::id(),
            sha256_hex(format!("{:?}", std::thread::current().id()).as_bytes())
                .chars()
                .take(8)
                .collect::<String>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let outside = root.join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let link = root.join("link.txt");
        let created = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside, &link)
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&outside, &link)
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err(std::io::Error::other("unsupported platform"))
            }
        };
        if created.is_ok() {
            let manifest = InstallerManifest::new("FableScope", "0.1.0")
                .with_file(InstallerFile::new("link.txt", 1, None));
            let checks = validate_installer_dir(&manifest, &root).unwrap();
            assert!(
                checks
                    .iter()
                    .any(|check| matches!(check, InstallerCheck::ReadError { .. })),
                "{checks:?}"
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
