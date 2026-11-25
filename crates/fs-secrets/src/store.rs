use crate::{
    AuditAction, AuditEvent, AuditOutcome, Result, SecretError, SecretRef, SecretStore, SecretValue,
};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use chrono::Utc;
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const FORMAT_VERSION: u32 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MIN_KDF_ITERATIONS: u32 = 100_000;
const DEFAULT_KDF_ITERATIONS: u32 = 120_000;
const MAX_KDF_ITERATIONS: u32 = 1_000_000;
const MAX_AUDIT_EVENTS: usize = 1_000;

#[derive(Clone, Serialize, Deserialize)]
struct StoredSecret {
    reference: SecretRef,
    value: String,
}

#[derive(Serialize, Deserialize)]
struct StorePayload {
    secrets: Vec<StoredSecret>,
    audit: Vec<AuditEvent>,
}

#[derive(Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    salt: String,
    nonce: String,
    /// PBKDF2-HMAC-SHA256 iteration count, authenticated as associated data.
    kdf_iterations: u32,
    ciphertext: String,
}

/// A JSON-backed secret store encrypted at rest with AES-256-GCM.
///
/// A fresh random salt and nonce are generated on every write. The key is
/// `PBKDF2-HMAC-SHA256(salt, passphrase, kdf_iterations)`, with at least
/// 100,000 iterations. The salt, nonce, iteration count and format version are
/// authenticated as associated data. Any modification to the file makes
/// [`FileSecretStore::open`] fail with [`SecretError::Decryption`].
///
/// Writes use a temporary file in the same directory followed by an atomic
/// rename, so a crash never truncates an existing vault.
pub struct FileSecretStore {
    path: PathBuf,
    passphrase: SecretValue,
    secrets: BTreeMap<Uuid, StoredSecret>,
    audit: Vec<AuditEvent>,
    salt: [u8; SALT_LEN],
    kdf_iterations: u32,
}

impl fmt::Debug for FileSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSecretStore")
            .field("path", &self.path)
            .field("passphrase", &self.passphrase)
            .field("secret_count", &self.secrets.len())
            .field("audit_count", &self.audit.len())
            .finish_non_exhaustive()
    }
}

impl FileSecretStore {
    /// Opens an existing store or creates an empty one at `path`.
    pub fn open(path: impl AsRef<Path>, passphrase: impl Into<SecretValue>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let passphrase = passphrase.into();
        if passphrase.expose().trim().is_empty() {
            return Err(SecretError::InvalidInput(
                "store passphrase cannot be empty".into(),
            ));
        }

        if path.exists() {
            let bytes = fs::read(&path)?;
            let file: StoreFile = serde_json::from_slice(&bytes)?;
            if file.version != FORMAT_VERSION {
                return Err(SecretError::UnsupportedVersion(file.version));
            }
            validate_iterations(file.kdf_iterations)?;
            let salt = decode_fixed::<SALT_LEN>(&file.salt, "salt")?;
            let nonce = decode_fixed::<NONCE_LEN>(&file.nonce, "nonce")?;
            let plaintext = decrypt(&passphrase, &salt, &nonce, file.kdf_iterations, &file)?;
            let payload: StorePayload = serde_json::from_slice(&plaintext)?;
            let secrets = payload
                .secrets
                .into_iter()
                .map(|secret| (secret.reference.id, secret))
                .collect();
            Ok(Self {
                path,
                passphrase,
                secrets,
                audit: payload.audit,
                salt,
                kdf_iterations: file.kdf_iterations,
            })
        } else {
            let mut salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            let mut store = Self {
                path,
                passphrase,
                secrets: BTreeMap::new(),
                audit: Vec::new(),
                salt,
                kdf_iterations: DEFAULT_KDF_ITERATIONS,
            };
            store.persist()?;
            Ok(store)
        }
    }

    /// Path of the encrypted JSON file backing this store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn cipher(&self) -> Result<Aes256Gcm> {
        let key = derive_key(&self.passphrase, &self.salt, self.kdf_iterations);
        Aes256Gcm::new_from_slice(&key).map_err(|error| SecretError::Encryption(error.to_string()))
    }

    fn persist(&mut self) -> Result<()> {
        let payload = StorePayload {
            secrets: self.secrets.values().cloned().collect(),
            audit: self.audit.clone(),
        };
        let plaintext = serde_json::to_vec(&payload)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let salt_hex = hex::encode(self.salt);
        let nonce_hex = hex::encode(nonce_bytes);
        let aad = associated_data(FORMAT_VERSION, &salt_hex, &nonce_hex, self.kdf_iterations);
        let ciphertext = self
            .cipher()?
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|error| SecretError::Encryption(error.to_string()))?;

        let file = StoreFile {
            version: FORMAT_VERSION,
            salt: salt_hex,
            nonce: nonce_hex,
            kdf_iterations: self.kdf_iterations,
            ciphertext: hex::encode(ciphertext),
        };
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        write_atomically(&self.path, &serde_json::to_vec_pretty(&file)?)
    }

    fn record(
        &mut self,
        action: AuditAction,
        reference: Option<&SecretRef>,
        outcome: AuditOutcome,
    ) {
        self.audit.push(AuditEvent {
            id: Uuid::new_v4(),
            at: Utc::now(),
            action,
            secret_id: reference.map(|reference| reference.id),
            label: reference.map(|reference| reference.label.clone()),
            outcome,
        });
        if self.audit.len() > MAX_AUDIT_EVENTS {
            let overflow = self.audit.len() - MAX_AUDIT_EVENTS;
            self.audit.drain(..overflow);
        }
    }
}

impl SecretStore for FileSecretStore {
    fn set(&mut self, reference: SecretRef, value: &SecretValue) -> Result<()> {
        if reference.id.is_nil() {
            return Err(SecretError::InvalidInput("secret id cannot be nil".into()));
        }
        self.secrets.insert(
            reference.id,
            StoredSecret {
                reference: reference.clone(),
                value: value.expose().to_string(),
            },
        );
        self.record(AuditAction::Set, Some(&reference), AuditOutcome::Success);
        self.persist()
    }

    fn get(&mut self, id: Uuid) -> Result<Option<SecretValue>> {
        let found = self
            .secrets
            .get(&id)
            .map(|secret| SecretValue::new(secret.value.clone()));
        let outcome = if found.is_some() {
            AuditOutcome::Success
        } else {
            AuditOutcome::Missing
        };
        self.record(AuditAction::Get, None, outcome);
        Ok(found)
    }

    fn delete(&mut self, id: Uuid) -> Result<bool> {
        let removed = self.secrets.remove(&id).is_some();
        let outcome = if removed {
            AuditOutcome::Success
        } else {
            AuditOutcome::Missing
        };
        self.record(AuditAction::Delete, None, outcome);
        self.persist()?;
        Ok(removed)
    }

    fn list(&mut self) -> Result<Vec<SecretRef>> {
        let references: Vec<SecretRef> = self
            .secrets
            .values()
            .map(|secret| secret.reference.clone())
            .collect();
        self.record(AuditAction::List, None, AuditOutcome::Success);
        Ok(references)
    }

    fn audit_trail(&self) -> &[AuditEvent] {
        &self.audit
    }
}

fn validate_iterations(iterations: u32) -> Result<()> {
    if !(MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(&iterations) {
        return Err(SecretError::InvalidInput(format!(
            "unsupported KDF iteration count: {iterations}"
        )));
    }
    Ok(())
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SecretError::InvalidInput("secret store path has no file name".into()))?;
    let temp = path.with_file_name(format!(".{name}.{}.tmp", Uuid::new_v4()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    Ok(())
}

fn associated_data(version: u32, salt_hex: &str, nonce_hex: &str, iterations: u32) -> String {
    format!("fablescope-secrets:v{version}:kdf{iterations}:{salt_hex}:{nonce_hex}")
}

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    inner.extend(key_block.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(message);
    let inner_digest = Sha256::digest(&inner);
    let mut outer = Vec::with_capacity(BLOCK + 32);
    outer.extend(key_block.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_digest);
    let mut output = [0u8; 32];
    output.copy_from_slice(&Sha256::digest(&outer));
    output
}

pub(crate) fn derive_key(passphrase: &SecretValue, salt: &[u8], iterations: u32) -> [u8; 32] {
    let secret = passphrase.expose().as_bytes();
    let mut initial = Vec::with_capacity(SALT_LEN + 4);
    initial.extend_from_slice(salt);
    initial.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(secret, &initial);
    let mut key = u;
    for _ in 1..iterations {
        u = hmac_sha256(secret, &u);
        for (slot, byte) in key.iter_mut().zip(u.iter()) {
            *slot ^= byte;
        }
    }
    key
}

fn decrypt(
    passphrase: &SecretValue,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    iterations: u32,
    file: &StoreFile,
) -> Result<Vec<u8>> {
    let ciphertext = hex::decode(&file.ciphertext).map_err(|_| SecretError::Decryption)?;
    let cipher = Aes256Gcm::new_from_slice(&derive_key(passphrase, salt, iterations))
        .map_err(|_| SecretError::Decryption)?;
    let aad = associated_data(file.version, &file.salt, &file.nonce, file.kdf_iterations);
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SecretError::Decryption)
}

fn decode_fixed<const N: usize>(value: &str, field: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value)
        .map_err(|_| SecretError::InvalidInput(format!("invalid {field} encoding")))?;
    if bytes.len() != N {
        return Err(SecretError::InvalidInput(format!(
            "invalid {field} length: expected {N} bytes"
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}
