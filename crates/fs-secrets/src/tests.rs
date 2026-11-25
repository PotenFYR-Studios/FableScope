use super::*;
use crate::store::{derive_key, hmac_sha256};
use std::fs;
use std::path::PathBuf;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("fablescope-secrets-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("secrets.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reference(label: &str, metadata: &[(&str, &str)]) -> SecretRef {
    SecretRef::new(
        label,
        SecretKind::ApiKey,
        metadata
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect(),
    )
}

#[test]
fn roundtrip_persists_secret_and_hides_plaintext() {
    let dir = TempDir::new();
    let path = dir.file();
    let secret_text = "s3cr3t-value-XYZ";

    let mut store = FileSecretStore::open(&path, "correct horse battery staple").unwrap();
    let reference = reference("primary", &[("scope", "ci")]);
    let id = reference.id;
    store
        .set(reference.clone(), &SecretValue::new(secret_text))
        .unwrap();
    drop(store);

    let raw = fs::read(&path).unwrap();
    assert!(
        !raw.windows(secret_text.len())
            .any(|window| window == secret_text.as_bytes())
    );
    let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(json["version"], 2);
    assert!(json["kdf_iterations"].as_u64().unwrap() >= 100_000);
    assert!(json["salt"].as_str().unwrap().len() >= 32);
    assert!(json["nonce"].as_str().unwrap().len() >= 24);

    let mut reopened = FileSecretStore::open(&path, "correct horse battery staple").unwrap();
    let loaded = reopened.get(id).unwrap().unwrap();
    assert_eq!(loaded.expose(), secret_text);
    assert_eq!(reopened.list().unwrap(), vec![reference]);
}

#[test]
fn wrong_passphrase_fails_to_open() {
    let dir = TempDir::new();
    let path = dir.file();
    let mut store = FileSecretStore::open(&path, "right-key").unwrap();
    store
        .set(reference("api", &[]), &SecretValue::new("token"))
        .unwrap();
    drop(store);

    let result = FileSecretStore::open(&path, "wrong-key");
    assert!(matches!(result, Err(SecretError::Decryption)));
    assert!(FileSecretStore::open(&path, "").is_err());
    assert!(FileSecretStore::open(&path, "   ").is_err());
}

#[test]
fn pbkdf2_and_hmac_match_known_vectors() {
    let key = [0x0b; 20];
    assert_eq!(
        hex::encode(hmac_sha256(&key, b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let salt = [b's', b'a', b'l', b't'];
    assert_eq!(
        hex::encode(derive_key(&SecretValue::new("password"), &salt, 1)),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    assert_eq!(
        hex::encode(derive_key(&SecretValue::new("password"), &salt, 2)),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );
}

#[test]
fn unsupported_kdf_iterations_are_rejected() {
    let dir = TempDir::new();
    let path = dir.file();
    let mut store = FileSecretStore::open(&path, "passphrase").unwrap();
    store
        .set(reference("api", &[]), &SecretValue::new("token"))
        .unwrap();
    drop(store);

    let raw = fs::read(&path).unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    json["kdf_iterations"] = serde_json::json!(1);
    fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    assert!(FileSecretStore::open(&path, "passphrase").is_err());
}

#[test]
fn tampered_store_is_rejected() {
    let dir = TempDir::new();
    let path = dir.file();
    let mut store = FileSecretStore::open(&path, "passphrase").unwrap();
    store
        .set(reference("api", &[]), &SecretValue::new("token"))
        .unwrap();
    drop(store);

    let raw = fs::read(&path).unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let ciphertext = json["ciphertext"].as_str().unwrap().to_string();
    let mut flipped = ciphertext.into_bytes();
    flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
    json["ciphertext"] = serde_json::Value::String(String::from_utf8(flipped).unwrap());
    fs::write(&path, serde_json::to_string_pretty(&json).unwrap()).unwrap();

    assert!(matches!(
        FileSecretStore::open(&path, "passphrase"),
        Err(SecretError::Decryption)
    ));
}

#[test]
fn secret_value_and_reference_metadata_are_redacted() {
    let value = SecretValue::new("hunter2");
    assert!(!format!("{value:?}").contains("hunter2"));
    assert!(!format!("{value}").contains("hunter2"));
    assert!(!format!("{:?}", vec![value.clone()]).contains("hunter2"));
    assert_eq!(value.expose(), "hunter2");
    assert_eq!(format!("{value}"), REDACTED);

    let reference = reference("db", &[("api_key", "super-secret"), ("region", "eu")]);
    let debug = format!("{reference:?}");
    assert!(!debug.contains("super-secret"));
    assert!(debug.contains(REDACTED));
    let safe = reference.redacted();
    assert!(!safe.metadata.values().any(|value| value == "super-secret"));
    assert!(safe.metadata.values().all(|value| value == REDACTED));
    assert_eq!(safe.label, "db");
}

#[test]
fn delete_and_list_update_store_and_audit_trail() {
    let dir = TempDir::new();
    let path = dir.file();
    let mut store = FileSecretStore::open(&path, "passphrase").unwrap();
    let first = reference("first", &[]);
    let second = reference("second", &[]);
    let first_id = first.id;
    let second_id = second.id;
    store.set(first.clone(), &SecretValue::new("one")).unwrap();
    store.set(second.clone(), &SecretValue::new("two")).unwrap();

    assert_eq!(store.list().unwrap().len(), 2);
    assert!(store.delete(first_id).unwrap());
    assert!(!store.delete(first_id).unwrap());
    assert_eq!(store.get(first_id).unwrap(), None);
    // Read events stay in memory for the current session; only mutations are
    // persisted, so check the read audit before reopening the vault.
    assert!(store.audit_trail().iter().any(|event| {
        event.action == AuditAction::Get && event.outcome == AuditOutcome::Missing
    }));
    let remaining = store.list().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, second_id);

    drop(store);
    let mut reopened = FileSecretStore::open(&path, "passphrase").unwrap();
    assert_eq!(reopened.get(second_id).unwrap().unwrap().expose(), "two");
    assert_eq!(reopened.list().unwrap().len(), 1);

    let audit = reopened.audit_trail();
    assert!(audit
        .iter()
        .any(|event| event.action == AuditAction::Set && event.outcome == AuditOutcome::Success));
    assert!(
        audit
            .iter()
            .any(|event| event.action == AuditAction::Delete
                && event.outcome == AuditOutcome::Success)
    );
    assert!(
        audit
            .iter()
            .any(|event| event.action == AuditAction::Delete
                && event.outcome == AuditOutcome::Missing)
    );
    assert!(
        audit
            .iter()
            .any(|event| event.action == AuditAction::List && event.secret_id.is_none())
    );
    assert!(
        !audit
            .iter()
            .any(|event| event.label.as_deref() == Some("one"))
    );
}

#[test]
fn trait_object_supports_all_operations() {
    let dir = TempDir::new();
    let mut store: Box<dyn SecretStore> =
        Box::new(FileSecretStore::open(dir.file(), "passphrase").unwrap());
    let reference = reference("trait", &[]);
    let id = reference.id;
    store.set(reference, &SecretValue::from("value")).unwrap();
    assert_eq!(store.get(id).unwrap().unwrap().expose(), "value");
    assert_eq!(store.list().unwrap().len(), 1);
    assert_eq!(store.audit_trail().len(), 3);
    assert!(store.delete(id).unwrap());
}

#[test]
fn audit_trail_is_bounded() {
    let dir = TempDir::new();
    let mut store = FileSecretStore::open(dir.file(), "passphrase").unwrap();
    for _ in 0..1_005 {
        store.list().unwrap();
    }
    assert_eq!(store.audit_trail().len(), 1_000);
}
