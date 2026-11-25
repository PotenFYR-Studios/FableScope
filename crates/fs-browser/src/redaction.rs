//! Redaction helpers. Secrets are references only; these functions are the
//! last line of defence before any model is serialized to an artifact or log.

use serde_json::{Map, Value};

/// Key fragments whose values must never be written to artifacts or logs.
pub const SENSITIVE_KEY_HINTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "otp",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "credential",
    "csrf",
    "session_id",
];

pub const REDACTED: &str = "[REDACTED]";

pub fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    SENSITIVE_KEY_HINTS.iter().any(|h| key.contains(h))
}

/// Replace known secret values and common OTP assignments in free text.
pub fn scrub_string(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if secret.len() >= 3 && out.contains(secret) {
            out = out.replace(secret, REDACTED);
        }
    }
    // `otp=123456`, `code: 123456`, and bearer tokens.
    for marker in ["otp", "code", "token"] {
        let mut search = 0usize;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(pos) = lower[search..].find(marker) else {
                break;
            };
            let start = search + pos + marker.len();
            let after = &out[start..];
            let Some(sep_len) = after.chars().next().filter(|c| *c == '=' || *c == ':') else {
                search = start;
                continue;
            };
            let value_start = start + sep_len.len_utf8();
            let value = out[value_start..]
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .count();
            if value >= 4 {
                let trimmed = out[value_start..].len() - out[value_start..].trim_start().len();
                let from = value_start + trimmed;
                let to = from + value;
                out.replace_range(from..to, REDACTED);
                search = from + REDACTED.len();
            } else {
                search = value_start;
            }
        }
    }
    out
}

/// A `SecretRef` is a pointer (`store` + `key`), not a secret value, so it may
/// survive redaction as evidence of where a credential lives.
fn is_secret_reference(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key("store") && map.contains_key("key"),
        Value::Array(items) => !items.is_empty() && items.iter().all(is_secret_reference),
        _ => false,
    }
}

/// Recursively redact sensitive map keys and known secret values.
pub fn redact_value(value: &Value, secrets: &[String]) -> Value {
    match value {
        Value::Object(map) => {
            let mut safe = Map::new();
            for (key, child) in map {
                if is_sensitive_key(key) && !is_secret_reference(child) {
                    safe.insert(key.clone(), Value::String(REDACTED.into()));
                } else {
                    safe.insert(key.clone(), redact_value(child, secrets));
                }
            }
            Value::Object(safe)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| redact_value(v, secrets)).collect())
        }
        Value::String(text) => Value::String(scrub_string(text, secrets)),
        other => other.clone(),
    }
}

/// Serialize a redacted value to a compact JSON string.
pub fn redact_json(value: &Value, secrets: &[String]) -> String {
    redact_value(value, secrets).to_string()
}

/// Strip query values from a URL before it is written as evidence.
pub fn url_for_evidence(url: &str) -> String {
    match url.find(|c| c == '?' || c == '#') {
        Some(idx) => url[..idx].to_string(),
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sensitive_keys_are_redacted_recursively() {
        let value = json!({"nested": {"password": "hunter2", "safe": "ok"}, "token": "abc"});
        let safe = redact_value(&value, &[]);
        assert_eq!(safe["nested"]["password"], REDACTED);
        assert_eq!(safe["nested"]["safe"], "ok");
        assert_eq!(safe["token"], REDACTED);
    }

    #[test]
    fn known_secrets_and_otp_assignments_are_scrubbed() {
        let secrets = vec!["vault://auth/password".to_string()];
        let text = "ref=vault://auth/password otp=123456";
        let safe = scrub_string(text, &secrets);
        assert!(!safe.contains("123456"));
        assert!(!safe.contains("vault://auth/password"));
        assert!(safe.contains(REDACTED));
    }

    #[test]
    fn url_evidence_drops_query_values() {
        assert_eq!(
            url_for_evidence("https://example.com/login?otp=123456#frag"),
            "https://example.com/login"
        );
    }
}
