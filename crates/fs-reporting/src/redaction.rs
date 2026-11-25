//! Default secret redaction for every report export.
//!
//! This is intentionally conservative and dependency-free: it masks values
//! assigned to common secret-bearing keys, bearer tokens, JWTs and well-known
//! credential prefixes. It is a safety net, not a replacement for a policy
//! engine; reviewers should still inspect evidence before external sharing.

use serde_json::Value;

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "api_key",
    "apikey",
    "api-key",
    "x-api-key",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "cookie",
    "set-cookie",
    "session",
    "sessionid",
    "session_id",
    "csrf",
    "csrftoken",
    "private_key",
    "credential",
    "credentials",
    "auth",
    "bearer",
];

pub const REDACTED: &str = "[REDACTED]";

pub fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    let compact: String = normalized
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    SENSITIVE_KEYS.iter().any(|k| {
        let candidate: String = k.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        compact == candidate || compact.ends_with(&candidate)
    })
}

/// Redact secret-like material in a free-form string.
pub fn redact_secrets(input: &str) -> String {
    let mut current = input.to_string();
    // Repeated passes handle several secret assignments on one line.
    for _ in 0..8 {
        let next = redact_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    mask_known_tokens(&current)
}

fn redact_once(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    for key in SENSITIVE_KEYS {
        let mut from = 0;
        while let Some(offset) = lower[from..].find(key) {
            let start = from + offset;
            let mut cursor = start + key.len();
            let bytes = input.as_bytes();
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() || (bytes[cursor] != b':' && bytes[cursor] != b'=') {
                from = start + key.len();
                continue;
            }
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor >= bytes.len() {
                break;
            }
            // Already masked by an earlier pass; move on to other keys so one
            // secret cannot consume all redaction passes.
            if input[cursor..].starts_with(REDACTED) {
                from = start + key.len();
                continue;
            }
            let mut end = cursor;
            let auth_bearer = key.contains("auth") && input[cursor..].starts_with("Bearer ");
            if auth_bearer {
                let token_start = cursor + 7;
                if token_start <= bytes.len() && input[token_start..].starts_with(REDACTED) {
                    from = start + key.len();
                    continue;
                }
                cursor = token_start;
                end = cursor;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'-' | b'_' | b'.' | b'~' | b'+'))
                {
                    end += 1;
                }
            } else if bytes[cursor] == b'"' || bytes[cursor] == b'\'' {
                let quote = bytes[cursor];
                end += 1;
                while end < bytes.len() && bytes[end] != quote {
                    end += 1;
                }
                if end < bytes.len() {
                    end += 1;
                }
            } else {
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(bytes[end], b',' | b';' | b'}' | b']' | b'&')
                {
                    end += 1;
                }
            }
            let mut out = String::with_capacity(input.len() + 16);
            out.push_str(&input[..cursor]);
            out.push_str(REDACTED);
            out.push_str(&input[end..]);
            return out;
        }
    }
    input.to_string()
}

fn mask_known_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    // Bearer-style authorization values.
    while let Some(pos) = rest.find("Bearer ") {
        out.push_str(&rest[..pos + 7]);
        let after = &rest[pos + 7..];
        let token_len = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '+'))
            .map(char::len_utf8)
            .sum::<usize>();
        if token_len == 0 {
            out.push_str(&after[..1.min(after.len())]);
            rest = &after[1.min(after.len())..];
        } else {
            out.push_str(REDACTED);
            rest = &after[token_len..];
        }
    }
    out.push_str(rest);

    // JWTs and common provider credential prefixes.
    let source = out;
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let bytes = source.as_bytes();
    while i < bytes.len() {
        let starts_token = source[i..].starts_with("eyJ")
            || source[i..].starts_with("sk-")
            || source[i..].starts_with("ghp_")
            || source[i..].starts_with("gho_")
            || source[i..].starts_with("xoxb-")
            || source[i..].starts_with("AKIA");
        if starts_token {
            let mut end = i;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || matches!(bytes[end], b'-' | b'_' | b'.' | b'~' | b'+' | b'/'))
            {
                end += 1;
            }
            out.push_str(REDACTED);
            i = end;
        } else {
            let ch = source[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Recursively redact a JSON value, including secret-bearing object keys.
pub fn redact_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_secrets(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_value).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (key, val) in map {
                if is_sensitive_key(key) {
                    out.insert(key.clone(), Value::String(REDACTED.into()));
                } else {
                    out.insert(key.clone(), redact_value(val));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_bearer_and_assignment_secrets() {
        let s = redact_secrets("Authorization: Bearer abc123def\napi_key=supersecret&x=1");
        assert!(!s.contains("abc123def"));
        assert!(!s.contains("supersecret"));
        assert!(s.contains(REDACTED));
        assert!(s.contains("x=1"));
    }

    #[test]
    fn leaves_ordinary_report_text_alone() {
        let s = redact_secrets("Finding XSS in /search?q=test - high severity");
        assert_eq!(s, "Finding XSS in /search?q=test - high severity");
    }

    #[test]
    fn redacts_nested_json_keys() {
        let input =
            serde_json::json!({"title":"XSS","evidence":{"api_key":"abc","steps":["token: xyz"]}});
        let out = redact_value(&input);
        assert_eq!(out["title"], "XSS");
        assert_eq!(out["evidence"]["api_key"], REDACTED);
        assert!(
            !out["evidence"]["steps"][0]
                .as_str()
                .unwrap()
                .contains("xyz")
        );
    }

    #[test]
    fn masks_jwt_and_provider_prefixes() {
        let out = redact_secrets(
            "payload=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig key=ghp_abcdefghijklmnop",
        );
        assert!(!out.contains("eyJhbGci"));
        assert!(!out.contains("ghp_"));
    }
}
