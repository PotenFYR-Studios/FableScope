//! Cheap, deterministic checks used by the fuzz/property harness and the
//! scope-match benchmark. These checks are defensive guards, not a sandbox.

use serde_json::{Map, Value};

pub const MAX_SCOPE_LEN: usize = 1024;
pub const MAX_WORDLIST_LEN: usize = 512;
pub const MAX_JSON_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_JSON_KEYS: usize = 256;
pub const REDACTED: &str = "[REDACTED]";

/// Outcome of a single check. An empty `issues` vector means the input passed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckResult {
    pub issues: Vec<String>,
}

impl CheckResult {
    pub fn is_ok(&self) -> bool {
        self.issues.is_empty()
    }

    pub fn push(&mut self, issue: impl Into<String>) {
        self.issues.push(issue.into());
    }
}

/// Result of a seeded fuzz run. `rejected` counts inputs that the checks
/// intentionally flagged; only `failures` (invariant violations) are errors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FuzzSummary {
    pub cases: usize,
    pub checks: usize,
    pub rejected: usize,
    pub failures: Vec<String>,
}

impl FuzzSummary {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }
}

/// Truncates by Unicode scalar values, never splitting a multi-byte character.
pub fn truncate_utf8(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Canonical form used before comparisons: trimmed and ASCII-lowercased.
pub fn normalize_scope(value: &str) -> String {
    value
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

fn parse_ipv4(value: &str) -> Option<u32> {
    let mut octets = value.split('.');
    let mut packed = 0u32;
    for _ in 0..4 {
        let part = octets.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let byte: u32 = part.parse().ok()?;
        if byte > 255 {
            return None;
        }
        packed = (packed << 8) | byte;
    }
    if octets.next().is_some() {
        None
    } else {
        Some(packed)
    }
}

fn host_part(value: &str) -> &str {
    let value = value.split_once("://").map_or(value, |(_, rest)| rest);
    let value = value.split('/').next().unwrap_or(value);
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.split_once(']')) {
        return inner.0;
    }
    value.rsplit_once(':').map_or(value, |(host, port)| {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            host
        } else {
            value
        }
    })
}

/// Conservative scope matcher supporting exact hosts, `*.suffix`, URLs and
/// IPv4 CIDRs. Deny rules should be applied by the caller after this check;
/// a match never grants authorization by itself.
pub fn scope_matches(entry: &str, value: &str) -> bool {
    let entry = normalize_scope(entry);
    let value = normalize_scope(value);
    if entry.is_empty() || value.is_empty() {
        return false;
    }
    if let Some(suffix) = entry.strip_prefix("*.") {
        let candidate = host_part(&value);
        return !suffix.is_empty()
            && candidate
                .strip_suffix(suffix)
                .is_some_and(|rest| !rest.is_empty() && rest.ends_with('.'));
    }
    if entry.contains("://") {
        return entry.trim_end_matches('/') == value.trim_end_matches('/');
    }
    if let Some((base, bits)) = entry.split_once('/') {
        let (Some(network), Ok(prefix), Some(ip)) = (
            parse_ipv4(base),
            bits.parse::<u8>(),
            parse_ipv4(host_part(&value)),
        ) else {
            return false;
        };
        if prefix > 32 {
            return false;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        return network & mask == ip & mask;
    }
    let entry_host = host_part(&entry);
    let value_host = host_part(&value);
    !entry_host.is_empty()
        && (entry_host == value_host
            || value_host
                .strip_suffix(entry_host)
                .is_some_and(|rest| rest.ends_with('.')))
}

/// Checks a scope entry for shapes that are ambiguous or unsafe to evaluate.
pub fn check_scope_string(value: &str) -> CheckResult {
    let mut result = CheckResult::default();
    if value.trim().is_empty() {
        result.push("empty scope entry");
    }
    if value.trim() != value {
        result.push("leading or trailing whitespace");
    }
    if value.chars().any(char::is_control) {
        result.push("control character in scope entry");
    }
    if value.len() > MAX_SCOPE_LEN {
        result.push("scope entry too long");
    }
    if !value.is_ascii() {
        result.push("non-ascii scope entry");
    }
    if value.contains("..") {
        result.push("path traversal sequence in scope entry");
    }
    if let Some((_, rest)) = value.split_once("://") {
        if !value.starts_with("http://") && !value.starts_with("https://") {
            result.push("unsupported URL scheme");
        }
        if rest.is_empty() {
            result.push("URL authority is empty");
        }
    } else if value.contains('/') {
        let Some((base, bits)) = value.split_once('/') else {
            return result;
        };
        if parse_ipv4(base).is_none() {
            result.push("CIDR base is not IPv4");
        }
        if bits.parse::<u8>().map_or(true, |prefix| prefix > 32) {
            result.push("invalid CIDR prefix");
        }
    } else {
        if value.contains('*') && !value.starts_with("*.") {
            result.push("misplaced wildcard");
        }
        if value.ends_with('.') {
            result.push("trailing dot in host scope");
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".,:;-_*[]".contains(&b))
        {
            result.push("invalid host characters");
        }
    }
    result
}

/// Iteratively measures nesting depth (no recursive descent on hostile input).
pub fn json_depth(value: &Value) -> usize {
    let mut deepest = 1;
    let mut stack = vec![(value, 1usize)];
    while let Some((current, depth)) = stack.pop() {
        deepest = deepest.max(depth);
        match current {
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for child in map.values() {
                    stack.push((child, depth + 1));
                }
            }
            _ => {}
        }
    }
    deepest
}

fn json_key_count(value: &Value) -> usize {
    let mut count = 0;
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(map) => {
                for (key, child) in map {
                    count += 1;
                    if key.len() > MAX_SCOPE_LEN {
                        count += 1;
                    }
                    stack.push(child);
                }
            }
            _ => {}
        }
    }
    count
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token",
        "password",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "secret",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Heuristic detection of obvious credential strings. It intentionally errs
/// toward redaction; it is not a substitute for a full secret scanner.
fn looks_like_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if value == REDACTED {
        return false;
    }
    if lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.starts_with("sk-")
        || lower.starts_with("ghp_")
        || lower.starts_with("github_pat_")
        || lower.starts_with("glpat-")
        || lower.starts_with("xox")
        || lower.starts_with("akia")
        || lower.starts_with("asia")
        || lower.contains("-----begin ")
    {
        return true;
    }
    let trimmed = value.trim();
    let has_lower = trimmed.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = trimmed.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = trimmed.chars().any(|c| c.is_ascii_digit());
    trimmed.len() >= 32
        && has_lower
        && has_upper
        && has_digit
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-_/=".contains(c))
}

/// Replaces values under sensitive key names and obvious credential strings.
/// The transformation is idempotent and depth-limited so it is safe to run on
/// already-redacted evidence.
pub fn redact_json_payload(value: &Value) -> Value {
    fn inner(value: &Value, depth: usize) -> Value {
        if depth > MAX_JSON_DEPTH {
            return Value::String(REDACTED.into());
        }
        match value {
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, child) in map {
                    let child = if is_sensitive_key(key) {
                        Value::String(REDACTED.into())
                    } else {
                        inner(child, depth + 1)
                    };
                    out.insert(key.clone(), child);
                }
                Value::Object(out)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| inner(item, depth + 1)).collect())
            }
            Value::String(text) if looks_like_secret(text) => Value::String(REDACTED.into()),
            other => other.clone(),
        }
    }
    inner(value, 1)
}

/// Checks structural limits and obvious plaintext secrets in JSON payloads.
pub fn check_json_payload(value: &Value) -> CheckResult {
    let mut result = CheckResult::default();
    let Ok(encoded) = serde_json::to_string(value) else {
        result.push("JSON payload does not serialize");
        return result;
    };
    if encoded.len() > MAX_JSON_BYTES {
        result.push("JSON payload too large");
    }
    if json_depth(value) > MAX_JSON_DEPTH {
        result.push("JSON payload nested too deeply");
    }
    if json_key_count(value) > MAX_JSON_KEYS {
        result.push("JSON payload has too many keys");
    }
    if let Ok(redacted) = serde_json::to_value(redact_json_payload(value)) {
        if redacted != *value {
            // Only flag when the difference is a plaintext secret, not when
            // the payload was already scrubbed.
            if contains_plaintext_secret(value) {
                result.push("JSON payload contains an unredacted secret");
            }
        }
    }
    result
}

fn contains_plaintext_secret(value: &Value) -> bool {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::Object(map) => {
                for (key, child) in map {
                    if is_sensitive_key(key) && !is_redacted_value(child) {
                        return true;
                    }
                    stack.push(child);
                }
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::String(text) if looks_like_secret(text) => return true,
            _ => {}
        }
    }
    false
}

fn is_redacted_value(value: &Value) -> bool {
    matches!(value, Value::String(text) if text == REDACTED)
}

/// Checks wordlist lines before import: no control bytes, no traversal, no
/// option-like lines, and a bounded length.
pub fn check_wordlist_line(line: &str) -> CheckResult {
    let mut result = CheckResult::default();
    if line.trim().is_empty() {
        result.push("empty wordlist line");
    }
    if line.trim() != line {
        result.push("leading or trailing whitespace");
    }
    if line.chars().any(char::is_control) {
        result.push("control character in wordlist line");
    }
    if line.len() > MAX_WORDLIST_LEN {
        result.push("wordlist line too long");
    }
    if line.contains("..") {
        result.push("path traversal sequence in wordlist line");
    }
    if line.trim_start().starts_with('-') {
        result.push("option-like wordlist line");
    }
    result
}

/// Normalizes a wordlist line to a single space-separated, control-free line.
pub fn sanitize_wordlist_line(line: &str) -> String {
    let cleaned: String = line.chars().filter(|c| !c.is_control()).collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8(&joined, MAX_WORDLIST_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scope_checks_accept_normal_entries_and_reject_hostile_ones() {
        for value in [
            "example.com",
            "*.example.com",
            "10.0.0.0/8",
            "https://api.example.com/x",
        ] {
            assert!(check_scope_string(value).is_ok(), "{value}");
        }
        for value in [
            "",
            "  ",
            "../etc/passwd",
            "example.com\u{0000}",
            "10.0.0.0/33",
            "https://",
        ] {
            assert!(!check_scope_string(value).is_ok(), "{value}");
        }
        assert!(scope_matches("*.example.com", "https://api.example.com/x"));
        assert!(!scope_matches("*.example.com", "example.com"));
        assert!(scope_matches("10.0.0.0/8", "10.4.5.6"));
        assert!(!scope_matches("10.0.0.0/8", "11.4.5.6"));
        assert!(scope_matches("example.com", "https://example.com:443/a"));
        assert!(!scope_matches("example.com", "evil-example.com"));
        assert!(!scope_matches("", "example.com"));
    }

    #[test]
    fn json_checks_flag_secrets_and_bound_depth() {
        let payload = json!({"api_key": "sk-abcdef", "nested": {"token": "x"}});
        assert!(!check_json_payload(&payload).is_ok());
        let redacted = redact_json_payload(&payload);
        assert!(check_json_payload(&redacted).is_ok());
        assert_eq!(redact_json_payload(&redacted), redacted);
        assert_eq!(json_depth(&json!({"a": [1, 2]})), 3);
        assert!(check_json_payload(&json!({"ok": true})).is_ok());
        let aws = json!({"note": "AKIAIOSFODNN7EXAMPLE value"});
        let redacted_aws = redact_json_payload(&aws);
        assert!(format!("{redacted_aws:?}").contains(REDACTED));
        assert!(!format!("{redacted_aws:?}").contains("AKIA"));
    }

    #[test]
    fn wordlist_checks_and_sanitizer_are_conservative() {
        assert!(check_wordlist_line("admin").is_ok());
        for line in ["", "--flag", "../secret", "a\u{0001}b"] {
            assert!(!check_wordlist_line(line).is_ok(), "{line:?}");
        }
        assert_eq!(sanitize_wordlist_line("  a\t b\u{0000}"), "a b");
    }
}
