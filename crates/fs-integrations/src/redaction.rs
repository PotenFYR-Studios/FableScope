use fs_config::BugBountyProfile;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Redaction {
    pub enabled: bool,
    /// Literal substrings replaced case-insensitively in free text.
    pub patterns: Vec<String>,
    /// JSON object keys whose values are always replaced.
    pub sensitive_keys: Vec<String>,
    pub replacement: String,
}

impl Default for Redaction {
    fn default() -> Self {
        Self {
            enabled: true,
            patterns: vec![
                "api_key".into(),
                "password".into(),
                "authorization".into(),
                "bearer ".into(),
                "secret".into(),
            ],
            sensitive_keys: vec![
                "authorization".into(),
                "api_key".into(),
                "token".into(),
                "password".into(),
                "secret".into(),
                "cookie".into(),
            ],
            replacement: "[REDACTED]".into(),
        }
    }
}

impl Redaction {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Adds out-of-scope terms from a bug-bounty profile as redaction patterns.
    pub fn from_bug_bounty(profile: &BugBountyProfile) -> Self {
        let mut redaction = Self::default();
        for term in &profile.out_of_scope {
            if !term.trim().is_empty() && !redaction.patterns.contains(term) {
                redaction.patterns.push(term.clone());
            }
        }
        redaction
    }

    pub fn redact(&self, text: &str) -> String {
        if !self.enabled {
            return text.to_string();
        }
        let mut out = text.to_string();
        let mut patterns = self.patterns.clone();
        patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.len()));
        for pattern in patterns {
            out = replace_case_insensitive(&out, &pattern, &self.replacement);
        }
        out
    }

    pub fn redact_value(&self, value: &Value) -> Value {
        if !self.enabled {
            return value.clone();
        }
        match value {
            Value::Object(map) => {
                let mut result = serde_json::Map::new();
                for (key, child) in map {
                    let normalized = key.to_ascii_lowercase();
                    let is_sensitive = self
                        .sensitive_keys
                        .iter()
                        .any(|sensitive| normalized.contains(&sensitive.to_ascii_lowercase()));
                    if is_sensitive {
                        result.insert(key.clone(), Value::String(self.replacement.clone()));
                    } else {
                        result.insert(key.clone(), self.redact_value(child));
                    }
                }
                Value::Object(result)
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|item| self.redact_value(item)).collect())
            }
            Value::String(text) => Value::String(self.redact(text)),
            other => other.clone(),
        }
    }
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    let bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    while cursor + needle_bytes.len() <= bytes.len() {
        if bytes[cursor..cursor + needle_bytes.len()].eq_ignore_ascii_case(needle_bytes) {
            out.push_str(replacement);
            cursor += needle_bytes.len();
        } else {
            // ASCII patterns are byte-safe; advance by one byte only when the
            // current byte starts a UTF-8 character boundary.
            let next = haystack[cursor..]
                .chars()
                .next()
                .map(|character| character.len_utf8())
                .unwrap_or(1);
            out.push_str(&haystack[cursor..cursor + next]);
            cursor += next;
        }
    }
    out.push_str(&haystack[cursor..]);
    out
}
