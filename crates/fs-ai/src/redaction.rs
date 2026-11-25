//! Deterministic, dependency-free redaction applied before any AI egress.
//!
//! The patterns are intentionally conservative and fully unit-testable: no
//! regex engine, no network, no randomness. Every substitution is counted in a
//! [`RedactionReport`] that is copied into the AI audit record.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Identifier recorded in audit entries so a redaction result is reproducible.
pub const REDACTION_POLICY_ID: &str = "fs-ai/deterministic";

/// Tunable deterministic redaction rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionPolicy {
    pub id: String,
    pub version: u32,
    pub redact_credentials: bool,
    pub redact_jwt: bool,
    pub redact_private_keys: bool,
    pub redact_emails: bool,
    pub redact_ipv4: bool,
    pub redact_pii: bool,
    pub drop_sensitive_keys: bool,
    pub max_string_chars: usize,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            id: REDACTION_POLICY_ID.into(),
            version: 1,
            redact_credentials: true,
            redact_jwt: true,
            redact_private_keys: true,
            redact_emails: true,
            redact_ipv4: true,
            redact_pii: true,
            drop_sensitive_keys: true,
            max_string_chars: 8192,
        }
    }
}

impl RedactionPolicy {
    /// Counts of applied rules and dropped fields for one redaction pass.
    pub fn redact_text(&self, input: &str) -> RedactionResult<String> {
        let mut report = RedactionReport::default();
        let mut text = input.to_string();
        if self.redact_private_keys {
            text = apply_rule(
                &text,
                "private_key",
                "[REDACTED:PRIVATE_KEY]",
                private_key_ranges,
                &mut report,
            );
        }
        if self.redact_credentials {
            text = apply_rule(
                &text,
                "bearer_token",
                "[REDACTED:BEARER]",
                bearer_ranges,
                &mut report,
            );
            text = apply_rule(
                &text,
                "aws_access_key",
                "[REDACTED:AWS_KEY]",
                aws_key_ranges,
                &mut report,
            );
            text = apply_rule(
                &text,
                "key_value_secret",
                "[REDACTED:SECRET]",
                |s| key_value_ranges(s, &SECRET_KEYS),
                &mut report,
            );
        }
        if self.redact_jwt {
            text = apply_rule(&text, "jwt", "[REDACTED:JWT]", jwt_ranges, &mut report);
        }
        if self.redact_emails {
            text = apply_rule(
                &text,
                "email",
                "[REDACTED:EMAIL]",
                email_ranges,
                &mut report,
            );
        }
        if self.redact_pii {
            text = apply_rule(&text, "ssn", "[REDACTED:PII]", ssn_ranges, &mut report);
            text = apply_rule(
                &text,
                "payment_card",
                "[REDACTED:PAN]",
                payment_card_ranges,
                &mut report,
            );
        }
        if self.redact_ipv4 {
            text = apply_rule(&text, "ipv4", "[REDACTED:IPV4]", ipv4_ranges, &mut report);
        }
        if self.max_string_chars > 0 && text.chars().count() > self.max_string_chars {
            let cut = text
                .char_indices()
                .nth(self.max_string_chars)
                .map_or(text.len(), |(idx, _)| idx);
            text.truncate(cut);
            text.push_str("[REDACTED:TRUNCATED]");
            report.bump("truncated");
        }
        RedactionResult {
            value: text,
            report,
        }
    }

    /// Recursively redact strings and drop sensitive object keys.
    pub fn redact_json(&self, value: &Value) -> RedactionResult<Value> {
        let mut report = RedactionReport::default();
        let redacted = self.redact_value(value, "$", &mut report);
        RedactionResult {
            value: redacted,
            report,
        }
    }

    fn redact_value(&self, value: &Value, path: &str, report: &mut RedactionReport) -> Value {
        match value {
            Value::String(s) => Value::String(self.redact_text(s).into_value_and_report(report)),
            Value::Array(items) => Value::Array(
                items
                    .iter()
                    .enumerate()
                    .map(|(idx, item)| self.redact_value(item, &format!("{path}[{idx}]"), report))
                    .collect(),
            ),
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map {
                    let child_path = format!("{path}.{key}");
                    // Internal `_fs_` keys carry routing metadata, never user secrets.
                    if self.drop_sensitive_keys && !key.starts_with("_fs_") && is_sensitive_key(key)
                    {
                        out.insert(
                            key.clone(),
                            Value::String("[REDACTED:SENSITIVE_KEY]".into()),
                        );
                        report.bump("sensitive_key");
                        report.dropped_keys.push(child_path);
                    } else {
                        out.insert(key.clone(), self.redact_value(item, &child_path, report));
                    }
                }
                Value::Object(out)
            }
            other => other.clone(),
        }
    }
}

/// A redacted value plus the rules that fired while producing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult<T> {
    pub value: T,
    pub report: RedactionReport,
}

impl<T> RedactionResult<T> {
    fn into_value_and_report(self, report: &mut RedactionReport) -> T {
        report.merge(&self.report);
        self.value
    }
}

/// Deterministic audit summary of one redaction pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub rules: BTreeMap<String, usize>,
    pub dropped_keys: Vec<String>,
}

impl RedactionReport {
    fn bump(&mut self, rule: &str) {
        *self.rules.entry(rule.into()).or_insert(0) += 1;
    }

    /// Merge another report into this one.
    pub fn merge(&mut self, other: &Self) {
        for (rule, count) in &other.rules {
            *self.rules.entry(rule.clone()).or_insert(0) += count;
        }
        self.dropped_keys.extend(other.dropped_keys.iter().cloned());
        self.dropped_keys.sort();
        self.dropped_keys.dedup();
    }

    /// True if at least one rule fired.
    pub fn redacted(&self) -> bool {
        !self.rules.is_empty()
    }

    /// Total number of substitutions/drops.
    pub fn total(&self) -> usize {
        self.rules.values().sum()
    }
}

const SECRET_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret",
    "client_secret",
    "token",
    "auth_token",
    "access_token",
    "refresh_token",
    "password",
    "passwd",
    "authorization",
    "auth",
    "cookie",
    "session",
    "private_key",
    "credential",
    "credentials",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let compact: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    SECRET_KEYS.iter().any(|needle| {
        compact.contains(
            &needle
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>(),
        )
    }) || matches!(compact.as_str(), "ssn" | "cvv" | "pan" | "cardnumber")
}

fn apply_rule(
    input: &str,
    rule: &str,
    placeholder: &str,
    finder: impl Fn(&str) -> Vec<(usize, usize)>,
    report: &mut RedactionReport,
) -> String {
    let mut ranges = finder(input);
    if ranges.is_empty() {
        return input.to_string();
    }
    ranges.sort_by_key(|r| std::cmp::Reverse(r.0));
    let mut out = input.to_string();
    for (start, end) in ranges {
        if start <= end && end <= out.len() {
            out.replace_range(start..end, placeholder);
            report.bump(rule);
        }
    }
    out
}

fn skip_whitespace(input: &str, cursor: &mut usize) {
    while input
        .as_bytes()
        .get(*cursor)
        .is_some_and(u8::is_ascii_whitespace)
    {
        *cursor += 1;
    }
}

fn find_ci(haystack: &str, needle: &str) -> Vec<usize> {
    if needle.is_empty() {
        return Vec::new();
    }
    let lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(&needle_lower) {
        out.push(offset + pos);
        offset += pos + needle_lower.len();
    }
    out
}

fn is_token_byte(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '~' | '+' | '/' | '=')
}

fn bearer_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for start in find_ci(input, "bearer ") {
        let value_start = start + 7;
        let mut end = value_start;
        for (idx, ch) in input[value_start..].char_indices() {
            if is_token_byte(ch) {
                end = value_start + idx + ch.len_utf8();
            } else {
                break;
            }
        }
        if end > value_start {
            out.push((start, end));
        }
    }
    out
}

fn aws_key_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for prefix in ["AKIA", "ASIA"] {
        for start in find_ci(input, prefix) {
            let end = start + 20;
            if end <= input.len()
                && input[start + 4..end]
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            {
                out.push((start, end));
            }
        }
    }
    out
}

fn key_value_ranges(input: &str, keys: &[&str]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for key in keys {
        for start in find_ci(input, key) {
            let before = input[..start].chars().next_back();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let mut cursor = start + key.len();
            // Skip optional JSON quoting around the key and whitespace.
            skip_whitespace(input, &mut cursor);
            if matches!(input.as_bytes().get(cursor), Some(b'\'') | Some(b'"')) {
                cursor += 1;
            }
            skip_whitespace(input, &mut cursor);
            if !matches!(input.as_bytes().get(cursor), Some(b':') | Some(b'=')) {
                continue;
            }
            cursor += 1;
            skip_whitespace(input, &mut cursor);
            let quote = input[cursor..]
                .chars()
                .next()
                .filter(|c| *c == '\'' || *c == '"');
            if quote.is_some() {
                cursor += 1;
            }
            // Already-redacted placeholders must not be re-written.
            if input[cursor..].starts_with("[REDACTED:") {
                continue;
            }
            let value_start = cursor;
            for (idx, ch) in input[cursor..].char_indices() {
                let stop = ch.is_whitespace()
                    || matches!(ch, ',' | ';' | '}' | ']' | '&' | '"' | '\'' | '<' | '>');
                if stop {
                    cursor += idx;
                    break;
                }
                cursor += ch.len_utf8();
            }
            if cursor > value_start {
                out.push((value_start, cursor));
            }
        }
    }
    // Overlapping matches (e.g. "token" inside "access_token") keep the widest.
    out.sort_by_key(|r| (r.0, std::cmp::Reverse(r.1)));
    out.dedup_by(|a, b| a.0 < b.1);
    out
}

fn private_key_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for start in find_ci(input, "-----BEGIN ") {
        let tail = &input[start..];
        let Some(rel_end) = find_ci(tail, "PRIVATE KEY-----").first().copied() else {
            continue;
        };
        out.push((start, start + rel_end + "PRIVATE KEY-----".len()));
    }
    out
}

fn jwt_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for start in find_ci(input, "eyj") {
        if start > 0
            && input[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            continue;
        }
        let mut end = start;
        let mut dots = 0;
        for (idx, ch) in input[start..].char_indices() {
            if ch == '.' {
                dots += 1;
                end = start + idx + 1;
            } else if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                end = start + idx + ch.len_utf8();
            } else {
                break;
            }
        }
        while end > start && input.as_bytes()[end - 1] == b'.' {
            end -= 1;
        }
        if dots >= 2 && end - start >= 20 {
            out.push((start, end));
        }
    }
    out
}

fn email_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    for at in 0..bytes.len() {
        if bytes[at] != b'@' {
            continue;
        }
        let mut local = at;
        while local > 0 {
            let ch = input[..local].chars().next_back().unwrap();
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-') {
                local -= ch.len_utf8();
            } else {
                break;
            }
        }
        let mut domain = at + 1;
        while domain < bytes.len() {
            let ch = input[domain..].chars().next().unwrap();
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-') {
                domain += ch.len_utf8();
            } else {
                break;
            }
        }
        let domain_str = &input[at + 1..domain];
        let tld = domain_str.rsplit('.').next().unwrap_or_default();
        if local < at
            && domain_str.contains('.')
            && tld.len() >= 2
            && tld.chars().all(|c| c.is_ascii_alphabetic())
        {
            out.push((local, domain));
        }
    }
    out
}

fn ipv4_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    for start in 0..bytes.len() {
        if !bytes[start].is_ascii_digit()
            || start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.')
        {
            continue;
        }
        let mut cursor = start;
        let mut groups = Vec::new();
        loop {
            let group_start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_digit() && cursor - group_start < 3
            {
                cursor += 1;
            }
            if cursor == group_start {
                break;
            }
            let Ok(value) = input[group_start..cursor].parse::<u8>() else {
                break;
            };
            groups.push(value);
            if groups.len() == 4 {
                break;
            }
            if cursor >= bytes.len() || bytes[cursor] != b'.' {
                break;
            }
            cursor += 1;
        }
        if groups.len() == 4
            && (cursor >= bytes.len() || (bytes[cursor] != b'.' && !bytes[cursor].is_ascii_digit()))
        {
            out.push((start, cursor));
        }
    }
    out
}

fn ssn_ranges(input: &str) -> Vec<(usize, usize)> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    for start in 0..bytes.len().saturating_sub(10) {
        let s = &bytes[start..start + 11];
        let shape = s[0].is_ascii_digit()
            && s[1].is_ascii_digit()
            && s[2].is_ascii_digit()
            && s[3] == b'-'
            && s[4].is_ascii_digit()
            && s[5].is_ascii_digit()
            && s[6] == b'-'
            && s[7].is_ascii_digit()
            && s[8].is_ascii_digit()
            && s[9].is_ascii_digit()
            && s[10].is_ascii_digit();
        if shape && (start == 0 || !bytes[start - 1].is_ascii_digit()) {
            out.push((start, start + 11));
        }
    }
    out
}

fn luhn_ok(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let mut d = match ch.to_digit(10) {
            Some(d) => d,
            None => return false,
        };
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

fn payment_card_ranges(input: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if !bytes[cursor].is_ascii_digit()
            || cursor > 0 && (bytes[cursor - 1].is_ascii_digit() || bytes[cursor - 1] == b'-')
        {
            cursor += 1;
            continue;
        }
        let start = cursor;
        let mut digits = String::new();
        while cursor < bytes.len() {
            let ch = bytes[cursor] as char;
            if ch.is_ascii_digit() {
                digits.push(ch);
                cursor += 1;
            } else if matches!(ch, ' ' | '-')
                && cursor + 1 < bytes.len()
                && bytes[cursor + 1].is_ascii_digit()
            {
                cursor += 1;
            } else {
                break;
            }
        }
        if (13..=19).contains(&digits.len()) && luhn_ok(&digits) {
            out.push((start, cursor));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bearer_tokens_and_jwts() {
        let policy = RedactionPolicy::default();
        let text = "Authorization: Bearer abcDEF123.token-xyz and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";
        let result = policy.redact_text(text);
        assert!(!result.value.contains("abcDEF123"));
        assert!(result.value.contains("[REDACTED:BEARER]"));
        assert!(result.value.contains("[REDACTED:JWT]"));
        assert_eq!(result.report.rules["bearer_token"], 1);
        assert_eq!(result.report.rules["jwt"], 1);
    }

    #[test]
    fn redacts_secret_keys_in_json_without_touching_internal_fields() {
        let policy = RedactionPolicy::default();
        let input = serde_json::json!({
            "api_key": "supersecret",
            "nested": {"password": "hunter2", "note": "call alice@example.com"},
            "_fs_schema": "filter_suggestion",
            "count": 3
        });
        let result = policy.redact_json(&input);
        assert_eq!(result.value["api_key"], "[REDACTED:SENSITIVE_KEY]");
        assert_eq!(
            result.value["nested"]["password"],
            "[REDACTED:SENSITIVE_KEY]"
        );
        assert_eq!(result.value["_fs_schema"], "filter_suggestion");
        assert_eq!(result.value["count"], 3);
        assert!(
            result.value["nested"]["note"]
                .as_str()
                .unwrap()
                .contains("[REDACTED:EMAIL]")
        );
        assert!(result.report.redacted());
        assert_eq!(result.report.dropped_keys.len(), 2);
    }

    #[test]
    fn redacts_pii_and_private_keys() {
        let policy = RedactionPolicy::default();
        let text = "owner jane.doe@example.org at 10.20.30.40 ssn 123-45-6789 key -----BEGIN RSA PRIVATE KEY-----";
        let result = policy.redact_text(text);
        assert!(result.value.contains("[REDACTED:EMAIL]"));
        assert!(result.value.contains("[REDACTED:IPV4]"));
        assert!(result.value.contains("[REDACTED:PII]"));
        assert!(result.value.contains("[REDACTED:PRIVATE_KEY]"));
        assert!(!result.report.rules.is_empty());
    }

    #[test]
    fn clean_text_is_unchanged() {
        let policy = RedactionPolicy::default();
        let result = policy.redact_text("scan three hosts and summarize the findings");
        assert_eq!(result.value, "scan three hosts and summarize the findings");
        assert!(!result.report.redacted());
    }
}
