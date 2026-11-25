//! Minimal JSON-schema-like validation for structured AI outputs.
//!
//! This is intentionally small and deterministic: a spec declares expected JSON
//! types for named properties and a list of required keys. It is enough to
//! gate advisory suggestions before they reach the UI or any downstream job.

use crate::{AiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// JSON types understood by [`JsonSchemaSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonType {
    String,
    Number,
    Integer,
    Boolean,
    Array,
    Object,
    Null,
    Any,
}

impl JsonType {
    fn matches(self, value: &Value) -> bool {
        match self {
            Self::String => value.is_string(),
            Self::Number => value.is_number(),
            Self::Integer => value.as_i64().is_some() || (value.as_u64().is_some()),
            Self::Boolean => value.is_boolean(),
            Self::Array => value.is_array(),
            Self::Object => value.is_object(),
            Self::Null => value.is_null(),
            Self::Any => true,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Number => "number",
            Self::Integer => "integer",
            Self::Boolean => "boolean",
            Self::Array => "array",
            Self::Object => "object",
            Self::Null => "null",
            Self::Any => "any",
        }
    }
}

/// A versioned, simple JSON schema used by prompt templates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonSchemaSpec {
    pub id: String,
    pub version: String,
    /// Expected types for known properties.
    pub properties: BTreeMap<String, JsonType>,
    /// Keys that must be present in the top-level object.
    pub required: Vec<String>,
    /// Whether undeclared keys are tolerated.
    pub additional_properties: bool,
}

impl JsonSchemaSpec {
    /// Validate a JSON value, returning every violation found.
    pub fn validate(&self, value: &Value) -> std::result::Result<(), Vec<SchemaError>> {
        let mut errors = Vec::new();
        let Some(obj) = value.as_object() else {
            return Err(vec![SchemaError {
                path: "$".into(),
                message: "expected a JSON object".into(),
            }]);
        };
        for key in &self.required {
            if !obj.contains_key(key) {
                errors.push(SchemaError {
                    path: format!("$.{key}"),
                    message: "missing required key".into(),
                });
            }
        }
        for (key, val) in obj {
            match self.properties.get(key) {
                Some(expected) if !expected.matches(val) => errors.push(SchemaError {
                    path: format!("$.{key}"),
                    message: format!("expected {}", expected.label()),
                }),
                None if !self.additional_properties => errors.push(SchemaError {
                    path: format!("$.{key}"),
                    message: "additional property is not allowed".into(),
                }),
                _ => {}
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Convenience boolean form of [`JsonSchemaSpec::validate`].
    pub fn is_valid(&self, value: &Value) -> bool {
        self.validate(value).is_ok()
    }
}

/// A single structured-output validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaError {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// Extract a JSON object from model text (optionally fenced in Markdown).
///
/// Never evaluates code; it only locates balanced braces/brackets.
pub fn extract_json(content: &str) -> Result<Value> {
    let text = content.trim();
    let trimmed = text
        .strip_prefix("```json")
        .or_else(|| text.strip_prefix("```JSON"))
        .or_else(|| text.strip_prefix("```"))
        .map(|rest| rest.trim_start_matches(|c| c == '\r' || c == '\n'))
        .unwrap_or(text);
    let trimmed = trimmed
        .strip_suffix("```")
        .map(|rest| rest.trim_end())
        .unwrap_or(trimmed);

    let start = trimmed
        .find(|c| c == '{' || c == '[')
        .ok_or_else(|| AiError::InvalidOutput("no JSON object or array found".into()))?;
    let candidate = &trimmed[start..];
    let mut end = None;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (idx, ch) in candidate.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end = Some(idx + ch.len_utf8());
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end.ok_or_else(|| AiError::InvalidOutput("unbalanced JSON".into()))?;
    serde_json::from_str(&candidate[..end])
        .map_err(|e| AiError::InvalidOutput(format!("invalid JSON: {e}")))
}

/// Parse model output and validate it against `spec`.
pub fn validate_against(content: &str, spec: &JsonSchemaSpec) -> Result<Value> {
    let value = extract_json(content)?;
    spec.validate(&value).map_err(|errors| {
        AiError::InvalidOutput(format!(
            "{}",
            errors
                .first()
                .map_or_else(|| "schema violation".into(), |e| e.to_string())
        ))
    })?;
    Ok(value)
}

fn spec(
    id: &str,
    version: &str,
    properties: &[(&str, JsonType)],
    required: &[&str],
) -> JsonSchemaSpec {
    JsonSchemaSpec {
        id: id.into(),
        version: version.into(),
        properties: properties
            .iter()
            .map(|(k, v)| ((*k).to_string(), *v))
            .collect(),
        required: required.iter().map(|s| (*s).to_string()).collect(),
        additional_properties: true,
    }
}

/// Built-in structured-output schemas referenced by prompt templates.
pub fn builtin_schema(id: &str) -> Option<JsonSchemaSpec> {
    let advisory = ("advisory", JsonType::Boolean);
    let confidence = ("confidence", JsonType::Number);
    let evidence = ("evidence_refs", JsonType::Array);
    match id {
        "filter_suggestion" => Some(spec(
            "filter_suggestion",
            "1.0.0",
            &[
                ("filter", JsonType::Object),
                ("rationale", JsonType::String),
                confidence,
                evidence,
                advisory,
                ("preview", JsonType::Object),
            ],
            &[
                "filter",
                "rationale",
                "confidence",
                "evidence_refs",
                "advisory",
            ],
        )),
        "findings_summary" => Some(spec(
            "findings_summary",
            "1.0.0",
            &[
                ("summary", JsonType::String),
                ("key_points", JsonType::Array),
                confidence,
                evidence,
                advisory,
            ],
            &[
                "summary",
                "key_points",
                "confidence",
                "evidence_refs",
                "advisory",
            ],
        )),
        "report_section_draft" => Some(spec(
            "report_section_draft",
            "1.0.0",
            &[
                ("title", JsonType::String),
                ("body", JsonType::String),
                confidence,
                evidence,
                advisory,
            ],
            &["title", "body", "confidence", "evidence_refs", "advisory"],
        )),
        "triage_label" => Some(spec(
            "triage_label",
            "1.0.0",
            &[
                ("label", JsonType::String),
                ("reason", JsonType::String),
                confidence,
                evidence,
                advisory,
            ],
            &["label", "reason", "confidence", "evidence_refs", "advisory"],
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_required_keys_and_types() {
        let schema = builtin_schema("filter_suggestion").unwrap();
        let ok = serde_json::json!({
            "filter": {"status": ["high"]},
            "rationale": "test",
            "confidence": 0.5,
            "evidence_refs": ["f:1"],
            "advisory": true,
        });
        assert!(schema.is_valid(&ok));
        let bad = serde_json::json!({
            "filter": "not-an-object",
            "rationale": "test",
            "confidence": 0.5,
            "evidence_refs": ["f:1"],
        });
        let errors = schema.validate(&bad).unwrap_err();
        assert!(errors.iter().any(|e| e.path == "$.filter"));
        assert!(errors.iter().any(|e| e.path == "$.advisory"));
    }

    #[test]
    fn extracts_json_from_fenced_text() {
        let text = "Here you go:\n```json\n{\"summary\":\"ok\"}\n```";
        let value = extract_json(text).unwrap();
        assert_eq!(value["summary"], "ok");
        assert!(extract_json("plain text").is_err());
    }
}
