use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A single header/body signature. All configured conditions must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TechRule {
    pub tag: String,
    pub header_name: Option<String>,
    pub header_contains: Option<String>,
    pub body_contains: Option<String>,
}

impl TechRule {
    pub fn header(
        tag: impl Into<String>,
        name: impl Into<String>,
        contains: impl Into<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            header_name: Some(name.into()),
            header_contains: Some(contains.into()),
            body_contains: None,
        }
    }

    pub fn body(tag: impl Into<String>, needle: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            header_name: None,
            header_contains: None,
            body_contains: Some(needle.into()),
        }
    }

    pub fn matches(&self, headers: &[(String, String)], body: &str) -> bool {
        let mut matched = false;
        if let (Some(name), Some(needle)) = (&self.header_name, &self.header_contains) {
            let name = name.to_ascii_lowercase();
            let needle = needle.to_ascii_lowercase();
            matched = headers.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case(&name) && value.to_ascii_lowercase().contains(&needle)
            });
            if !matched {
                return false;
            }
        }
        if let Some(needle) = &self.body_contains {
            let needle = needle.to_ascii_lowercase();
            if !body.to_ascii_lowercase().contains(&needle) {
                return false;
            }
            matched = true;
        }
        matched
    }
}

/// Built-in, deterministic signatures for common server/framework markers.
pub fn default_rules() -> Vec<TechRule> {
    vec![
        TechRule::header("nginx", "server", "nginx"),
        TechRule::header("apache", "server", "apache"),
        TechRule::header("cloudflare", "server", "cloudflare"),
        TechRule::header("cloudflare", "cf-ray", ""),
        TechRule::header("php", "x-powered-by", "php"),
        TechRule::header("asp.net", "x-powered-by", "asp.net"),
        TechRule::header("express", "x-powered-by", "express"),
        TechRule::header("next.js", "x-powered-by", "next.js"),
        TechRule::header("django", "set-cookie", "csrftoken"),
        TechRule::body("wordpress", "wp-content"),
        TechRule::body("react", "react-root"),
        TechRule::body("next.js", "/_next/static/"),
        TechRule::body("graphql", "__schema"),
        TechRule::body("jquery", "jquery"),
    ]
}

/// Return unique tags in lexical order.
pub fn detect(headers: &[(String, String)], body: &str, rules: &[TechRule]) -> Vec<String> {
    let mut tags = BTreeSet::new();
    for rule in rules {
        if rule.matches(headers, body) {
            tags.insert(rule.tag.clone());
        }
    }
    tags.into_iter().collect()
}

pub fn detect_default(headers: &[(String, String)], body: &str) -> Vec<String> {
    detect(headers, body, &default_rules())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn detects_nginx_php_and_wordpress_sorted() {
        let headers = vec![
            header("Server", "nginx/1.24"),
            header("X-Powered-By", "PHP/8.2"),
        ];
        let tags = detect_default(&headers, "<link href='/wp-content/themes/x.css'>");
        assert_eq!(tags, vec!["nginx", "php", "wordpress"]);
    }

    #[test]
    fn matching_is_case_insensitive() {
        let headers = vec![header("SERVER", "NGiNX/1.2"), header("CF-RAY", "abc")];
        let tags = detect_default(&headers, "");
        assert_eq!(tags, vec!["cloudflare", "nginx"]);
    }

    #[test]
    fn empty_inputs_have_no_tags_and_duplicates_collapse() {
        assert!(detect_default(&[], "").is_empty());
        let rules = vec![
            TechRule::header("dup", "server", "nginx"),
            TechRule::body("dup", "nginx"),
        ];
        let tags = detect(&[header("server", "nginx")], "nginx", &rules);
        assert_eq!(tags, vec!["dup"]);
    }

    #[test]
    fn rule_without_conditions_never_matches_and_custom_rules_work() {
        let empty = TechRule {
            tag: "empty".into(),
            header_name: None,
            header_contains: None,
            body_contains: None,
        };
        assert!(!empty.matches(&[header("server", "x")], "anything"));
        let custom = TechRule::body("internal-tool", "x-internal-marker");
        assert!(custom.matches(&[], "prefix X-INTERNAL-MARKER suffix"));
    }
}
