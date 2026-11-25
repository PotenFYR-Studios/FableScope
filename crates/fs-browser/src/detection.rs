//! Heuristic detection of auth/MFA/challenge/rate-limit/session states.
//! Rules inspect URL, HTTP status and response body indicators only.

use crate::model::{PauseKind, PauseRequest};
use crate::redaction::{scrub_string, url_for_evidence};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionKind {
    AuthFailure,
    MfaChallenge,
    CaptchaChallenge,
    RateLimit,
    SessionExpiry,
}

impl DetectionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthFailure => "auth_failure",
            Self::MfaChallenge => "mfa_challenge",
            Self::CaptchaChallenge => "captcha_challenge",
            Self::RateLimit => "rate_limit",
            Self::SessionExpiry => "session_expiry",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Url,
    Status,
    Body,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRule {
    pub kind: DetectionKind,
    pub signal: SignalKind,
    /// Substring for URL/body signals; ignored for status signals.
    pub needle: String,
    /// Exact status for status signals.
    pub status: Option<u16>,
    pub case_insensitive: bool,
}

impl DetectionRule {
    pub fn text(kind: DetectionKind, signal: SignalKind, needle: &str) -> Self {
        Self {
            kind,
            signal,
            needle: needle.to_string(),
            status: None,
            case_insensitive: true,
        }
    }

    pub fn status(kind: DetectionKind, status: u16) -> Self {
        Self {
            kind,
            signal: SignalKind::Status,
            needle: status.to_string(),
            status: Some(status),
            case_insensitive: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionMatch {
    pub kind: DetectionKind,
    pub signal: SignalKind,
    /// Only the matched indicator is retained; raw bodies and query secrets are not.
    pub evidence: String,
    pub rule: String,
}

pub fn default_rules() -> Vec<DetectionRule> {
    use DetectionKind::*;
    use SignalKind::*;
    vec![
        DetectionRule::status(AuthFailure, 401),
        DetectionRule::status(AuthFailure, 403),
        DetectionRule::text(AuthFailure, Body, "invalid credentials"),
        DetectionRule::text(AuthFailure, Body, "invalid username or password"),
        DetectionRule::text(AuthFailure, Body, "unauthorized"),
        DetectionRule::text(MfaChallenge, Url, "/mfa"),
        DetectionRule::text(MfaChallenge, Url, "/2fa"),
        DetectionRule::text(MfaChallenge, Body, "multi-factor"),
        DetectionRule::text(MfaChallenge, Body, "verification code"),
        DetectionRule::text(CaptchaChallenge, Url, "/captcha"),
        DetectionRule::text(CaptchaChallenge, Body, "captcha"),
        DetectionRule::text(CaptchaChallenge, Body, "are you a robot"),
        DetectionRule::status(RateLimit, 429),
        DetectionRule::text(RateLimit, Body, "too many requests"),
        DetectionRule::text(RateLimit, Body, "rate limit"),
        DetectionRule::text(SessionExpiry, Url, "/session/expired"),
        DetectionRule::text(SessionExpiry, Body, "session expired"),
        DetectionRule::text(SessionExpiry, Body, "session has expired"),
    ]
}

/// Evaluate rules against observed URL/status/body. Results are redacted and
/// deduplicated by (kind, signal, evidence).
pub fn detect(url: &str, status: u16, body: &str) -> Vec<DetectionMatch> {
    detect_with_rules(url, status, body, &default_rules())
}

pub fn detect_with_rules(
    url: &str,
    status: u16,
    body: &str,
    rules: &[DetectionRule],
) -> Vec<DetectionMatch> {
    let mut matches = Vec::new();
    for rule in rules {
        let (signal, evidence) = match rule.signal {
            SignalKind::Url => (
                SignalKind::Url,
                contains(url, &rule.needle, rule.case_insensitive).then(|| url_for_evidence(url)),
            ),
            SignalKind::Status => (
                SignalKind::Status,
                rule.status
                    .is_some_and(|expected| expected == status)
                    .then(|| rule.needle.clone()),
            ),
            SignalKind::Body => (
                SignalKind::Body,
                contains(body, &rule.needle, rule.case_insensitive).then(|| rule.needle.clone()),
            ),
        };
        if let Some(evidence) = evidence {
            let item = DetectionMatch {
                kind: rule.kind,
                signal,
                evidence: scrub_string(&evidence, &[]),
                rule: rule.needle.clone(),
            };
            if !matches.contains(&item) {
                matches.push(item);
            }
        }
    }
    matches
}

fn contains(haystack: &str, needle: &str, case_insensitive: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    if case_insensitive {
        haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    } else {
        haystack.contains(needle)
    }
}

/// Map the highest-priority detection to the human-in-the-loop pause it needs.
pub fn recommended_pause(matches: &[DetectionMatch]) -> Option<PauseKind> {
    let priority = [
        DetectionKind::CaptchaChallenge,
        DetectionKind::MfaChallenge,
        DetectionKind::SessionExpiry,
        DetectionKind::AuthFailure,
        DetectionKind::RateLimit,
    ];
    for kind in priority {
        if matches.iter().any(|m| m.kind == kind) {
            return match kind {
                DetectionKind::CaptchaChallenge => Some(PauseKind::Captcha),
                DetectionKind::MfaChallenge => Some(PauseKind::Otp),
                _ => Some(PauseKind::Approval),
            };
        }
    }
    None
}

/// Build a pause request for a detected interaction (never auto-resolves it).
pub fn pause_for_detection(
    flow_id: Uuid,
    step_index: usize,
    detection: &DetectionMatch,
) -> Option<PauseRequest> {
    recommended_pause(std::slice::from_ref(detection))
        .map(|kind| PauseRequest::new(flow_id, step_index, kind, detection.kind.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_auth_failure_by_status_and_body() {
        let matches = detect("https://example.com/login", 401, "Invalid credentials");
        assert!(matches.iter().any(|m| m.kind == DetectionKind::AuthFailure));
        assert!(matches.iter().any(|m| m.signal == SignalKind::Body));
    }

    #[test]
    fn detects_mfa_challenge_by_url() {
        let matches = detect("https://example.com/mfa?next=%2Fhome", 200, "");
        assert!(
            matches
                .iter()
                .any(|m| m.kind == DetectionKind::MfaChallenge)
        );
        assert_eq!(recommended_pause(&matches), Some(PauseKind::Otp));
    }

    #[test]
    fn detects_captcha_challenge() {
        let matches = detect("https://example.com/", 200, "Please solve the captcha");
        assert!(
            matches
                .iter()
                .any(|m| m.kind == DetectionKind::CaptchaChallenge)
        );
        assert_eq!(recommended_pause(&matches), Some(PauseKind::Captcha));
    }

    #[test]
    fn detects_rate_limit_and_session_expiry() {
        let limited = detect("https://example.com/api", 429, "");
        assert!(limited.iter().any(|m| m.kind == DetectionKind::RateLimit));
        let expired = detect(
            "https://example.com/app",
            200,
            "Session expired. Sign in again.",
        );
        assert!(
            expired
                .iter()
                .any(|m| m.kind == DetectionKind::SessionExpiry)
        );
    }

    #[test]
    fn evidence_never_leaks_query_secrets_or_whole_body() {
        let matches = detect(
            "https://example.com/mfa?code=123456",
            200,
            "unique body marker captcha",
        );
        let evidence: Vec<&str> = matches.iter().map(|m| m.evidence.as_str()).collect();
        assert!(!evidence.iter().any(|e| e.contains("123456")));
        assert!(!evidence.iter().any(|e| e.contains("unique body marker")));
        assert!(evidence.contains(&"captcha"));
    }

    #[test]
    fn clean_response_has_no_matches() {
        assert!(detect("https://example.com/dashboard", 200, "Welcome").is_empty());
    }

    #[test]
    fn detection_pauses_are_requests_not_execution() {
        let m = DetectionMatch {
            kind: DetectionKind::MfaChallenge,
            signal: SignalKind::Body,
            evidence: "verification code".into(),
            rule: "verification code".into(),
        };
        let pause = pause_for_detection(Uuid::new_v4(), 7, &m).unwrap();
        assert_eq!(pause.kind, PauseKind::Otp);
        assert_eq!(pause.step_index, 7);
        assert_eq!(pause.state, crate::model::PauseState::Pending);
    }
}
