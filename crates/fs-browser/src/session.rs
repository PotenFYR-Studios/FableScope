//! Auth/session capture models (references only) and the user-in-the-loop
//! resolution API. Every state change emits an auditable event.

use crate::model::*;
use crate::redaction::{redact_value, scrub_string};
use crate::replay::ReplayError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use uuid::Uuid;

/// A reusable auth profile declaration. No cookies, tokens or passwords are
/// stored here — only references into an external store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProfile {
    pub id: Uuid,
    pub name: String,
    pub scope_hint: Vec<String>,
    pub secrets: Vec<SecretRef>,
    pub cookies_ref: Option<SecretRef>,
    pub storage_ref: Option<SecretRef>,
    pub created_at: DateTime<Utc>,
}

impl AuthProfile {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            scope_hint: Vec::new(),
            secrets: Vec::new(),
            cookies_ref: None,
            storage_ref: None,
            created_at: Utc::now(),
        }
    }

    pub fn add_secret(&mut self, secret: SecretRef) -> &mut Self {
        self.secrets.push(secret);
        self
    }

    pub fn as_ref(&self) -> AuthProfileRef {
        AuthProfileRef {
            profile_id: self.id.to_string(),
            store: "local-auth-profile".into(),
            label: Some(self.name.clone()),
            secret_refs: self.secrets.clone(),
        }
    }

    /// Capture session metadata without ever copying secret values.
    pub fn capture_session(&self, flow_id: Uuid) -> SessionCapture {
        let metadata = json!({
            "profile_name": self.name,
            "scope_hint": self.scope_hint,
            "secret_reference_count": self.secrets.len(),
            "contains_secret_values": false,
        });
        SessionCapture {
            id: Uuid::new_v4(),
            flow_id,
            profile_id: self.id,
            secrets: self.secrets.clone(),
            cookies_ref: self.cookies_ref.clone(),
            storage_ref: self.storage_ref.clone(),
            redacted: true,
            metadata: redact_value(&metadata, &[]),
            captured_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionCapture {
    pub id: Uuid,
    pub flow_id: Uuid,
    pub profile_id: Uuid,
    pub secrets: Vec<SecretRef>,
    pub cookies_ref: Option<SecretRef>,
    pub storage_ref: Option<SecretRef>,
    pub redacted: bool,
    pub metadata: serde_json::Value,
    pub captured_at: DateTime<Utc>,
}

impl SessionCapture {
    pub fn to_redacted_json(&self) -> serde_json::Result<String> {
        // Secret *references* are safe to retain; redaction targets sensitive
        // key names and accidental value leaks, not the reference pointers.
        serde_json::to_string(&redact_value(&serde_json::to_value(self)?, &[]))
    }
}

/// Owns the pending pauses of a replay and resolves them only via explicit
/// operator calls. The caller supplies references, never raw secret values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionController {
    pub flow_id: Uuid,
    pub pauses: BTreeMap<Uuid, PauseRequest>,
    pub events: Vec<AuditEvent>,
}

impl SessionController {
    pub fn new(flow_id: Uuid) -> Self {
        Self {
            flow_id,
            pauses: BTreeMap::new(),
            events: Vec::new(),
        }
    }

    pub fn from_plan(plan: &ReplayPlan) -> Self {
        let mut controller = Self::new(plan.flow_id);
        for pause in &plan.prompts {
            controller.pauses.insert(pause.id, pause.clone());
            controller.events.push(AuditEvent {
                id: Uuid::new_v4(),
                at: Utc::now(),
                flow_id: plan.flow_id,
                pause_id: Some(pause.id),
                action: AuditAction::PauseRequested,
                actor: "system".into(),
                detail: json!({
                    "kind": pause.kind.as_str(),
                    "step_index": pause.step_index,
                    "prompt": scrub_string(&pause.prompt, &[]),
                }),
            });
        }
        controller
    }

    pub fn pending(&self) -> Vec<&PauseRequest> {
        self.pauses
            .values()
            .filter(|p| p.state == PauseState::Pending)
            .collect()
    }

    /// Supply a reference to a one-time code (e.g. `vault://session/otp`).
    /// The value itself is never accepted or stored.
    pub fn resume_with_otp(
        &mut self,
        pause_id: Uuid,
        value_ref: impl Into<String>,
    ) -> Result<AuditEvent, ReplayError> {
        let kind = self.require_pending(pause_id)?;
        if kind != PauseKind::Otp && kind != PauseKind::Secret {
            return Err(ReplayError::InvalidFlow(format!(
                "pause {pause_id} is {}, not otp",
                kind.as_str()
            )));
        }
        let value_ref = scrub_string(&value_ref.into(), &[]);
        self.mark(pause_id, PauseState::Resolved);
        Ok(self.event(
            Some(pause_id),
            AuditAction::OtpSupplied,
            "operator",
            json!({ "value_ref": value_ref }),
        ))
    }

    pub fn resume_with_approval(
        &mut self,
        pause_id: Uuid,
        note: impl Into<String>,
    ) -> Result<AuditEvent, ReplayError> {
        let kind = self.require_pending(pause_id)?;
        if kind != PauseKind::Approval && kind != PauseKind::Captcha {
            return Err(ReplayError::InvalidFlow(format!(
                "pause {pause_id} is {}, not approval",
                kind.as_str()
            )));
        }
        let note = scrub_string(&note.into(), &[]);
        self.mark(pause_id, PauseState::Resolved);
        Ok(self.event(
            Some(pause_id),
            AuditAction::ApprovalGranted,
            "operator",
            json!({ "note": note }),
        ))
    }

    pub fn skip(
        &mut self,
        pause_id: Uuid,
        reason: impl Into<String>,
    ) -> Result<AuditEvent, ReplayError> {
        self.require_pending(pause_id)?;
        let reason = scrub_string(&reason.into(), &[]);
        self.mark(pause_id, PauseState::Skipped);
        Ok(self.event(
            Some(pause_id),
            AuditAction::Skipped,
            "operator",
            json!({ "reason": reason }),
        ))
    }

    /// Abort the whole session; all still-pending pauses become aborted.
    pub fn abort(&mut self, reason: impl Into<String>) -> AuditEvent {
        let reason = scrub_string(&reason.into(), &[]);
        let pending: Vec<Uuid> = self.pending().iter().map(|p| p.id).collect();
        for id in pending {
            self.mark(id, PauseState::Aborted);
        }
        self.event(
            None,
            AuditAction::Aborted,
            "operator",
            json!({ "reason": reason }),
        )
    }

    fn require_pending(&self, pause_id: Uuid) -> Result<PauseKind, ReplayError> {
        match self.pauses.get(&pause_id) {
            None => Err(ReplayError::PauseNotFound(pause_id)),
            Some(p) if p.state != PauseState::Pending => {
                Err(ReplayError::PauseNotPending(pause_id))
            }
            Some(p) => Ok(p.kind),
        }
    }

    fn mark(&mut self, pause_id: Uuid, state: PauseState) {
        if let Some(pause) = self.pauses.get_mut(&pause_id) {
            pause.state = state;
        }
    }

    fn event(
        &mut self,
        pause_id: Option<Uuid>,
        action: AuditAction,
        actor: &str,
        detail: serde_json::Value,
    ) -> AuditEvent {
        let event = AuditEvent {
            id: Uuid::new_v4(),
            at: Utc::now(),
            flow_id: self.flow_id,
            pause_id,
            action,
            actor: actor.into(),
            detail,
        };
        self.events.push(event.clone());
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::ReplayEngine;

    fn pause_id_of(controller: &SessionController, kind: PauseKind) -> Uuid {
        controller
            .pending()
            .iter()
            .find(|p| p.kind == kind)
            .map(|p| p.id)
            .unwrap_or_else(|| panic!("no pending {kind:?} pause"))
    }

    fn plan_with_pauses() -> ReplayPlan {
        let mut flow = RecordedFlow::new(
            "gated",
            fs_core::ScopePolicy {
                allow: vec!["example.com".into()],
                deny: vec![],
            },
            "tester",
        );
        flow.push_step(BrowserStep::Navigate {
            url: "https://app.example.com/".into(),
        });
        flow.push_step(BrowserStep::OtpPrompt {
            prompt: "otp=123456".into(),
        });
        flow.push_step(BrowserStep::CaptchaPrompt {
            prompt: "solve captcha".into(),
        });
        flow.push_step(BrowserStep::ManualApproval {
            reason: "approve download".into(),
        });
        ReplayEngine::new().plan(&flow).unwrap()
    }

    #[test]
    fn auth_profile_captures_references_only() {
        let mut profile = AuthProfile::new("lab account");
        profile.add_secret(SecretRef::new("vault", "lab/password"));
        profile.cookies_ref = Some(SecretRef::new("vault", "lab/cookies"));
        let capture = profile.capture_session(Uuid::new_v4());
        assert!(capture.redacted);
        assert_eq!(capture.secrets[0].uri(), "vault://lab/password");
        let json = capture.to_redacted_json().unwrap();
        assert!(json.contains("lab/password"));
        assert!(json.contains("vault"));
        assert!(!json.contains("contains_secret_values\":true"));
    }

    #[test]
    fn controller_seeds_pause_events() {
        let plan = plan_with_pauses();
        let controller = SessionController::from_plan(&plan);
        assert_eq!(controller.pending().len(), 3);
        assert_eq!(controller.events.len(), 3);
        assert!(
            controller
                .events
                .iter()
                .all(|e| e.action == AuditAction::PauseRequested)
        );
    }

    #[test]
    fn otp_resolution_is_auditable_and_single_use() {
        let plan = plan_with_pauses();
        let mut controller = SessionController::from_plan(&plan);
        let otp = pause_id_of(&controller, PauseKind::Otp);
        let event = controller
            .resume_with_otp(otp, "vault://session/otp")
            .unwrap();
        assert_eq!(event.action, AuditAction::OtpSupplied);
        assert!(event.detail.to_string().contains("vault://session/otp"));
        assert_eq!(controller.pending().len(), 2);
        assert!(matches!(
            controller.resume_with_otp(otp, "vault://session/otp"),
            Err(ReplayError::PauseNotPending(_))
        ));
    }

    #[test]
    fn captcha_uses_approval_path() {
        let plan = plan_with_pauses();
        let mut controller = SessionController::from_plan(&plan);
        let captcha = pause_id_of(&controller, PauseKind::Captcha);
        controller
            .resume_with_approval(captcha, "operator solved")
            .unwrap();
        assert!(
            controller
                .events
                .iter()
                .any(|e| e.action == AuditAction::ApprovalGranted)
        );
        assert_eq!(controller.pending().len(), 2);
    }

    #[test]
    fn skip_and_abort_produce_events() {
        let plan = plan_with_pauses();
        let mut controller = SessionController::from_plan(&plan);
        let first = pause_id_of(&controller, PauseKind::Approval);
        controller.skip(first, "not available").unwrap();
        let event = controller.abort("engagement paused");
        assert_eq!(event.action, AuditAction::Aborted);
        assert!(controller.pending().is_empty());
        assert!(
            controller
                .pauses
                .values()
                .any(|p| p.state == PauseState::Skipped)
        );
        assert!(
            controller
                .pauses
                .values()
                .any(|p| p.state == PauseState::Aborted)
        );
        assert!(
            controller
                .events
                .iter()
                .any(|e| e.action == AuditAction::Skipped)
        );
    }

    #[test]
    fn missing_pause_is_an_error() {
        let mut controller = SessionController::new(Uuid::new_v4());
        assert!(matches!(
            controller.resume_with_approval(Uuid::new_v4(), "ok"),
            Err(ReplayError::PauseNotFound(_))
        ));
    }

    #[test]
    fn audit_events_never_keep_raw_otp_values() {
        let plan = plan_with_pauses();
        let mut controller = SessionController::from_plan(&plan);
        let otp = pause_id_of(&controller, PauseKind::Otp);
        controller.resume_with_otp(otp, "otp=654321").unwrap();
        let json = serde_json::to_string(&controller.events).unwrap();
        // A reference is scrubbed as a sensitive assignment, not stored as a code.
        assert!(!json.contains("654321"));
    }
}
