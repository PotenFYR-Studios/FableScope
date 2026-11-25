use crate::error::{ApiError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
    Auditor,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Permission {
    JobsView,
    JobsStart,
    JobsStop,
    FindingsView,
    FindingsWrite,
    ReportsExport,
    ToolsRun,
    SettingsWrite,
    AuditView,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::JobsView => "jobs:view",
            Self::JobsStart => "jobs:start",
            Self::JobsStop => "jobs:stop",
            Self::FindingsView => "findings:view",
            Self::FindingsWrite => "findings:write",
            Self::ReportsExport => "reports:export",
            Self::ToolsRun => "tools:run",
            Self::SettingsWrite => "settings:write",
            Self::AuditView => "audit:view",
        }
    }
}

impl Role {
    pub fn allows(self, permission: Permission) -> bool {
        match self {
            Role::Viewer => matches!(permission, Permission::JobsView | Permission::FindingsView),
            Role::Operator => matches!(
                permission,
                Permission::JobsView
                    | Permission::JobsStart
                    | Permission::JobsStop
                    | Permission::FindingsView
                    | Permission::FindingsWrite
                    | Permission::ReportsExport
                    | Permission::ToolsRun
            ),
            Role::Admin => true,
            Role::Auditor => matches!(
                permission,
                Permission::JobsView
                    | Permission::FindingsView
                    | Permission::ReportsExport
                    | Permission::AuditView
            ),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthContext {
    pub subject: String,
    pub roles: Vec<Role>,
}

impl AuthContext {
    /// Used only for a loopback server configured without a token.
    pub fn anonymous() -> Self {
        Self {
            subject: "anonymous".into(),
            roles: vec![Role::Viewer],
        }
    }

    /// A bearer-token principal is an administrator of the local instance.
    pub fn token() -> Self {
        Self {
            subject: "api-token".into(),
            roles: vec![Role::Admin],
        }
    }

    pub fn with_roles(subject: impl Into<String>, roles: Vec<Role>) -> Self {
        Self {
            subject: subject.into(),
            roles,
        }
    }

    pub fn has(&self, permission: Permission) -> bool {
        self.roles.iter().any(|role| role.allows(permission))
    }

    pub fn require(&self, permission: Permission) -> Result<()> {
        if self.has(permission) {
            Ok(())
        } else {
            Err(ApiError::Forbidden(permission.as_str().to_string()))
        }
    }
}

/// Constant-time comparison: both inputs are hashed to a fixed 32-byte digest
/// before the XOR loop, so neither token contents nor token length leak via
/// early exit.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let left = Sha256::digest(a);
    let right = Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..left.len() {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

pub fn authenticate_bearer(header: Option<&str>, expected_token: &str) -> Result<AuthContext> {
    let Some(header) = header else {
        return Err(ApiError::Unauthorized);
    };
    let header = header.trim();
    let (scheme, supplied) = header.split_once(' ').ok_or(ApiError::Unauthorized)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(ApiError::Unauthorized);
    }
    let supplied = supplied.trim();
    if supplied.is_empty()
        || supplied.contains(' ')
        || expected_token.is_empty()
        || !constant_time_eq(supplied.as_bytes(), expected_token.as_bytes())
    {
        return Err(ApiError::Unauthorized);
    }
    Ok(AuthContext::token())
}

/// Resolves an `authorization` header. A loopback instance without a token
/// grants an anonymous Viewer context; a configured token requires a valid
/// Bearer header.
pub fn authenticate_header(header: Option<&str>, expected_token: &str) -> Result<AuthContext> {
    if expected_token.is_empty() {
        match header {
            None => Ok(AuthContext::anonymous()),
            Some(_) => authenticate_bearer(header, expected_token),
        }
    } else {
        authenticate_bearer(header, expected_token)
    }
}
