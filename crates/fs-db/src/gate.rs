//! Explicitly gated connection planning.
//!
//! This module is deliberately IO-free: it validates configuration and
//! produces a [`ConnectionPlan`] for human review. It does not load a database
//! driver, resolve DNS, open sockets, or execute SQL.

use crate::dsn::{DbKind, DsnParts, validate_dsn};
use crate::error::{DbError, Result};
use crate::schema::render_schema_sql;
use std::fmt;

/// Operator-supplied configuration for an optional external store.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalStoreConfig {
    pub kind: DbKind,
    pub dsn: String,
    pub schema: String,
    pub require_tls: bool,
    /// Must be set explicitly by the operator; never inferred from a DSN.
    pub explicit_approval: bool,
}

impl fmt::Debug for ExternalStoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = validate_dsn(self.kind, &self.dsn)
            .map(|parts| parts.redacted_dsn())
            .unwrap_or_else(|_| "<invalid dsn>".to_string());
        f.debug_struct("ExternalStoreConfig")
            .field("kind", &self.kind)
            .field("dsn", &redacted)
            .field("schema", &self.schema)
            .field("require_tls", &self.require_tls)
            .field("explicit_approval", &self.explicit_approval)
            .finish()
    }
}

impl ExternalStoreConfig {
    pub fn new(kind: DbKind, dsn: impl Into<String>, schema: impl Into<String>) -> Self {
        Self {
            kind,
            dsn: dsn.into(),
            schema: schema.into(),
            require_tls: true,
            explicit_approval: false,
        }
    }

    pub fn with_explicit_approval(mut self) -> Self {
        self.explicit_approval = true;
        self
    }

    pub fn without_tls(mut self) -> Self {
        self.require_tls = false;
        self
    }
}

/// A reviewed, non-executing description of a prospective connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionPlan {
    pub kind: DbKind,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: Option<String>,
    pub tls_mode: Option<String>,
    /// DSN with credentials redacted, safe for logs and tickets.
    pub redacted_dsn: String,
    pub schema: String,
    pub schema_sql: String,
}

impl ConnectionPlan {
    /// Validates configuration and renders a plan. No connection is attempted.
    pub fn from_config(config: &ExternalStoreConfig) -> Result<Self> {
        let parts: DsnParts = validate_dsn(config.kind, &config.dsn)?;
        if config.require_tls
            && parts.tls_mode.as_deref().is_none_or(|mode| {
                matches!(
                    mode,
                    "disable" | "disabled" | "allow" | "prefer" | "preferred"
                )
            })
        {
            return Err(DbError::TlsRequired);
        }
        let redacted_dsn = parts.redacted_dsn();
        let schema_sql = render_schema_sql(config.kind, &config.schema)?;
        Ok(Self {
            kind: parts.kind,
            host: parts.host,
            port: parts.port,
            database: parts.database,
            username: parts.username,
            tls_mode: parts.tls_mode,
            redacted_dsn,
            schema: config.schema.clone(),
            schema_sql,
        })
    }
}

/// Gate that must be explicitly approved before a plan can be produced.
/// Both the gate flag and the per-configuration flag are required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionGate {
    approved: bool,
}

impl ConnectionGate {
    pub fn new(explicit_approval: bool) -> Self {
        Self {
            approved: explicit_approval,
        }
    }

    pub fn denied() -> Self {
        Self::new(false)
    }

    pub fn approved() -> Self {
        Self::new(true)
    }

    pub fn is_approved(self) -> bool {
        self.approved
    }

    /// Produces a plan only when both approval flags are present and the
    /// configuration passes validation. Never connects or runs SQL.
    pub fn authorize(self, config: &ExternalStoreConfig) -> Result<ConnectionPlan> {
        if !self.approved {
            return Err(DbError::ApprovalRequired(
                "connection gate is not approved".into(),
            ));
        }
        if !config.explicit_approval {
            return Err(DbError::ApprovalRequired(
                "configuration lacks explicit approval".into(),
            ));
        }
        ConnectionPlan::from_config(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved_config(kind: DbKind, dsn: &str) -> ExternalStoreConfig {
        ExternalStoreConfig::new(kind, dsn, "fablescope").with_explicit_approval()
    }

    #[test]
    fn gate_denies_without_both_approval_flags() {
        let pg_dsn = "postgres://u:pw@localhost/db?sslmode=require";
        let approved = approved_config(DbKind::Postgres, pg_dsn);
        assert!(matches!(
            ConnectionGate::denied().authorize(&approved),
            Err(DbError::ApprovalRequired(_))
        ));

        let unapproved = ExternalStoreConfig::new(DbKind::Postgres, pg_dsn, "fablescope");
        assert!(matches!(
            ConnectionGate::approved().authorize(&unapproved),
            Err(DbError::ApprovalRequired(_))
        ));
        assert!(!ConnectionGate::denied().is_approved());
        assert!(ConnectionGate::approved().is_approved());
    }

    #[test]
    fn approved_gate_renders_a_redacted_plan() {
        let config = approved_config(
            DbKind::Postgres,
            "postgres://u:super-secret@localhost/db?sslmode=require",
        );
        let plan = ConnectionGate::approved().authorize(&config).unwrap();
        assert_eq!(plan.kind, DbKind::Postgres);
        assert_eq!(plan.host, "localhost");
        assert_eq!(plan.port, 5432);
        assert!(!plan.redacted_dsn.contains("super-secret"));
        assert!(plan.schema_sql.contains("JSONB"));
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("***"));
    }

    #[test]
    fn tls_and_schema_requirements_are_enforced() {
        let no_tls = approved_config(DbKind::Mysql, "mysql://u:pw@localhost/db").without_tls();
        assert!(ConnectionGate::approved().authorize(&no_tls).is_ok());

        let default_config = approved_config(DbKind::Mysql, "mysql://u:pw@localhost/db");
        assert_eq!(
            ConnectionGate::approved().authorize(&default_config),
            Err(DbError::TlsRequired)
        );

        let bad_schema = approved_config(
            DbKind::Postgres,
            "postgres://u:pw@localhost/db?sslmode=require",
        );
        let mut bad_schema = bad_schema;
        bad_schema.schema = "bad-name".into();
        assert!(matches!(
            ConnectionGate::approved().authorize(&bad_schema),
            Err(DbError::InvalidIdentifier(_))
        ));
    }
}
