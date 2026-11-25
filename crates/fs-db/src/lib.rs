//! Gated Postgres/MySQL adapter planning and schema SQL.
//!
//! The crate is intentionally offline: it validates DSNs, renders schema SQL
//! and produces reviewable [`ConnectionPlan`]s, but never connects to a
//! database or executes statements.

pub mod dsn;
pub mod error;
pub mod gate;
pub mod schema;

pub use dsn::{DbKind, DsnParts, validate_dsn};
pub use error::{DbError, Result};
pub use gate::{ConnectionGate, ConnectionPlan, ExternalStoreConfig};
pub use schema::{render_schema_sql, validate_schema_identifier};
