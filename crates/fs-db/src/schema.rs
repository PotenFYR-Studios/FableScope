//! Dialect-specific schema rendering. The output is a string for operator
//! review; this crate never applies it to a database.

use crate::dsn::DbKind;
use crate::error::{DbError, Result};

/// Accepts only a simple SQL identifier (no quoting, dots or whitespace).
pub fn validate_schema_identifier(name: &str) -> Result<String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(DbError::InvalidIdentifier("empty".into()));
    };
    if name.len() > 63
        || !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(DbError::InvalidIdentifier(name.to_string()));
    }
    Ok(name.to_string())
}

fn quote(kind: DbKind, identifier: &str) -> String {
    match kind {
        DbKind::Postgres => format!("\"{identifier}\""),
        DbKind::Mysql => format!("`{identifier}`"),
    }
}

/// Renders idempotent schema SQL for the requested engine. PostgreSQL uses
/// schemas, `BIGSERIAL`, `JSONB` and `TIMESTAMPTZ`; MySQL uses databases,
/// backtick quoting, `AUTO_INCREMENT`, `JSON` and `DATETIME(6)`.
pub fn render_schema_sql(kind: DbKind, schema: &str) -> Result<String> {
    let schema = validate_schema_identifier(schema)?;
    let q = |name: &str| quote(kind, name);
    let schema_q = q(&schema);
    let sql = match kind {
        DbKind::Postgres => format!(
            "CREATE SCHEMA IF NOT EXISTS {schema_q};\n\
             CREATE TABLE IF NOT EXISTS {schema_q}.{scope} (\n\
             \x20 {id} BIGSERIAL PRIMARY KEY,\n\
             \x20 {value} TEXT NOT NULL,\n\
             \x20 {kind} TEXT NOT NULL\n\
             );\n\
             CREATE TABLE IF NOT EXISTS {schema_q}.{findings} (\n\
             \x20 {id} BIGSERIAL PRIMARY KEY,\n\
             \x20 {title} TEXT NOT NULL,\n\
             \x20 {payload} JSONB NOT NULL,\n\
             \x20 {created} TIMESTAMPTZ NOT NULL DEFAULT NOW()\n\
             );\n\
             CREATE INDEX IF NOT EXISTS {title_idx} ON {schema_q}.{findings} ({title});\n",
            scope = q("scope_entries"),
            findings = q("findings"),
            id = q("id"),
            value = q("value"),
            kind = q("entry_kind"),
            title = q("title"),
            payload = q("payload"),
            created = q("created_at"),
            title_idx = q("findings_title_idx"),
        ),
        DbKind::Mysql => format!(
            "CREATE DATABASE IF NOT EXISTS {schema_q};\n\
             CREATE TABLE IF NOT EXISTS {schema_q}.{scope} (\n\
             \x20 {id} BIGINT AUTO_INCREMENT PRIMARY KEY,\n\
             \x20 {value} TEXT NOT NULL,\n\
             \x20 {kind} TEXT NOT NULL\n\
             ) ENGINE=InnoDB;\n\
             CREATE TABLE IF NOT EXISTS {schema_q}.{findings} (\n\
             \x20 {id} BIGINT AUTO_INCREMENT PRIMARY KEY,\n\
             \x20 {title} TEXT NOT NULL,\n\
             \x20 {payload} JSON NOT NULL,\n\
             \x20 {created} DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),\n\
             \x20 KEY {title_idx} ({title}(128))\n\
             ) ENGINE=InnoDB;\n",
            scope = q("scope_entries"),
            findings = q("findings"),
            id = q("id"),
            value = q("value"),
            kind = q("entry_kind"),
            title = q("title"),
            payload = q("payload"),
            created = q("created_at"),
            title_idx = q("findings_title_idx"),
        ),
    };
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialects_render_different_sql() {
        let pg = render_schema_sql(DbKind::Postgres, "fablescope").unwrap();
        assert!(pg.contains("CREATE SCHEMA IF NOT EXISTS \"fablescope\""));
        assert!(pg.contains("BIGSERIAL"));
        assert!(pg.contains("JSONB"));
        assert!(pg.contains("TIMESTAMPTZ"));
        assert!(pg.contains("CREATE INDEX IF NOT EXISTS"));

        let mysql = render_schema_sql(DbKind::Mysql, "fablescope").unwrap();
        assert!(mysql.contains("CREATE DATABASE IF NOT EXISTS `fablescope`"));
        assert!(mysql.contains("BIGINT AUTO_INCREMENT"));
        assert!(mysql.contains("`payload` JSON NOT NULL"));
        assert!(mysql.contains("DATETIME(6)"));
        assert!(mysql.contains("ENGINE=InnoDB"));
        assert!(!mysql.contains("JSONB"));
    }

    #[test]
    fn schema_identifiers_are_restricted() {
        let too_long = format!("x{}", "y".repeat(70));
        for invalid in ["", "1bad", "bad-name", "two.words", "a b", "a'b", &too_long] {
            assert!(
                render_schema_sql(DbKind::Postgres, invalid).is_err(),
                "{invalid}"
            );
        }
        assert_eq!(validate_schema_identifier("_ok_1").unwrap(), "_ok_1");
    }

    #[test]
    fn mysql_schema_sql_has_no_standalone_create_index() {
        let sql = render_schema_sql(DbKind::Mysql, "fablescope").unwrap();
        assert!(!sql.contains("CREATE INDEX"));
        assert!(sql.contains("KEY `findings_title_idx` (`title`(128))"));
    }
}
