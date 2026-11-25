//! DSN parsing and validation. This module never resolves hosts or opens
//! sockets: it only inspects text supplied by the caller.

use crate::error::{DbError, Result};
use std::collections::BTreeMap;

/// Supported external database engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DbKind {
    Postgres,
    Mysql,
}

impl DbKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mysql => 3306,
        }
    }

    fn accepted_schemes(self) -> &'static [&'static str] {
        match self {
            Self::Postgres => &["postgres", "postgresql"],
            Self::Mysql => &["mysql"],
        }
    }

    fn tls_query_key(self) -> &'static str {
        match self {
            Self::Postgres => "sslmode",
            Self::Mysql => "ssl-mode",
        }
    }

    fn valid_tls_modes(self, mode: &str) -> bool {
        match self {
            Self::Postgres => [
                "disable",
                "allow",
                "prefer",
                "require",
                "verify-ca",
                "verify-full",
            ]
            .contains(&mode),
            Self::Mysql => [
                "disabled",
                "preferred",
                "required",
                "verify_ca",
                "verify_identity",
            ]
            .contains(&mode),
        }
    }
}

/// Parsed, non-secret parts of a DSN. Passwords are never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsnParts {
    pub kind: DbKind,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: Option<String>,
    pub tls_mode: Option<String>,
}

impl DsnParts {
    /// Log-safe rendering: passwords are replaced with `***` and unrelated
    /// query parameters (which may contain secrets) are dropped. Usernames and
    /// database names are retained for diagnostics; treat them as non-secret.
    pub fn redacted_dsn(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let mut out = format!("{}://", self.kind.as_str());
        if let Some(username) = &self.username {
            out.push_str(username);
            out.push_str(":***@");
        }
        out.push_str(&format!("{host}:{}/{}", self.port, self.database));
        if let Some(mode) = &self.tls_mode {
            out.push_str(&format!("?{}={mode}", self.kind.tls_query_key()));
        }
        out
    }
}

/// Validates a textual DSN for `kind` and returns its parsed, non-secret parts.
pub fn validate_dsn(kind: DbKind, dsn: &str) -> Result<DsnParts> {
    if dsn.is_empty() {
        return Err(DbError::InvalidDsn("empty string".into()));
    }
    if dsn.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DbError::InvalidDsn(
            "control or whitespace character".into(),
        ));
    }
    if dsn.contains('#') {
        return Err(DbError::InvalidDsn("fragments are not allowed".into()));
    }
    let (scheme, rest) = dsn
        .split_once("://")
        .ok_or_else(|| DbError::InvalidScheme {
            expected: if kind == DbKind::Postgres {
                "postgres/postgresql"
            } else {
                "mysql"
            },
            found: "none".into(),
        })?;
    let scheme = scheme.to_ascii_lowercase();
    if !kind.accepted_schemes().contains(&scheme.as_str()) {
        return Err(DbError::InvalidScheme {
            expected: if kind == DbKind::Postgres {
                "postgres/postgresql"
            } else {
                "mysql"
            },
            found: scheme,
        });
    }

    let split_at = rest.find(|c| c == '/' || c == '?').unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(split_at);
    if authority.is_empty() {
        return Err(DbError::MissingHost);
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let username = match userinfo {
        None => None,
        Some(info) if info.is_empty() || info.contains('@') => {
            return Err(DbError::InvalidCredentials(
                "empty or repeated userinfo".into(),
            ));
        }
        Some(info) => {
            let name = info.split_once(':').map_or(info, |(name, _)| name);
            if name.is_empty() {
                return Err(DbError::InvalidCredentials("empty username".into()));
            }
            Some(name.to_string())
        }
    };
    if hostport.is_empty() {
        return Err(DbError::MissingHost);
    }

    let (host, port_part) = if let Some(after_bracket) = hostport.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| DbError::InvalidDsn("unterminated IPv6 host".into()))?;
        let host = &after_bracket[..end];
        let tail = &after_bracket[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            Some(
                tail.strip_prefix(':')
                    .ok_or_else(|| DbError::InvalidDsn("unexpected text after IPv6 host".into()))?,
            )
        };
        (host, port)
    } else {
        if hostport.matches(':').count() > 1 {
            return Err(DbError::InvalidDsn("IPv6 hosts must be bracketed".into()));
        }
        match hostport.rsplit_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (hostport, None),
        }
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:_-".contains(&b))
    {
        return Err(DbError::MissingHost);
    }

    let port = match port_part {
        None => kind.default_port(),
        Some(raw) if raw.is_empty() => return Err(DbError::InvalidPort(raw.into())),
        Some(raw) => raw
            .parse::<u16>()
            .map_err(|_| DbError::InvalidPort(raw.into()))?,
    };
    if port == 0 {
        return Err(DbError::InvalidPort("0".into()));
    }

    if remainder.is_empty() || remainder.starts_with('?') {
        return Err(DbError::MissingDatabase);
    }
    let database_and_query = remainder
        .strip_prefix('/')
        .ok_or(DbError::MissingDatabase)?;
    let (database, query) = database_and_query
        .split_once('?')
        .map_or((database_and_query, ""), |(database, query)| {
            (database, query)
        });
    if database.is_empty()
        || !database
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err(DbError::MissingDatabase);
    }

    let mut params = BTreeMap::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| DbError::InvalidDsn("query parameter has no value".into()))?;
        if key.is_empty() || value.is_empty() {
            return Err(DbError::InvalidDsn("empty query parameter".into()));
        }
        params.insert(key.to_ascii_lowercase(), value.to_string());
    }
    let tls_mode = match params.get(kind.tls_query_key()) {
        Some(mode) if kind.valid_tls_modes(&mode.to_ascii_lowercase()) => {
            Some(mode.to_ascii_lowercase())
        }
        Some(mode) => {
            return Err(DbError::InvalidDsn(format!("unknown TLS mode: {mode}")));
        }
        None => None,
    };

    Ok(DsnParts {
        kind,
        host: host.to_string(),
        port,
        database: database.to_string(),
        username,
        tls_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_dsn_variants_parse() {
        let pg = validate_dsn(
            DbKind::Postgres,
            "postgresql://alice:s3cret@localhost/db?sslmode=verify-full",
        )
        .unwrap();
        assert_eq!(pg.port, 5432);
        assert_eq!(pg.host, "localhost");
        assert_eq!(pg.username.as_deref(), Some("alice"));
        assert_eq!(pg.tls_mode.as_deref(), Some("verify-full"));
        assert!(!pg.redacted_dsn().contains("s3cret"));
        assert!(pg.redacted_dsn().contains("alice:***@"));

        let mysql = validate_dsn(
            DbKind::Mysql,
            "mysql://app:pw@[::1]:3307/scope_db?ssl-mode=REQUIRED",
        )
        .unwrap();
        assert_eq!(mysql.host, "::1");
        assert_eq!(mysql.port, 3307);
        assert_eq!(mysql.database, "scope_db");
        assert_eq!(mysql.tls_mode.as_deref(), Some("required"));
    }

    #[test]
    fn invalid_dsns_are_rejected() {
        for (kind, dsn) in [
            (DbKind::Postgres, "mysql://localhost/db"),
            (DbKind::Mysql, "postgres://localhost/db"),
            (DbKind::Postgres, "postgres:///db"),
            (DbKind::Postgres, "postgres://host"),
            (DbKind::Postgres, "postgres://host/?sslmode=require"),
            (DbKind::Postgres, "postgres://host:0/db"),
            (DbKind::Mysql, "mysql://host:70000/db"),
            (DbKind::Postgres, "postgres://host:abc/db"),
            (DbKind::Postgres, "postgres://host/db?sslmode=bogus"),
            (DbKind::Postgres, "postgres://host/db#frag"),
            (DbKind::Postgres, "postgres://host/db\nDROP"),
            (DbKind::Postgres, "postgres://[::1/db"),
            (DbKind::Postgres, "postgres://::1/db"),
            (DbKind::Mysql, "mysql://u@:3306/db"),
        ] {
            assert!(validate_dsn(kind, dsn).is_err(), "{dsn:?}");
        }
    }
}
