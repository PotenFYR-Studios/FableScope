use crate::error::{ApiError, Result};
use serde::{Deserialize, Serialize};

/// Default loopback bind address for the local management API.
pub const DEFAULT_BIND: &str = "127.0.0.1:4317";
/// Maximum accepted JSON request body (64 KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Maximum accepted request head (headers + request line).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiConfig {
    pub bind: String,
    pub token: String,
    #[serde(default)]
    pub allow_remote: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind: DEFAULT_BIND.to_string(),
            token: String::new(),
            allow_remote: false,
        }
    }
}

impl ApiConfig {
    pub fn new(bind: impl Into<String>, token: impl Into<String>, allow_remote: bool) -> Self {
        Self {
            bind: bind.into(),
            token: token.into(),
            allow_remote,
        }
    }

    /// A remote bind is anything other than localhost / an IP loopback address.
    pub fn is_remote_bind(&self) -> bool {
        !is_loopback_bind(&self.bind)
    }

    /// Reads `custom.api` from a workspace config so desktop/CLI hosts can
    /// persist API settings alongside other workspace preferences.
    pub fn from_workspace(workspace: &fs_config::WorkspaceConfig) -> Result<Self> {
        let Some(value) = workspace.custom.get("api").cloned() else {
            return Ok(Self::default());
        };
        if value.is_null() {
            return Ok(Self::default());
        }
        let config: Self = serde_json::from_value(value)
            .map_err(|error| ApiError::Config(format!("invalid custom.api: {error}")))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        let (host, port) = self
            .bind
            .rsplit_once(':')
            .ok_or_else(|| ApiError::Config("bind must include a port".into()))?;
        let port: u16 = port
            .parse()
            .map_err(|_| ApiError::Config("invalid bind port".into()))?;
        if port == 0 && self.bind != "127.0.0.1:0" && self.bind != "[::1]:0" {
            // Port zero is useful for ephemeral test listeners but not for a real service.
            return Err(ApiError::Config("port must be > 0".into()));
        }

        let host = host.trim_matches(|c| c == '[' || c == ']');
        let known_host =
            host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok();
        if !known_host {
            return Err(ApiError::Config(
                "bind host must be localhost or an IP address".into(),
            ));
        }

        if self.is_remote_bind() {
            if !self.allow_remote {
                return Err(ApiError::Config(
                    "remote bind requires allow_remote = true".into(),
                ));
            }
            if self.token.trim().is_empty() {
                return Err(ApiError::Config(
                    "remote bind requires a non-empty token".into(),
                ));
            }
        }
        Ok(())
    }
}

/// True for `localhost`, `127.0.0.0/8` and `::1`. An empty host (`:4317`)
/// means "all interfaces" and is therefore remote.
pub fn is_loopback_bind(bind: &str) -> bool {
    let Some((host, _)) = bind.rsplit_once(':') else {
        return false;
    };
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}
