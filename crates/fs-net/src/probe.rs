//! Optional, minimal HTTP banner probe. Sends one HEAD request and reads only
//! the response head; no exploit payloads, redirects or bodies are followed.

use crate::redaction::redact_assignment;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_HEAD_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpBanner {
    pub status: Option<u16>,
    pub reason: Option<String>,
    pub server: Option<String>,
    /// Small allow-listed header subset, already redacted.
    pub headers: BTreeMap<String, String>,
}

impl HttpBanner {
    pub fn redacted_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// Parse a response head into a minimal, redacted banner.
pub fn parse_response_head(raw: &str) -> HttpBanner {
    let mut lines = raw.lines();
    let mut banner = HttpBanner::default();
    if let Some(status_line) = lines.next() {
        let mut parts = status_line.trim().split_whitespace();
        let _http_version = parts.next();
        if let Some(status) = parts.next().and_then(|s| s.parse::<u16>().ok()) {
            banner.status = Some(status);
        }
        let reason: String = parts.collect::<Vec<_>>().join(" ");
        if !reason.is_empty() {
            banner.reason = Some(redact_assignment(&reason));
        }
    }
    for line in lines {
        let line = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = redact_assignment(value.trim());
        if name == "server" {
            banner.server = Some(value.clone());
        }
        if matches!(
            name.as_str(),
            "server" | "content-type" | "location" | "www-authenticate"
        ) {
            banner.headers.insert(name, value);
        }
    }
    banner
}

/// Send one minimal HEAD request and parse the response head. Timeouts and
/// malformed responses yield `None`; failures are never fatal to a scan.
pub async fn probe_http(
    stream: &mut TcpStream,
    host: &str,
    user_agent: &str,
    timeout_ms: u64,
) -> Option<HttpBanner> {
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n"
    );
    let duration = Duration::from_millis(timeout_ms.max(1));
    timeout(duration, async {
        stream.write_all(request.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;
        let mut buffer = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        while buffer.len() < MAX_HEAD_BYTES {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
            if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buffer);
        Some(parse_response_head(&head))
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status_server_and_allowlisted_headers() {
        let raw = "HTTP/1.1 200 OK\r\nServer: nginx/1.24\r\nContent-Type: text/html\r\nSet-Cookie: session=abc\r\n\r\n";
        let banner = parse_response_head(raw);
        assert_eq!(banner.status, Some(200));
        assert_eq!(banner.reason.as_deref(), Some("OK"));
        assert_eq!(banner.server.as_deref(), Some("nginx/1.24"));
        assert!(!banner.headers.contains_key("set-cookie"));
    }

    #[test]
    fn redacts_credential_material_in_headers() {
        let banner = parse_response_head(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer token=secret-value\r\n\r\n",
        );
        assert_eq!(banner.status, Some(401));
        assert!(!banner.redacted_json().to_string().contains("secret-value"));
    }

    #[test]
    fn malformed_head_yields_defaults() {
        let banner = parse_response_head("not an http response");
        assert_eq!(banner.status, None);
        assert_eq!(banner.server, None);
    }
}
