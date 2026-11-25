//! Redaction for HTTP banners and parser output.

pub const REDACTED: &str = "[REDACTED]";

/// Keep only the first short line of a banner and scrub common credential
/// assignments. Full banner bodies are never retained.
pub fn redact_banner(raw: &str) -> String {
    let first_line = raw.lines().next().unwrap_or("").trim();
    let truncated: String = first_line.chars().take(256).collect();
    redact_assignment(&truncated)
}

pub fn redact_assignment(text: &str) -> String {
    let mut out = text.to_string();
    for marker in [
        "password", "passwd", "token", "secret", "api_key", "otp", "session",
    ] {
        let mut search = 0usize;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(pos) = lower[search..].find(marker) else {
                break;
            };
            let start = search + pos + marker.len();
            let after = &out[start..];
            let Some(sep) = after.chars().next().filter(|c| *c == '=' || *c == ':') else {
                search = start;
                continue;
            };
            let value_start = start + sep.len_utf8();
            let trimmed = out[value_start..].len() - out[value_start..].trim_start().len();
            let from = value_start + trimmed;
            let len = out[from..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != ',' && *c != ';')
                .map(char::len_utf8)
                .sum::<usize>();
            if len > 0 {
                out.replace_range(from..from + len, REDACTED);
                search = from + REDACTED.len();
            } else {
                search = value_start;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_redaction_keeps_first_line_only() {
        let banner = "HTTP/1.1 200 OK\nSet-Cookie: session=abcdef\nServer: nginx";
        let safe = redact_banner(banner);
        assert_eq!(safe, "HTTP/1.1 200 OK");
    }

    #[test]
    fn credential_assignments_are_scrubbed() {
        assert_eq!(
            redact_assignment("login token=abc123 ok"),
            format!("login token={REDACTED} ok")
        );
    }
}
