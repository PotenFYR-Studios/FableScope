//! Import common discovery tool outputs into normalized `ServiceRecord`s.
//! Parsing is dependency-free and never executes external tools.

use crate::error::{Result, ScanError};
use crate::model::{Protocol, ServiceRecord};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    NmapXml,
    NmapGrepable,
    MasscanJson,
    NaabuJsonL,
}

pub fn parse_import(input: &str, format: ImportFormat) -> Result<Vec<ServiceRecord>> {
    match format {
        ImportFormat::NmapXml => parse_nmap_xml(input),
        ImportFormat::NmapGrepable => parse_nmap_grepable(input),
        ImportFormat::MasscanJson => parse_masscan_json(input),
        ImportFormat::NaabuJsonL => parse_naabu_jsonl(input),
    }
}

fn timestamp_or_now(raw: Option<&str>) -> DateTime<Utc> {
    raw.and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now)
}

fn extract_attr(line: &str, tag: &str, name: &str) -> Option<String> {
    let marker = format!("<{tag}");
    let start = line.find(&marker)?;
    let segment = &line[start..];
    let end = segment.find('>').unwrap_or(segment.len());
    let segment = &segment[..end];
    let needle = format!("{name}=\"");
    let value_start = segment.find(&needle)? + needle.len();
    let rest = &segment[value_start..];
    let value_end = rest.find('"')?;
    Some(rest[..value_end].to_string())
}

/// Parse `<host>` blocks from Nmap XML (including `-oX` output).
pub fn parse_nmap_xml(input: &str) -> Result<Vec<ServiceRecord>> {
    let mut records = Vec::new();
    let mut host: Option<String> = None;
    let mut current: Option<(u16, Protocol)> = None;
    let mut state = crate::model::PortState::Unknown;
    let mut service: Option<String> = None;
    let mut product: Option<String> = None;
    let mut version: Option<String> = None;
    let mut saw_host = false;

    for line in input.lines() {
        let line = line.trim();
        if line == "<host" || line.starts_with("<host ") || line.starts_with("<host>") {
            host = None;
            saw_host = true;
        }
        if let Some(addr) = extract_attr(line, "address", "addr") {
            if host.is_none() {
                host = Some(addr);
            }
        }
        if let Some(port_id) = extract_attr(line, "port", "portid") {
            if let Ok(port) = port_id.parse::<u16>() {
                let protocol = extract_attr(line, "port", "protocol")
                    .map(|p| Protocol::parse(&p))
                    .unwrap_or(Protocol::Tcp);
                current = Some((port, protocol));
                state = crate::model::PortState::Unknown;
                service = None;
                product = None;
                version = None;
            }
        }
        if current.is_some() {
            if let Some(value) = extract_attr(line, "state", "state") {
                state = crate::model::PortState::parse(&value);
            }
            if let Some(value) = extract_attr(line, "service", "name") {
                service = Some(value);
            }
            if let Some(value) = extract_attr(line, "service", "product") {
                product = Some(value);
            }
            if let Some(value) = extract_attr(line, "service", "version") {
                version = Some(value);
            }
        }
        if line.starts_with("</port>") {
            if let (Some((port, protocol)), Some(address)) = (current.take(), host.clone()) {
                let mut record = ServiceRecord::new(address, port, "nmap_xml")
                    .with_state(state)
                    .with_service(service.clone());
                record.protocol = protocol;
                record.product = product.clone();
                record.version = version.clone();
                record.confidence = 0.9;
                records.push(record);
            }
        }
        if line == "</host" || line.starts_with("</host>") {
            host = None;
        }
    }

    if !saw_host && !input.contains("nmaprun") {
        return Err(ScanError::Parse("input is not Nmap XML".into()));
    }
    Ok(records)
}

/// Parse Nmap grepable (`-oG`) host lines.
pub fn parse_nmap_grepable(input: &str) -> Result<Vec<ServiceRecord>> {
    let mut records = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if !line.starts_with("Host:") {
            continue;
        }
        let Some((host_part, ports_part)) = line.split_once("Ports:") else {
            continue;
        };
        let host = host_part["Host:".len()..]
            .trim()
            .split_whitespace()
            .next()
            .unwrap_or("");
        if host.is_empty() {
            continue;
        }
        let ports_part = ports_part.split('\t').next().unwrap_or(ports_part);
        for entry in ports_part.split(',') {
            let fields: Vec<&str> = entry.trim().split('/').collect();
            if fields.len() < 3 {
                continue;
            }
            let Ok(port) = fields[0].trim().parse::<u16>() else {
                continue;
            };
            let mut record = ServiceRecord::new(host, port, "nmap_grepable")
                .with_state(crate::model::PortState::parse(fields[1].trim()))
                .with_service(
                    fields
                        .get(4)
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                );
            record.protocol = Protocol::parse(fields[2].trim());
            record.confidence = 0.8;
            records.push(record);
        }
    }
    if records.is_empty() && !input.contains("Host:") {
        return Err(ScanError::Parse("input is not Nmap grepable".into()));
    }
    Ok(records)
}

/// Parse Masscan JSON arrays (both grouped `ports` and flat records).
pub fn parse_masscan_json(input: &str) -> Result<Vec<ServiceRecord>> {
    let value: Value = serde_json::from_str(input).map_err(|e| ScanError::Parse(e.to_string()))?;
    let items: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => {
            return Err(ScanError::Parse(
                "masscan JSON must be object or array".into(),
            ));
        }
    };

    let mut records = Vec::new();
    for item in items {
        let host = json_str(item, &["ip", "host", "addr"]).unwrap_or_default();
        if host.is_empty() {
            continue;
        }
        let timestamp = timestamp_or_now(json_str(item, &["timestamp", "time"]));
        if let Some(ports) = item.get("ports").and_then(Value::as_array) {
            for port_item in ports {
                if let Some(mut record) = masscan_port(&host, port_item, timestamp) {
                    record
                        .metadata
                        .insert("source_ref".into(), serde_json::json!("masscan_json"));
                    records.push(record);
                }
            }
        } else if let Some(mut record) = masscan_port(&host, item, timestamp) {
            record
                .metadata
                .insert("source_ref".into(), serde_json::json!("masscan_json"));
            records.push(record);
        }
    }
    Ok(records)
}

fn masscan_port(host: &str, item: &Value, observed_at: DateTime<Utc>) -> Option<ServiceRecord> {
    let port = json_u64(item, &["port", "portid"])?.try_into().ok()?;
    let status = json_str(item, &["status", "state"]).unwrap_or_else(|| "open".into());
    let protocol = Protocol::parse(json_str(item, &["proto", "protocol"]).unwrap_or("tcp"));
    let service_obj = item.get("service");
    let service = service_obj
        .and_then(|s| json_str(s, &["name", "service"]))
        .or_else(|| json_str(item, &["service_name"]))
        .map(str::to_string);
    let banner = service_obj
        .and_then(|s| json_str(s, &["banner"]))
        .or_else(|| json_str(item, &["banner"]));

    let mut record = ServiceRecord::new(host, port, "masscan_json")
        .with_state(crate::model::PortState::parse(&status))
        .with_service(service)
        .with_banner(banner.map(str::to_string));
    record.protocol = protocol;
    record.confidence = 0.75;
    record.observed_at = observed_at;
    record.provenance.observed_at = observed_at;
    Some(record)
}

/// Parse Naabu JSON Lines (`-json` / `-oJ` style output).
pub fn parse_naabu_jsonl(input: &str) -> Result<Vec<ServiceRecord>> {
    let mut records = Vec::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let value: Value =
            serde_json::from_str(line).map_err(|e| ScanError::Parse(e.to_string()))?;
        let host = json_str(&value, &["host", "ip", "domain"])
            .unwrap_or_default()
            .to_string();
        let Some(port) = json_u64(&value, &["port", "port_id"]).and_then(|p| u16::try_from(p).ok())
        else {
            continue;
        };
        if host.is_empty() {
            continue;
        }
        let observed_at = timestamp_or_now(json_str(&value, &["timestamp", "time"]));
        let mut record = ServiceRecord::new(host, port, "naabu_jsonl")
            .with_state(crate::model::PortState::parse(
                json_str(&value, &["status", "state"]).unwrap_or("open"),
            ))
            .with_service(
                json_str(&value, &["service", "service_name", "name"]).map(str::to_string),
            )
            .with_banner(json_str(&value, &["banner"]).map(str::to_string));
        record.protocol =
            Protocol::parse(json_str(&value, &["protocol", "proto"]).unwrap_or("tcp"));
        record.confidence = 0.8;
        record.observed_at = observed_at;
        record.provenance.observed_at = observed_at;
        record.provenance.source_ref = Some("naabu_jsonl".into());
        records.push(record);
    }
    Ok(records)
}

fn json_str<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

fn json_u64(value: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{PortState, dedup_records};

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
<host starttime="1">
<status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="web.example.com" type="user"/></hostnames>
<ports>
<extraports state="closed" count="997"/>
<port protocol="tcp" portid="80">
<state state="open" reason="syn-ack"/>
<service name="http" product="Apache httpd" version="2.4.57"/>
</port>
<port protocol="tcp" portid="443">
<state state="filtered" reason="no-response"/>
</port>
</ports>
</host>
</nmaprun>"#;

    #[test]
    fn parses_nmap_xml_services_and_states() {
        let records = parse_nmap_xml(XML).unwrap();
        assert_eq!(records.len(), 2);
        let http = records.iter().find(|r| r.port == 80).unwrap();
        assert_eq!(http.host, "192.0.2.10");
        assert_eq!(http.service.as_deref(), Some("http"));
        assert_eq!(http.product.as_deref(), Some("Apache httpd"));
        assert_eq!(http.version.as_deref(), Some("2.4.57"));
        assert_eq!(http.state, PortState::Open);
        assert_eq!(http.source, "nmap_xml");
        assert_eq!(http.confidence, 0.9);
        assert_eq!(
            records.iter().find(|r| r.port == 443).unwrap().state,
            PortState::Filtered
        );
    }

    #[test]
    fn parses_nmap_grepable() {
        let input = "Host: 198.51.100.4 () Ports: 22/open/tcp//ssh///, 8080/open/tcp//http-proxy///\tIgnored State: closed (998)\n";
        let records = parse_nmap_grepable(input).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].port, 22);
        assert_eq!(records[0].service.as_deref(), Some("ssh"));
        assert_eq!(records[1].service.as_deref(), Some("http-proxy"));
        assert_eq!(records[0].source, "nmap_grepable");
    }

    #[test]
    fn parses_masscan_json_grouped_ports() {
        let input = r#"[{"ip":"203.0.113.9","timestamp":"2026-01-02T03:04:05Z","ports":[{"port":80,"proto":"tcp","status":"open","service":{"name":"http","banner":"Apache"}},{"port":443,"proto":"tcp","status":"open"}]}]"#;
        let records = parse_masscan_json(input).unwrap();
        assert_eq!(records.len(), 2);
        let http = records.iter().find(|r| r.port == 80).unwrap();
        assert_eq!(http.service.as_deref(), Some("http"));
        assert_eq!(http.banner.as_deref(), Some("Apache"));
        assert_eq!(http.observed_at.to_rfc3339(), "2026-01-02T03:04:05+00:00");
        assert_eq!(http.confidence, 0.75);
    }

    #[test]
    fn parses_naabu_jsonl() {
        let input = concat!(
            "{\"host\":\"192.0.2.5\",\"port\":22,\"protocol\":\"tcp\",\"service\":\"ssh\"}\n",
            "\n",
            "{\"ip\":\"192.0.2.5\",\"port\":8443,\"proto\":\"tcp\",\"service\":\"https\",\"timestamp\":\"2026-02-01T00:00:00Z\"}\n"
        );
        let records = parse_naabu_jsonl(input).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].service.as_deref(), Some("ssh"));
        assert_eq!(records[1].port, 8443);
        assert_eq!(records[1].source, "naabu_jsonl");
    }

    #[test]
    fn parser_rejects_unrecognized_input() {
        assert!(parse_nmap_xml("hello world").is_err());
        assert!(parse_masscan_json("not json").is_err());
    }

    #[test]
    fn import_dispatch_matches_format() {
        let records = parse_import(XML, ImportFormat::NmapXml).unwrap();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn dedup_across_tool_formats() {
        let mut xml = parse_nmap_xml(XML).unwrap();
        let masscan = parse_masscan_json(
            r#"[{"ip":"192.0.2.10","ports":[{"port":80,"proto":"tcp","status":"open","service":{"name":"http"}}]}]"#,
        )
        .unwrap();
        let merged = dedup_records(xml.drain(..).chain(masscan).collect());
        assert_eq!(merged.len(), 2);
        let http = merged.iter().find(|r| r.port == 80).unwrap();
        assert_eq!(http.source, "nmap_xml");
        assert!(http.metadata["also_seen_by"].as_array().unwrap().len() == 1);
    }

    #[test]
    fn malformed_xml_line_does_not_panic() {
        let records =
            parse_nmap_xml("<host><address addr=\"bad\"/><port portid=\"x\"/></host>").unwrap();
        assert!(records.is_empty());
    }
}
