//! `fs-net`: native, scope-guarded network discovery primitives.
//!
//! Safety boundary: connect scans use only `tokio::net::TcpStream`, with no
//! raw sockets, SYN scans, exploit payloads or authentication attempts. Every
//! target is checked against an fs-core `ScopePolicy` before connecting and
//! again after address resolution.

pub mod error;
pub mod model;
pub mod parsers;
pub mod probe;
pub mod redaction;
pub mod scan;

pub use error::{Result, ScanError};
pub use model::{
    COMMON_PORTS, PortRange, PortSelection, PortState, Protocol, Provenance, ScanOptions, ScanPlan,
    ScanReport, ServiceRecord, TOP_PORTS, dedup_records, promote_findings,
};
pub use parsers::{
    ImportFormat, parse_import, parse_masscan_json, parse_naabu_jsonl, parse_nmap_grepable,
    parse_nmap_xml,
};
pub use probe::{HttpBanner, parse_response_head, probe_http};
pub use redaction::{redact_assignment, redact_banner};
pub use scan::{Cancellation, scan, scan_with_cancel};
