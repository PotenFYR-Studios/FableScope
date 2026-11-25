//! Local authenticated management API for FableScope.
//!
//! The HTTP surface is a pure router ([`ApiRouter`], [`handle_request`]) over a
//! pluggable [`Service`]. A std-only TCP server ([`start_server`]) is provided
//! for desktop/CLI hosts that want a real listener without async dependencies.

mod auth;
mod config;
mod error;
mod router;
mod server;
mod service;

pub use auth::{
    AuthContext, Permission, Role, authenticate_bearer, authenticate_header, constant_time_eq,
};
pub use config::{ApiConfig, DEFAULT_BIND, MAX_BODY_BYTES, MAX_HEADER_BYTES, is_loopback_bind};
pub use error::{ApiError, Result};
pub use router::{ApiResponse, ApiRouter, handle_request};
pub use server::{ServerHandle, serve, start_server};
pub use service::{
    AuditEntry, AuditFilter, ChecklistUpdate, CreateJobRequest, DemoService, Health, ReportExport,
    ReportFormat, Service, Stats, WordlistInfo,
};

#[cfg(test)]
mod tests;
