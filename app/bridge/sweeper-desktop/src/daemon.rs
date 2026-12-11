//! Per-user loopback daemon application service (#192, #193): a versioned
//! MCP status operation over loopback HTTP, the one-time-code redemption
//! endpoint a paired test host uses during setup, and durable profile-scan
//! job tools (start/status/report/cancel) over the shared job store.
//!
//! Trust boundary (ADR 0005): the listener binds `127.0.0.1` only, a
//! foreign `Origin` header is rejected (DNS-rebinding defence), and every
//! tool call requires a bearer credential minted at redemption. Client
//! self-descriptions (`clientInfo`) are never consulted for authorization.
//! This tracer adds no deletion capability of any kind.
//!
//! Organization (one responsibility per submodule): `service` holds the
//! transport-independent pairing/authentication logic, `mcp` the JSON-RPC
//! surface, `server` the loopback listener lifecycle, `http` the
//! connection cycle plus header and `Content-Length` body framing,
//! `chunked` the chunked-body decoder, and `authority` the strict
//! loopback `Host`/`Origin` checks. This module keeps the shared limits
//! and the public re-exports.

mod authority;
mod chunked;
mod http;
mod mcp;
mod server;
mod service;

pub use server::{serve, spawn_loopback};
pub use service::{
    configured_settings_provider, production_scan_runner, production_system_anchor_provider,
    production_thread_spawner, settings_provider_for_path, DaemonService, JobComponents,
    JobStartError, ScanReportPageRequest, ScanRunner, SettingsProvider, SystemAnchorProvider,
    ThreadSpawner,
};

/// The single MCP protocol revision the tracer negotiates.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";
/// MCP tool name for the tracer status operation.
pub const STATUS_TOOL: &str = "sweeper_status";
/// MCP tool name to start an authorized cleanup profile scan (#193).
pub const START_SCAN_TOOL: &str = "sweeper_start_profile_scan";
/// MCP tool name to read a scan job's status/progress (#193).
pub const GET_JOB_TOOL: &str = "sweeper_get_scan_job";
/// MCP tool name to page a scan job's minimized report (#193).
pub const GET_REPORT_TOOL: &str = "sweeper_get_scan_report";
/// MCP tool name to cancel a running scan job (#193).
pub const CANCEL_JOB_TOOL: &str = "sweeper_cancel_scan_job";

/// Every MCP tool name the daemon dispatches (discovery + auth routing).
pub const KNOWN_TOOLS: [&str; 5] = [
    STATUS_TOOL,
    START_SCAN_TOOL,
    GET_JOB_TOOL,
    GET_REPORT_TOOL,
    CANCEL_JOB_TOOL,
];

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Cap on one chunk-size line in a chunked body (extensions included).
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
/// Absolute per-connection deadline measured from accept time. A client
/// drip-feeding bytes inside the per-read timeout still cannot hold a
/// connection (and its thread) beyond this bound (anti-slowloris).
const CONNECTION_DEADLINE_SECS: u64 = 10;
/// Maximum simultaneous connections handled by worker threads; further
/// connections are dropped immediately once the bound is reached.
const MAX_CONNECTIONS: usize = 32;
