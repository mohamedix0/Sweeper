//! Per-user loopback daemon application service (#192): a versioned MCP
//! status operation over loopback HTTP, plus the one-time-code redemption
//! endpoint a paired test host uses during setup.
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
pub use service::DaemonService;

/// The single MCP protocol revision the tracer negotiates.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";
/// MCP tool name for the tracer status operation.
pub const STATUS_TOOL: &str = "sweeper_status";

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
