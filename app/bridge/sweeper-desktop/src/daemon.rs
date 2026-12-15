//! Per-user loopback daemon application service (#192, #193): a versioned
//! MCP status operation over loopback HTTP, the one-time-code redemption
//! endpoint a paired test host uses during setup, durable profile-scan
//! job tools (start/status/report/cancel) over the shared job store, and
//! the #199 agent-settings tools (typed root updates, schedule reads).
//!
//! Trust boundary (ADR 0005): the listener binds `127.0.0.1` only, a
//! foreign `Origin` header is rejected (DNS-rebinding defence), and every
//! tool call requires a bearer credential minted at redemption. Client
//! self-descriptions (`clientInfo`) are never consulted for authorization.
//! #194 adds decision submission and plan execution: agent approval is
//! input to the user-only trust policy, never a bypass of the safety
//! kernel, and there is no MCP write operation for the trust policy.
//!
//! Organization (one responsibility per submodule): `service` holds the
//! transport-independent pairing/authentication logic, `mcp` the JSON-RPC
//! surface, `server` the loopback listener lifecycle, `http` the
//! connection cycle plus header and `Content-Length` body framing,
//! `chunked` the chunked-body decoder, and `authority` the strict
//! loopback `Host`/`Origin` checks. This module keeps the shared limits
//! and the public re-exports.

mod agent_roots;
mod authority;
mod chunked;
mod http;
mod mcp;
mod schedule_ops;
mod server;
mod service;
mod settings_provider;
mod stdio_bridge;
mod target_roots;
mod worker;
mod worktree_items;
#[cfg(test)]
mod worktree_service_tests;

pub use agent_roots::{AgentRootKind, AgentSettingsError};
pub use server::{serve, spawn_loopback};
pub use service::{
    configured_settings_provider, production_scan_runner, production_system_anchor_provider,
    production_thread_spawner, settings_provider_for_path, DaemonService, DecisionServiceError,
    ExecutePlanRequest, JobComponents, JobStartError, ScanReportPageRequest, ScanRunner,
    SettingsProvider, SubmitDecisionsRequest, SystemAnchorProvider, ThreadSpawner,
};
pub use stdio_bridge::{run_stdio_bridge, BridgeConfig};

/// MCP protocol revisions the daemon negotiates (#200): hosts on any of
/// these revisions (2024-11-05, 2025-03-26, 2025-11-25) share the same
/// tool surface and durable job store; results are shaped per revision
/// (see `mcp::tool_result_for`).
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2024-11-05", "2025-03-26", "2025-11-25"];
/// The latest MCP protocol revision: answered when an `initialize`
/// request asks for an unsupported (or no) revision, per MCP negotiation
/// rules.
pub const SUPPORTED_PROTOCOL_VERSION: &str = "2025-11-25";

/// The supported revision equal to `requested`, when there is one.
pub(crate) fn supported_protocol_version(requested: Option<&str>) -> Option<&'static str> {
    requested.and_then(|value| {
        SUPPORTED_PROTOCOL_VERSIONS
            .iter()
            .copied()
            .find(|supported| *supported == value)
    })
}

/// The revision a request is answered with: the supported header
/// revision when present. An `initialize` with no supported header
/// revision falls back to the latest supported revision (its
/// `protocolVersion` parameter then negotiates as before); any other
/// headerless request takes the MCP backwards-compatibility assumption
/// `2025-03-26`, since this stateless transport tracks no session to
/// stick to. A present-but-unsupported header never reaches here: the
/// HTTP layer rejects it with 400 before dispatch.
pub(crate) fn protocol_version_for_request(
    requested: Option<&str>,
    is_initialize: bool,
) -> &'static str {
    if let Some(version) = supported_protocol_version(requested) {
        return version;
    }
    if is_initialize {
        SUPPORTED_PROTOCOL_VERSION
    } else {
        "2025-03-26"
    }
}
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
/// MCP tool name to submit per-item decisions for a plan (#194).
pub const SUBMIT_DECISIONS_TOOL: &str = "sweeper_submit_decisions";
/// MCP tool name to execute an approved plan (#194).
pub const EXECUTE_PLAN_TOOL: &str = "sweeper_execute_plan";
/// MCP tool name to read the caller's effective permissions (#194). Read-only:
/// there is intentionally NO MCP write operation for the trust policy.
pub const EFFECTIVE_PERMISSIONS_TOOL: &str = "sweeper_get_effective_permissions";
/// MCP tool name to replace the caller's active roots (#199): typed,
/// validated, envelope-bounded; requires the `settings` scope.
pub const UPDATE_AGENT_ROOTS_TOOL: &str = "sweeper_update_agent_roots";
/// MCP tool name to evaluate the caller's schedule on query (#199):
/// pull-only, never wakes a disconnected host.
pub const GET_SCHEDULE_TOOL: &str = "sweeper_get_schedule";
/// The trust-policy write attempt name (#199): deliberately NOT a
/// known/listed tool. Dispatch intercepts it to record the audited,
/// deterministic denial; the policy stays local-user writable only.
pub const TRUST_WRITE_ATTEMPT_TOOL: &str = "sweeper_set_trust_policy";

/// Every MCP tool name the daemon dispatches (discovery + auth routing).
pub const KNOWN_TOOLS: [&str; 10] = [
    STATUS_TOOL,
    START_SCAN_TOOL,
    GET_JOB_TOOL,
    GET_REPORT_TOOL,
    CANCEL_JOB_TOOL,
    SUBMIT_DECISIONS_TOOL,
    EXECUTE_PLAN_TOOL,
    EFFECTIVE_PERMISSIONS_TOOL,
    UPDATE_AGENT_ROOTS_TOOL,
    GET_SCHEDULE_TOOL,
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
