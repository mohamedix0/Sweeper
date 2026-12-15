#![allow(dead_code)]

// Shared loopback-daemon fixtures and raw-HTTP helpers for the Gate F daemon
// pairing tests. Every helper drives the in-process loopback daemon over a
// `TempDir`-isolated state file with an injected `FixedClock`; none of them
// touch real application-data paths.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use sweeper_desktop::clock::FixedClock;
use sweeper_desktop::daemon::{spawn_loopback, DaemonService, ScanRunner, SettingsProvider};
use sweeper_desktop::jobs::JobStore;
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::AppState;

pub const T0: u64 = 1_800_000_000;

pub struct Fixture {
    pub _dir: tempfile::TempDir,
    pub state: AppState<FixedClock>,
    pub clock: FixedClock,
    pub addr: SocketAddr,
    pub state_path: PathBuf,
}

pub fn make_fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    let clock = FixedClock::new(T0);
    let mut state = AppState::with_clock(clock.clone());
    state.pairings = Arc::new(PairingStore::with_path(state_path.clone()));
    let daemon_store = Arc::new(PairingStore::with_path(state_path.clone()));
    let service = DaemonService::new(daemon_store, clock.clone());
    let (addr, _join) = spawn_loopback(service).expect("daemon binds loopback");
    Fixture {
        _dir: dir,
        state,
        clock,
        addr,
        state_path,
    }
}

/// Minimal raw-HTTP test host: one POST, reads the full response.
pub fn http_post(
    addr: SocketAddr,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    http_post_with_host(HttpPostParams {
        addr,
        path,
        body,
        headers,
        host: Some("127.0.0.1"),
    })
}

/// Parameters for [`http_post_with_host`].
pub struct HttpPostParams<'a> {
    pub addr: SocketAddr,
    pub path: &'a str,
    pub body: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub host: Option<&'a str>,
}

/// Like [`http_post`] but with a caller-controlled `Host` header
/// (`None` omits it entirely, for the Host-header table-drive).
pub fn http_post_with_host(params: HttpPostParams) -> (u16, serde_json::Value) {
    let (status, raw_body) = http_post_raw(params);
    let json: serde_json::Value =
        serde_json::from_str(raw_body.trim()).expect("JSON response body");
    (status, json)
}

/// Raw variant of [`http_post_with_host`]: returns the status and the exact
/// response body text (so empty-body responses can be asserted directly).
pub fn http_post_raw(params: HttpPostParams) -> (u16, String) {
    let HttpPostParams {
        addr,
        path,
        body,
        headers,
        host,
    } = params;
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    let mut request = format!("POST {path} HTTP/1.1\r\nContent-Type: application/json\r\n");
    if let Some(host) = host {
        request.push_str(&format!("Host: {host}\r\n"));
    }
    request.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    ));
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("numeric status");
    let body_start = raw.find("\r\n\r\n").expect("header/body split");
    (status, raw[body_start + 4..].to_string())
}

/// Send raw request bytes (optionally half-closing the write side, to model
/// an EOF-truncated body) and return the complete raw response text.
pub fn http_raw_full_response(addr: SocketAddr, request: &[u8], half_close: bool) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    stream.write_all(request).expect("write request");
    if half_close {
        stream
            .shutdown(std::net::Shutdown::Write)
            .expect("half-close write side");
    }
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    raw
}

/// Send raw request bytes (optionally half-closing the write side, to model
/// an EOF-truncated body) and return status + exact response body text.
pub fn http_raw_request(addr: SocketAddr, request: &[u8], half_close: bool) -> (u16, String) {
    let raw = http_raw_full_response(addr, request, half_close);
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("numeric status");
    let body_start = raw.find("\r\n\r\n").expect("header/body split");
    (status, raw[body_start + 4..].to_string())
}

/// Chunked-transfer encoding of `body`, split after `split_at` bytes with a
/// chunk extension on the first chunk and one trailer line.
pub fn chunked_body(body: &str, split_at: usize) -> String {
    let (first, rest) = body.split_at(split_at);
    format!(
        "{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: done\r\n\r\n",
        first.len(),
        first,
        rest.len(),
        rest
    )
}

pub fn redeem_code(addr: SocketAddr, code: &str) -> (u16, serde_json::Value) {
    let body = serde_json::json!({ "code": code }).to_string();
    http_post(addr, "/pairings/redeem", &body, &[])
}

/// Parameters for [`post_mcp_request`]: the JSON-RPC envelope fields plus
/// the optional Bearer credential and any extra headers to send with it.
pub struct McpRequestParams<'a> {
    pub credential: Option<&'a str>,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub id: u64,
    pub method: &'a str,
    pub params: serde_json::Value,
}

/// The single JSON-RPC POST to `/mcp`: builds the request envelope for
/// `id` / `method` / `params`, appends the Bearer credential (after any
/// extra headers) when one is supplied, and posts it. The MCP helpers
/// below reach this one entry point (directly or through
/// [`call_mcp_method`]) with their explicit ids preserved, so the
/// envelope and auth-header construction lives exactly once.
fn post_mcp_request(addr: SocketAddr, params: McpRequestParams<'_>) -> (u16, serde_json::Value) {
    let McpRequestParams {
        credential,
        extra_headers,
        id,
        method,
        params,
    } = params;
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": method, "params": params
    })
    .to_string();
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    let auth;
    if let Some(credential) = credential {
        auth = format!("Bearer {credential}");
        headers.push(("Authorization", &auth));
    }
    http_post(addr, "/mcp", &body, &headers)
}

/// POST one JSON-RPC `tools/call` for `tool` (optionally authenticated,
/// with any extra headers). This is the single tool-call entry point for
/// the daemon tests: the status tool is reached as
/// `call_tool(addr, credential, headers, "sweeper_status")`. Every tool
/// call uses the test-internal JSON-RPC id 7.
pub fn call_tool(
    addr: SocketAddr,
    credential: Option<&str>,
    extra_headers: &[(&str, &str)],
    tool: &str,
) -> (u16, serde_json::Value) {
    post_tool_call(ToolCallRequest::new(addr, credential, tool).with_extra_headers(extra_headers))
}

/// Parameters for [`post_tool_call`], built through [`ToolCallRequest::new`]
/// plus the consuming `with_*` builders so no helper needs more than four
/// arguments.
pub struct ToolCallRequest<'a> {
    pub addr: SocketAddr,
    pub credential: Option<&'a str>,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub tool: &'a str,
    pub arguments: serde_json::Value,
}

impl<'a> ToolCallRequest<'a> {
    /// A tool call with the defaults: no extra headers, empty arguments.
    pub fn new(addr: SocketAddr, credential: Option<&'a str>, tool: &'a str) -> Self {
        Self {
            addr,
            credential,
            extra_headers: &[],
            tool,
            arguments: serde_json::json!({}),
        }
    }

    /// Attach extra headers to send with the call.
    pub fn with_extra_headers(self, extra_headers: &'a [(&'a str, &'a str)]) -> Self {
        Self {
            extra_headers,
            ..self
        }
    }

    /// Attach explicit tool arguments to the call.
    pub fn with_arguments(self, arguments: serde_json::Value) -> Self {
        Self { arguments, ..self }
    }
}

/// The single `tools/call` entry point behind [`call_tool`] and
/// [`call_tool_args`]: one envelope construction (test-internal id 7) for
/// both the empty-arguments and explicit-arguments shapes.
fn post_tool_call(request: ToolCallRequest<'_>) -> (u16, serde_json::Value) {
    let ToolCallRequest {
        addr,
        credential,
        extra_headers,
        tool,
        arguments,
    } = request;
    call_mcp_method(
        addr,
        McpRequestParams {
            credential,
            extra_headers,
            id: 7,
            method: "tools/call",
            params: serde_json::json!({ "name": tool, "arguments": arguments }),
        },
    )
}

/// Fixture for profile-scan job tests (#193): the pairing fixture plus a
/// file-backed job store in the same temp directory and an injected scan
/// runner (tests never scan real paths).
pub struct JobFixture {
    pub _dir: tempfile::TempDir,
    pub state: AppState<FixedClock>,
    pub clock: FixedClock,
    pub addr: SocketAddr,
    pub state_path: PathBuf,
    pub job_path: PathBuf,
    pub jobs: Arc<JobStore>,
}

pub fn make_job_fixture(runner: ScanRunner) -> JobFixture {
    make_job_fixture_with_provider(
        runner,
        Arc::new(|| sweeper_core::settings::SanitizedSettings {
            settings: sweeper_core::settings::SweeperSettings::default(),
            warnings: Vec::new(),
            discovery_warnings: Vec::new(),
        }),
    )
}

pub fn make_job_fixture_with_provider(
    runner: ScanRunner,
    settings_provider: SettingsProvider,
) -> JobFixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    let job_path = JobStore::path_for_state_path(&state_path);
    let clock = FixedClock::new(T0);
    let mut state = AppState::with_clock(clock.clone());
    state.pairings = Arc::new(PairingStore::with_path(state_path.clone()));
    let daemon_store = Arc::new(PairingStore::with_path(state_path.clone()));
    let jobs = Arc::new(JobStore::with_path(job_path.clone()));
    let service = DaemonService::with_job_components(
        daemon_store,
        clock.clone(),
        sweeper_desktop::daemon::JobComponents {
            jobs: Arc::clone(&jobs),
            runner,
            settings_provider,
            spawner: sweeper_desktop::daemon::production_thread_spawner(),
            system_anchor_provider: Arc::new(|| None),
        },
    );
    let (addr, _join) = spawn_loopback(service).expect("daemon binds loopback");
    JobFixture {
        _dir: dir,
        state,
        clock,
        addr,
        state_path,
        job_path,
        jobs,
    }
}

/// POST one JSON-RPC `tools/call` for `tool` with explicit `arguments`.
pub fn call_tool_args(
    addr: SocketAddr,
    credential: Option<&str>,
    tool: &str,
    arguments: serde_json::Value,
) -> (u16, serde_json::Value) {
    post_tool_call(ToolCallRequest::new(addr, credential, tool).with_arguments(arguments))
}

pub fn call_initialize(
    addr: SocketAddr,
    requested_version: &str,
    credential: Option<&str>,
) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": requested_version, "capabilities": {}, "clientInfo": { "name": "gate-f-host", "version": "0" } }
    })
    .to_string();
    let auth;
    let headers: &[(&str, &str)] = match credential {
        Some(value) => {
            auth = format!("Bearer {value}");
            &[("Authorization", &auth)]
        }
        None => &[],
    };
    http_post(addr, "/mcp", &body, headers)
}

/// POST one JSON-RPC request to `/mcp` from `params`. Callers carry the
/// asserted test-internal JSON-RPC id in `params` (id 12 at the direct
/// call sites); [`call_tool`] reaches this same entry point with id 7.
pub fn call_mcp_method(addr: SocketAddr, params: McpRequestParams<'_>) -> (u16, serde_json::Value) {
    post_mcp_request(addr, params)
}
