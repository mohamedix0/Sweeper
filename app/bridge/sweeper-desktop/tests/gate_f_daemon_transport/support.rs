//! Shared helpers for the Gate F daemon transport tests.
//!
//! Declared as `mod support` (via `#[path]`) from
//! `gate_f_daemon_transport.rs` (not a separate test binary):
//! bridge runner, transport client helpers, and assertion bundles
//! shared by the transport tests, which stay in the parent file.

use std::io::Cursor;

use super::common::*;
use sweeper_desktop::clock::FixedClock;
use sweeper_desktop::commands_impl;
use sweeper_desktop::daemon::{run_stdio_bridge, BridgeConfig};
use sweeper_desktop::AppState;

/// One supported MCP protocol revision, spelled as its wire string only
/// at the transport boundary ([`Revision::as_str`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Revision {
    Legacy2024,
    Current2025_03,
    Latest2025_11,
}

impl Revision {
    pub(super) const ALL: [Revision; 3] = [
        Revision::Legacy2024,
        Revision::Current2025_03,
        Revision::Latest2025_11,
    ];

    pub(super) fn as_str(self) -> &'static str {
        match self {
            Revision::Legacy2024 => "2024-11-05",
            Revision::Current2025_03 => "2025-03-26",
            Revision::Latest2025_11 => "2025-11-25",
        }
    }

    pub(super) fn is_legacy(self) -> bool {
        self == Revision::Legacy2024
    }
}

/// The host endpoint + credential + revision a revision-matrix helper
/// runs against: one record instead of three parallel parameters.
#[derive(Clone, Copy)]
pub(super) struct RevisionContext<'a> {
    pub(super) addr: std::net::SocketAddr,
    pub(super) credential: &'a str,
    pub(super) revision: Revision,
}

/// One revision-carrying `tools/call`: the host record plus the tool
/// name and its arguments.
pub(super) struct ToolCallSpec<'a> {
    pub(super) context: RevisionContext<'a>,
    pub(super) tool: &'a str,
    pub(super) arguments: serde_json::Value,
}

/// One stdio-bridge run: the daemon endpoint + credential to forward
/// with, and the scripted input lines.
pub(super) struct BridgeRun<'a> {
    pub(super) addr: std::net::SocketAddr,
    pub(super) credential: &'a str,
    pub(super) input: &'a str,
}

/// Create + redeem one named host pairing on the shared state file;
/// returns (pairing_id, credential).
pub(super) fn redeem_core(
    state: &AppState<FixedClock>,
    addr: std::net::SocketAddr,
    name: &str,
) -> (String, String) {
    let created = commands_impl::create_pairing(state, name.to_string()).expect("create pairing");
    let pairing_id = created.pairing_id.clone();
    let (status, redeemed) = redeem_code(addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();
    (pairing_id, credential)
}

/// Create + redeem one named host pairing; returns (pairing_id, credential).
pub(super) fn redeem_host(fx: &Fixture, name: &str) -> (String, String) {
    redeem_core(&fx.state, fx.addr, name)
}

/// Create + redeem one named host on a job fixture; returns the credential.
pub(super) fn redeem_job_host(fx: &JobFixture, name: &str) -> String {
    redeem_core(&fx.state, fx.addr, name).1
}

/// Authenticated initialize at one requested revision.
pub(super) fn initialize_with(
    addr: std::net::SocketAddr,
    credential: Option<&str>,
    revision: Revision,
) -> (u16, serde_json::Value) {
    call_initialize(addr, revision.as_str(), credential)
}

/// One authenticated tools/call carrying an explicit protocol-version header.
pub(super) fn call_tool_at_revision(spec: ToolCallSpec<'_>) -> (u16, serde_json::Value) {
    let revision = spec.context.revision.as_str();
    let params = serde_json::json!({ "name": spec.tool, "arguments": spec.arguments });
    call_mcp_method(
        spec.context.addr,
        McpRequestParams {
            credential: Some(spec.context.credential),
            extra_headers: &[("MCP-Protocol-Version", revision)],
            id: 21,
            method: "tools/call",
            params,
        },
    )
}

/// Assert the deterministic unauthenticated shape for an id-bearing request.
pub(super) fn assert_unauthenticated_request(status: u16, body: &serde_json::Value, label: &str) {
    assert_eq!(
        status, 401,
        "{label} without credential must be 401: {body}"
    );
    assert_eq!(body["error"]["code"], -32001, "{label}: {body}");
    assert_eq!(
        body["error"]["message"], "authentication required",
        "{label}: {body}"
    );
}

/// Assert every JSON-RPC request route class (initialize, ping,
/// tools/list, unknown method) rejects missing and bogus credentials
/// with the deterministic unauthenticated shape, echoing the request id.
pub(super) fn assert_methods_reject_bad_credentials(fx: &Fixture) {
    for (method, params) in [
        (
            "initialize",
            serde_json::json!({ "protocolVersion": "2025-11-25" }),
        ),
        ("ping", serde_json::json!({})),
        ("tools/list", serde_json::json!({})),
        ("no/such-method", serde_json::json!({})),
    ] {
        let (status, body) = call_mcp_method(
            fx.addr,
            McpRequestParams {
                credential: None,
                extra_headers: &[],
                id: 31,
                method,
                params: params.clone(),
            },
        );
        assert_unauthenticated_request(status, &body, method);
        assert_eq!(body["id"], 31, "{method} must echo its id: {body}");

        let (status, body) = call_mcp_method(
            fx.addr,
            McpRequestParams {
                credential: Some("bogus-credential"),
                extra_headers: &[],
                id: 31,
                method,
                params,
            },
        );
        assert_unauthenticated_request(status, &body, method);
    }
}

/// Assert id-less notifications are gated too (no JSON-RPC id to echo)
/// and that authenticated notifications keep the empty 202.
pub(super) fn assert_notification_auth_gate(fx: &Fixture, credential: &str) {
    let body = serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }).to_string();
    let (status, parsed) = http_post(fx.addr, "/mcp", &body, &[]);
    assert_eq!(
        status, 401,
        "unauthenticated notification must be 401: {parsed}"
    );
    assert_eq!(
        parsed,
        serde_json::json!({ "error": "authentication required" })
    );

    let auth = format!("Bearer {credential}");
    let (status, raw) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[("Authorization", &auth)],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "authenticated notification must be accepted");
    assert_eq!(raw, "", "authenticated notification must have no body");
}

/// Assert GET /mcp (the SSE-stream route class) is authenticated
/// before its authenticated 405.
pub(super) fn assert_get_route_auth_gate(fx: &Fixture, credential: &str) {
    let unauth = "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let raw = http_raw_full_response(fx.addr, unauth.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 401"),
        "unauthenticated GET /mcp must be 401: {raw}"
    );
    let authed = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {credential}\r\nConnection: close\r\n\r\n"
    );
    let raw = http_raw_full_response(fx.addr, authed.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 405"),
        "authenticated GET /mcp must be 405: {raw}"
    );
    assert!(
        raw.contains("\r\nAllow: POST\r\n"),
        "405 must advertise Allow: POST: {raw}"
    );
}

/// Assert the identical eight-tool list on one revision.
pub(super) fn assert_revision_tool_list(ctx: RevisionContext<'_>) {
    let revision = ctx.revision.as_str();
    let (status, body) = call_mcp_method(
        ctx.addr,
        McpRequestParams {
            credential: Some(ctx.credential),
            extra_headers: &[("MCP-Protocol-Version", revision)],
            id: 41,
            method: "tools/list",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(status, 200, "tools/list {revision}: {body}");
    let names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names.len(), 8, "eight tools on {revision}: {body}");
    assert!(names.contains(&"sweeper_status"));
}

/// Assert the status result shape on one revision: text content always;
/// structuredContent only from 2025-03-26 onward.
pub(super) fn assert_revision_status_shape(ctx: RevisionContext<'_>) {
    let revision = ctx.revision.as_str();
    let (status, body) = call_tool_at_revision(ToolCallSpec {
        context: ctx,
        tool: "sweeper_status",
        arguments: serde_json::json!({}),
    });
    assert_eq!(status, 200, "status {revision}: {body}");
    let result = &body["result"];
    let text = result["content"][0]["text"].as_str().expect("content text");
    let parsed: serde_json::Value = serde_json::from_str(text).expect("status text JSON");
    assert_eq!(parsed["principal_name"], "Matrix Host");
    if ctx.revision.is_legacy() {
        assert!(
            result.get("structuredContent").is_none(),
            "2024-11-05 has no structuredContent: {body}"
        );
    } else {
        assert_eq!(
            result["structuredContent"]["principal_name"], "Matrix Host",
            "{revision}: {body}"
        );
        assert_eq!(
            result["structuredContent"]["protocol_version"], revision,
            "{revision}: {body}"
        );
    }
}

/// Assert revision-invariant error mapping on one revision.
pub(super) fn assert_revision_error_mapping(ctx: RevisionContext<'_>) {
    let revision = ctx.revision.as_str();
    let (status, body) = call_tool_at_revision(ToolCallSpec {
        context: ctx,
        tool: "no_such_tool",
        arguments: serde_json::json!({}),
    });
    assert_eq!(status, 200, "unknown tool {revision}: {body}");
    assert_eq!(body["error"]["code"], -32602, "{revision}: {body}");

    let (status, body) = call_tool_at_revision(ToolCallSpec {
        context: ctx,
        tool: GET_REPORT_TOOL,
        arguments: serde_json::json!({ "job_id": "no-such-job", "limit": 0 }),
    });
    assert_eq!(status, 200, "invalid limit {revision}: {body}");
    assert_eq!(body["error"]["code"], -32602, "{revision}: {body}");
    assert_eq!(body["error"]["message"], "invalid limit");
}

/// Start a developer-caches scan on one revision; returns the job handle
/// (carried in the text content on every revision).
pub(super) fn start_job_at_revision(ctx: RevisionContext<'_>) -> String {
    let revision = ctx.revision.as_str();
    let (status, body) = call_tool_at_revision(ToolCallSpec {
        context: ctx,
        tool: START_TOOL,
        arguments: serde_json::json!({ "profile": "developer-caches" }),
    });
    assert_eq!(status, 200, "start {revision}: {body}");
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("start text");
    let started: serde_json::Value = serde_json::from_str(text).expect("start text JSON");
    let job_id = started["job_id"].as_str().expect("job_id").to_string();
    assert!(job_id.len() >= 32, "high-entropy handle on {revision}");
    job_id
}

/// Fetch one report page at one revision; returns the parsed page payload.
pub(super) fn report_page_at_revision(
    ctx: RevisionContext<'_>,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let revision = ctx.revision.as_str();
    let (status, body) = call_tool_at_revision(ToolCallSpec {
        context: ctx,
        tool: GET_REPORT_TOOL,
        arguments,
    });
    assert_eq!(status, 200, "report {revision}: {body}");
    let text = body["result"]["content"][0]["text"]
        .as_str()
        .expect("report text");
    serde_json::from_str(text).expect("report text JSON")
}

/// Walk every cursor page on one revision, asserting the walk covers
/// exactly the reported total (and that pagination actually paginates).
pub(super) fn assert_pagination_walk(ctx: RevisionContext<'_>, job_id: &str) {
    let revision = ctx.revision.as_str();
    let mut cursor: Option<String> = None;
    let mut seen = 0usize;
    loop {
        let mut args = serde_json::json!({ "job_id": job_id, "limit": 2 });
        if let Some(c) = &cursor {
            args["cursor"] = serde_json::json!(c);
        }
        let page = report_page_at_revision(ctx, args);
        seen += page["items"].as_array().expect("items").len();
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_string()),
            None => break,
        }
    }
    let page = report_page_at_revision(ctx, serde_json::json!({ "job_id": job_id, "limit": 200 }));
    let total: usize = page["total_item_count"]
        .as_str()
        .expect("total")
        .parse()
        .expect("total parses");
    assert_eq!(
        seen, total,
        "pagination walk must cover every item on {revision}"
    );
    assert!(
        total > 2,
        "canned report must paginate on {revision} (total {total})"
    );
}

/// Run the stdio bridge over scripted input lines; returns output lines.
pub(super) fn run_bridge(run: BridgeRun<'_>) -> Vec<serde_json::Value> {
    let config = BridgeConfig::new(run.addr, run.credential.to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(Cursor::new(run.input.as_bytes()), &mut out, &config).expect("bridge run");
    let text = String::from_utf8(out).expect("bridge output utf8");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("bridge output line JSON"))
        .collect()
}

pub(super) fn tool_call_line(id: u64, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    })
    .to_string()
}

/// A loopback address with nothing listening (bound then released).
pub(super) fn unused_loopback_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = listener.local_addr().expect("probe addr");
    drop(listener);
    addr
}

/// redeem_job_host variant that also returns the pairing id (job fixture).
pub(super) fn redeem_host_like_job(fx: &JobFixture, name: &str) -> (String, String) {
    redeem_core(&fx.state, fx.addr, name)
}

/// POST one raw JSON body to `/mcp` with an optional credential and
/// protocol-version header.
pub(super) fn post_mcp_body(
    addr: std::net::SocketAddr,
    credential: Option<&str>,
    version_header: Option<&str>,
    body: &str,
) -> (u16, serde_json::Value) {
    let auth;
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(credential) = credential {
        auth = format!("Bearer {credential}");
        headers.push(("Authorization", &auth));
    }
    if let Some(version) = version_header {
        headers.push(("MCP-Protocol-Version", version));
    }
    http_post(addr, "/mcp", body, &headers)
}

/// Assert the 2025-03-26 batch dispatch shape: the notification is
/// omitted and each request element is answered in order.
pub(super) fn assert_batch_dispatch_entries(
    entries: &[serde_json::Value],
    body: &serde_json::Value,
) {
    assert_eq!(entries.len(), 2, "notification omitted: {body}");
    assert_batch_tools_entry(&entries[0], body);
    assert_batch_ping_entry(&entries[1]);
}

/// Assert the tools/list element of a dispatched 2025-03-26 batch.
pub(super) fn assert_batch_tools_entry(entry: &serde_json::Value, body: &serde_json::Value) {
    assert_eq!(entry["id"], 2);
    assert!(entry["result"]["tools"].is_array(), "{body}");
}

/// Assert the ping element of a dispatched 2025-03-26 batch.
pub(super) fn assert_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 3);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert an empty 2025-03-26 batch is a single -32600 error object.
pub(super) fn assert_empty_batch_error(status: u16, body: &serde_json::Value) {
    assert_eq!(status, 200, "empty batch: {body}");
    assert_empty_batch_single_error(body);
}

/// Assert the single error object of an empty 2025-03-26 batch.
pub(super) fn assert_empty_batch_single_error(body: &serde_json::Value) {
    assert!(body.is_object(), "empty batch is a single error: {body}");
    assert_eq!(body["id"], serde_json::Value::Null);
    assert_eq!(body["error"]["code"], -32600);
}

/// Assert a mixed 2025-03-26 batch answers per element: the valid ping
/// succeeds and the invalid member is a -32600 error with a null id.
pub(super) fn assert_mixed_batch_entries(entries: &[serde_json::Value], body: &serde_json::Value) {
    assert_eq!(entries.len(), 2, "per-element errors: {body}");
    assert_mixed_batch_ping_entry(&entries[0]);
    assert_mixed_batch_invalid_entry(&entries[1]);
}

/// Assert the valid ping element of a mixed 2025-03-26 batch.
pub(super) fn assert_mixed_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 1);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert the invalid member element of a mixed 2025-03-26 batch.
pub(super) fn assert_mixed_batch_invalid_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], serde_json::Value::Null);
    assert_eq!(entry["error"]["code"], -32600);
}

/// Assert a bogus-credential bridge batch failure becomes one -32001
/// MCP error per request id; the notification gets none.
pub(super) fn assert_bridge_batch_auth_error_entries(
    entries: &[serde_json::Value],
    lines: &[serde_json::Value],
) {
    assert_eq!(entries.len(), 2, "only request ids answered: {lines:?}");
    assert_bridge_batch_auth_first_error(&entries[0], entries);
    assert_bridge_batch_auth_second_error(&entries[1], entries);
}

/// Assert the first per-id -32001 error of a converted bridge batch.
pub(super) fn assert_bridge_batch_auth_first_error(
    entry: &serde_json::Value,
    entries: &[serde_json::Value],
) {
    assert_eq!(entry["jsonrpc"], "2.0");
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["error"]["code"], -32001, "{entries:?}");
}

/// Assert the second per-id -32001 error of a converted bridge batch.
pub(super) fn assert_bridge_batch_auth_second_error(
    entry: &serde_json::Value,
    entries: &[serde_json::Value],
) {
    assert_eq!(entry["id"], "req-3");
    assert_eq!(entry["error"]["code"], -32001, "{entries:?}");
}

/// Assert an unreachable-daemon bridge batch failure becomes one -32603
/// MCP error per request id.
pub(super) fn assert_bridge_batch_unreachable_entries(
    entries: &[serde_json::Value],
    converted: &serde_json::Value,
) {
    assert_eq!(entries.len(), 2, "unreachable batch: {converted}");
    assert_bridge_batch_unreachable_first_error(&entries[0], converted);
    assert_bridge_batch_unreachable_second_error(&entries[1], converted);
}

/// Assert the first per-id -32603 error of an unreachable bridge batch.
pub(super) fn assert_bridge_batch_unreachable_first_error(
    entry: &serde_json::Value,
    converted: &serde_json::Value,
) {
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["error"]["code"], -32603, "{converted}");
}

/// Assert the second per-id -32603 error of an unreachable bridge batch.
pub(super) fn assert_bridge_batch_unreachable_second_error(
    entry: &serde_json::Value,
    converted: &serde_json::Value,
) {
    assert_eq!(entry["id"], "req-3");
    assert_eq!(entry["error"]["code"], -32603, "{converted}");
}

/// Assert a successful bridge batch answers each request element in
/// order and omits the notification.
pub(super) fn assert_successful_bridge_batch_entries(
    entries: &[serde_json::Value],
    lines: &[serde_json::Value],
) {
    assert_eq!(
        entries.len(),
        2,
        "notification omitted by daemon: {lines:?}"
    );
    assert_successful_bridge_batch_ping_entry(&entries[0]);
    assert_successful_bridge_batch_tools_entry(&entries[1], lines);
}

/// Assert the ping element of a successful bridge batch.
pub(super) fn assert_successful_bridge_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert the tools/list element of a successful bridge batch.
pub(super) fn assert_successful_bridge_batch_tools_entry(
    entry: &serde_json::Value,
    lines: &[serde_json::Value],
) {
    assert_eq!(entry["id"], 3);
    assert!(entry["result"]["tools"].is_array(), "{lines:?}");
}

/// Assert an invalid present batch id becomes `null` in synthesized
/// transport-failure errors, valid string/integer ids are preserved,
/// and the id-less notification member is omitted.
pub(super) fn assert_bridge_batch_invalid_id_entries(
    entries: &[serde_json::Value],
    expected_code: i64,
    converted: &serde_json::Value,
) {
    assert_eq!(entries.len(), 3, "invalid-id batch entries: {converted}");
    assert_eq!(entries[0]["id"], serde_json::Value::Null, "{converted}");
    assert_eq!(entries[1]["id"], "req-3", "{converted}");
    assert_eq!(entries[2]["id"], 2, "{converted}");
    for entry in entries {
        assert_eq!(entry["jsonrpc"], "2.0", "{converted}");
        assert_eq!(entry["error"]["code"], expected_code, "{converted}");
    }
}
