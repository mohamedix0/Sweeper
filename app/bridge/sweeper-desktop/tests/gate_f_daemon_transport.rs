//! Gate F daemon transport compatibility and host onboarding (#200):
//! per-request authentication on every MCP route class, loopback
//! `Origin` policy, both supported MCP protocol revisions (plus the
//! current one), the stdio bridge over the shared daemon store,
//! disconnect/reconnect integrity, and simulated OpenCode / T3 Code
//! onboarding flows (pairing -> initialize -> status -> scan) against
//! temp stores only.

mod common;

use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use common::*;
use sweeper_desktop::clock::FixedClock;
use sweeper_desktop::commands_impl;
use sweeper_desktop::daemon::{run_stdio_bridge, BridgeConfig};
use sweeper_desktop::AppState;

/// One supported MCP protocol revision, spelled as its wire string only
/// at the transport boundary ([`Revision::as_str`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Revision {
    Legacy2024,
    Current2025_03,
    Latest2025_11,
}

impl Revision {
    const ALL: [Revision; 3] = [
        Revision::Legacy2024,
        Revision::Current2025_03,
        Revision::Latest2025_11,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Revision::Legacy2024 => "2024-11-05",
            Revision::Current2025_03 => "2025-03-26",
            Revision::Latest2025_11 => "2025-11-25",
        }
    }

    fn is_legacy(self) -> bool {
        self == Revision::Legacy2024
    }
}

/// The host endpoint + credential + revision a revision-matrix helper
/// runs against: one record instead of three parallel parameters.
#[derive(Clone, Copy)]
struct RevisionContext<'a> {
    addr: std::net::SocketAddr,
    credential: &'a str,
    revision: Revision,
}

/// One revision-carrying `tools/call`: the host record plus the tool
/// name and its arguments.
struct ToolCallSpec<'a> {
    context: RevisionContext<'a>,
    tool: &'a str,
    arguments: serde_json::Value,
}

/// One stdio-bridge run: the daemon endpoint + credential to forward
/// with, and the scripted input lines.
struct BridgeRun<'a> {
    addr: std::net::SocketAddr,
    credential: &'a str,
    input: &'a str,
}

/// Create + redeem one named host pairing on the shared state file;
/// returns (pairing_id, credential).
fn redeem_core(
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
fn redeem_host(fx: &Fixture, name: &str) -> (String, String) {
    redeem_core(&fx.state, fx.addr, name)
}

/// Create + redeem one named host on a job fixture; returns the credential.
fn redeem_job_host(fx: &JobFixture, name: &str) -> String {
    redeem_core(&fx.state, fx.addr, name).1
}

/// Authenticated initialize at one requested revision.
fn initialize_with(
    addr: std::net::SocketAddr,
    credential: Option<&str>,
    revision: Revision,
) -> (u16, serde_json::Value) {
    call_initialize(addr, revision.as_str(), credential)
}

/// One authenticated tools/call carrying an explicit protocol-version header.
fn call_tool_at_revision(spec: ToolCallSpec<'_>) -> (u16, serde_json::Value) {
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
fn assert_unauthenticated_request(status: u16, body: &serde_json::Value, label: &str) {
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
fn assert_methods_reject_bad_credentials(fx: &Fixture) {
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
fn assert_notification_auth_gate(fx: &Fixture, credential: &str) {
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
fn assert_get_route_auth_gate(fx: &Fixture, credential: &str) {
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

#[test]
fn every_mcp_route_class_rejects_unauthenticated_requests() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Route Host");

    assert_methods_reject_bad_credentials(&fx);
    assert_notification_auth_gate(&fx, &credential);
    assert_get_route_auth_gate(&fx, &credential);
}

#[test]
fn origin_policy_missing_loopback_and_cross_origin() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Origin Host");
    let auth = format!("Bearer {credential}");
    let status_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "sweeper_status", "arguments": {} }
    })
    .to_string();

    // Missing Origin (non-browser host) proceeds with a valid credential.
    let (status, _) = http_post(fx.addr, "/mcp", &status_body, &[("Authorization", &auth)]);
    assert_eq!(status, 200, "missing Origin with credential must proceed");

    // Present strict-loopback Origin proceeds.
    let (status, _) = http_post(
        fx.addr,
        "/mcp",
        &status_body,
        &[
            ("Authorization", &auth),
            ("Origin", "http://127.0.0.1:43117"),
        ],
    );
    assert_eq!(status, 200, "loopback Origin must proceed");

    // Cross-origin, opaque `null`, path-shaped, and userinfo Origins: 403
    // even with a valid credential (the authority gate runs first).
    for origin in [
        "https://evil.example",
        "null",
        "http://127.0.0.1:43117/evil",
        "http://user@127.0.0.1:43117",
        "http://localhost.evil.example",
    ] {
        let (status, body) = http_post(
            fx.addr,
            "/mcp",
            &status_body,
            &[("Authorization", &auth), ("Origin", origin)],
        );
        assert_eq!(status, 403, "bad Origin {origin} must be 403: {body}");
        assert_eq!(body, serde_json::json!({ "error": "origin not allowed" }));
    }
}

/// Assert the identical eight-tool list on one revision.
fn assert_revision_tool_list(ctx: RevisionContext<'_>) {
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
fn assert_revision_status_shape(ctx: RevisionContext<'_>) {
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
fn assert_revision_error_mapping(ctx: RevisionContext<'_>) {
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
fn start_job_at_revision(ctx: RevisionContext<'_>) -> String {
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
fn report_page_at_revision(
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
fn assert_pagination_walk(ctx: RevisionContext<'_>, job_id: &str) {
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

#[test]
fn protocol_revision_matrix_tool_list_status_and_errors() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Matrix Host");

    for revision in Revision::ALL {
        let ctx = RevisionContext {
            addr: fx.addr,
            credential: &credential,
            revision,
        };
        let revision_name = revision.as_str();
        // Negotiation echoes a supported requested revision.
        let (status, body) = initialize_with(fx.addr, Some(&credential), revision);
        assert_eq!(status, 200, "initialize {revision_name}: {body}");
        assert_eq!(
            body["result"]["protocolVersion"], revision_name,
            "echo {revision_name}: {body}"
        );

        assert_revision_tool_list(ctx);
        assert_revision_status_shape(ctx);
        assert_revision_error_mapping(ctx);
    }

    // An unsupported requested revision negotiates to the latest supported.
    let (status, body) = call_initialize(fx.addr, "1999-01-01", Some(&credential));
    assert_eq!(status, 200, "unsupported initialize: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn protocol_revision_matrix_job_handle_and_pagination() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Jobs Matrix Host");

    for revision in Revision::ALL {
        let ctx = RevisionContext {
            addr: fx.addr,
            credential: &credential,
            revision,
        };
        let revision_name = revision.as_str();
        let (status, body) = initialize_with(fx.addr, Some(&credential), revision);
        assert_eq!(status, 200, "initialize {revision_name}: {body}");

        let job_id = start_job_at_revision(ctx);
        let completed = poll_until_terminal(fx.addr, &credential, &job_id);
        assert_eq!(
            completed["status"], "completed",
            "{revision_name}: {completed}"
        );
        assert_pagination_walk(ctx, &job_id);
    }
}

/// Run the stdio bridge over scripted input lines; returns output lines.
fn run_bridge(run: BridgeRun<'_>) -> Vec<serde_json::Value> {
    let config = BridgeConfig::new(run.addr, run.credential.to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(Cursor::new(run.input.as_bytes()), &mut out, &config).expect("bridge run");
    let text = String::from_utf8(out).expect("bridge output utf8");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("bridge output line JSON"))
        .collect()
}

fn tool_call_line(id: u64, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    })
    .to_string()
}

#[test]
fn stdio_bridge_round_trip_shares_daemon_store() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Bridge Host");

    let input = [
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "bridge-test", "version": "0" } }
        })
        .to_string(),
        serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }).to_string(),
        tool_call_line(2, "sweeper_status", serde_json::json!({})),
        tool_call_line(3, START_TOOL, serde_json::json!({ "profile": "developer-caches" })),
        "not json".to_string(),
    ]
    .join("\n")
        + "\n";

    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: &credential,
        input: &input,
    });
    // initialize + status + start + parse-error: the notification emits none.
    assert_eq!(lines.len(), 4, "bridge lines: {lines:?}");
    assert_eq!(
        lines[0]["result"]["protocolVersion"], "2024-11-05",
        "bridge must negotiate: {lines:?}"
    );
    let status_text = lines[1]["result"]["content"][0]["text"]
        .as_str()
        .expect("status text");
    let status_parsed: serde_json::Value = serde_json::from_str(status_text).expect("status JSON");
    assert_eq!(status_parsed["principal_name"], "Bridge Host");
    // The bridge negotiated 2024-11-05, so no structuredContent is forwarded.
    assert!(
        lines[1]["result"].get("structuredContent").is_none(),
        "2024 shape: {lines:?}"
    );

    let start_text = lines[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("start text");
    let started: serde_json::Value = serde_json::from_str(start_text).expect("start JSON");
    let job_id = started["job_id"]
        .as_str()
        .expect("job_id via bridge")
        .to_string();

    assert_eq!(
        lines[3]["error"]["code"], -32700,
        "parse error line: {lines:?}"
    );
    assert_eq!(lines[3]["id"], serde_json::Value::Null);

    // The same durable job is visible over direct HTTP with the credential.
    let completed = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(
        completed["status"], "completed",
        "bridge job over HTTP: {completed}"
    );
    let listed = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone())
        .list()
        .expect("job list");
    assert!(
        listed.iter().any(|j| j.job_id == job_id),
        "bridge job in shared store"
    );
}

#[test]
fn stdio_bridge_bad_credential_and_unreachable_daemon_fail_closed() {
    let fx = make_job_fixture(canned_runner());
    let _credential = redeem_job_host(&fx, "Bridge Guard Host");

    // Wrong credential: daemon 401 body is forwarded verbatim as the line.
    let input = tool_call_line(9, "sweeper_status", serde_json::json!({})) + "\n";
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: "bogus-credential",
        input: &input,
    });
    assert_eq!(lines.len(), 1, "lines: {lines:?}");
    assert_eq!(
        lines[0]["error"]["code"], -32001,
        "forwarded 401: {lines:?}"
    );

    // Unreachable daemon: deterministic internal-error line, no hang.
    let dead = BridgeConfig::new(unused_loopback_addr(), "whatever".to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(Cursor::new(input.as_bytes()), &mut out, &dead).expect("bridge run");
    let text = String::from_utf8(out).expect("utf8");
    let line: serde_json::Value = serde_json::from_str(text.trim()).expect("error line JSON");
    assert_eq!(line["error"]["code"], -32603, "unreachable daemon: {line}");
    assert_eq!(line["id"], 9);
}

/// A loopback address with nothing listening (bound then released).
fn unused_loopback_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = listener.local_addr().expect("probe addr");
    drop(listener);
    addr
}

#[test]
fn disconnect_mid_job_reconnect_same_principal_resumes_polling() {
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let fx = make_job_fixture(blocking_runner(Arc::clone(&released), Arc::clone(&entered)));
    let credential = redeem_job_host(&fx, "Reconnect Host");

    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    wait_entered(&entered);

    // Client disconnects mid-job: no held connection exists to lose; a
    // fresh connection (new request) still observes the running job.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_JOB_TOOL,
        serde_json::json!({ "job_id": job_id }),
    );
    assert_eq!(status, 200, "reconnect poll: {body}");
    assert_eq!(
        structured(&body)["status"],
        "running",
        "job survives disconnect: {body}"
    );

    release_gate(&released);
    let completed = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(
        completed["status"], "completed",
        "job completes after reconnect: {completed}"
    );

    // Report remains readable after reconnect.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 5 }),
    );
    assert_eq!(status, 200, "report after reconnect: {body}");
    assert_eq!(structured(&body)["job_id"], job_id);
}

#[test]
fn reconnect_with_different_principal_or_revoked_binding_cannot_corrupt() {
    let fx = make_job_fixture(canned_runner());
    let (pairing_id, credential) = redeem_host_like_job(&fx, "Owner Host");
    let other = redeem_job_host(&fx, "Other Host");

    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    let completed = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(completed["status"], "completed");

    // A different principal reconnecting sees the handle as unknown.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&other),
        GET_JOB_TOOL,
        serde_json::json!({ "job_id": job_id }),
    );
    assert_eq!(status, 200, "foreign get: {body}");
    assert_eq!(
        body["error"]["code"], -32004,
        "foreign principal must not read the job: {body}"
    );

    // Revoking the binding kills the credential immediately...
    commands_impl::revoke_pairing(&fx.state, pairing_id).expect("revoke owner");
    let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 401, "revoked credential must be rejected: {body}");

    // ...but the durable job record is uncorrupted in the shared store.
    let stored = fx.jobs.get(&job_id, None).expect("job still stored");
    assert_eq!(stored.status, sweeper_desktop::jobs::JobStatus::Completed);

    // Re-pairing mints a fresh binding that works for status, without
    // inheriting the revoked principal's job.
    let fresh = redeem_job_host(&fx, "Owner Host Re-Paired");
    let (status, body) = call_tool(fx.addr, Some(&fresh), &[], "sweeper_status");
    assert_eq!(status, 200, "re-paired status: {body}");
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&fresh),
        GET_JOB_TOOL,
        serde_json::json!({ "job_id": job_id }),
    );
    assert_eq!(status, 200, "re-paired get of old job: {body}");
    assert_eq!(
        body["error"]["code"], -32004,
        "new binding must not inherit old job: {body}"
    );
}

/// redeem_job_host variant that also returns the pairing id (job fixture).
fn redeem_host_like_job(fx: &JobFixture, name: &str) -> (String, String) {
    redeem_core(&fx.state, fx.addr, name)
}

#[test]
fn expired_binding_re_paired_code_flow_recovers() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Expiring Host".to_string()).expect("create");
    fx.clock.advance_secs(601);
    let (status, _) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 401, "expired code must be rejected");

    // A fresh pairing (the re-pair path after expiry) works end to end.
    let (_id, credential) = redeem_host(&fx, "Expiring Host");
    let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "re-paired status: {body}");
    assert_eq!(structured(&body)["principal_name"], "Expiring Host");
}

#[test]
fn opencode_onboarding_simulation_pairing_status_then_scan() {
    // OpenCode-style host: remote (streamable HTTP) MCP server configured
    // with the redeemed bearer credential in an Authorization header.
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "OpenCode Host");

    let (status, body) = initialize_with(fx.addr, Some(&credential), Revision::Current2025_03);
    assert_eq!(status, 200, "opencode initialize: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-03-26");

    let auth = format!("Bearer {credential}");
    let notif = serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }).to_string();
    let (status, raw) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &notif,
        headers: &[("Authorization", &auth)],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "opencode initialized notification: {raw}");

    let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "opencode first status: {body}");
    assert_eq!(structured(&body)["principal_name"], "OpenCode Host");

    let started = start_profile_scan(&fx, &credential, "developer-caches");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );
}

#[test]
fn t3_code_onboarding_simulation_stdio_bridge_status_then_scan() {
    // T3 Code-style host: local stdio MCP server = the sweeper stdio
    // bridge process shape, fed the redeemed credential via config.
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "T3 Host");

    let input = [
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t3-host", "version": "0" } }
        })
        .to_string(),
        serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }).to_string(),
        tool_call_line(2, "sweeper_status", serde_json::json!({})),
        tool_call_line(3, START_TOOL, serde_json::json!({ "profile": "full" })),
    ]
    .join("\n")
        + "\n";

    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: &credential,
        input: &input,
    });
    assert_eq!(lines.len(), 3, "t3 bridge lines: {lines:?}");
    assert_eq!(
        lines[0]["result"]["protocolVersion"], "2025-03-26",
        "t3 negotiate: {lines:?}"
    );
    assert_eq!(
        lines[1]["result"]["structuredContent"]["principal_name"], "T3 Host",
        "t3 status: {lines:?}"
    );

    let text = lines[2]["result"]["content"][0]["text"]
        .as_str()
        .expect("start text");
    let started: serde_json::Value = serde_json::from_str(text).expect("start JSON");
    let job_id = started["job_id"].as_str().expect("job_id").to_string();
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );
}

/// POST one raw JSON body to `/mcp` with an optional credential and
/// protocol-version header.
fn post_mcp_body(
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

#[test]
fn unsupported_protocol_version_header_rejected_before_dispatch() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Header Host");

    let list = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
    })
    .to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("1999-01-01"), &list);
    assert_eq!(status, 400, "unsupported header tools/list: {body}");
    assert_eq!(
        body,
        serde_json::json!({ "error": "unsupported protocol version" })
    );

    // A tools/call rejected on the header must not dispatch: no job starts.
    let call = tool_call_line(
        2,
        START_TOOL,
        serde_json::json!({ "profile": "developer-caches" }),
    );
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("1999-01-01"), &call);
    assert_eq!(status, 400, "unsupported header tools/call: {body}");
    assert!(
        fx.jobs.list().expect("job list").is_empty(),
        "rejected call must not start a job: {body}"
    );

    // Supported headers are unchanged.
    for revision in Revision::ALL {
        let (status, body) =
            post_mcp_body(fx.addr, Some(&credential), Some(revision.as_str()), &list);
        assert_eq!(
            status,
            200,
            "supported header {}: {body}",
            revision.as_str()
        );
    }
}

#[test]
fn missing_protocol_header_after_initialize_assumes_2025_03_26() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Missing Header Host");

    for negotiated in Revision::ALL {
        let (status, body) = initialize_with(fx.addr, Some(&credential), negotiated);
        assert_eq!(status, 200, "initialize: {body}");
        assert_eq!(body["result"]["protocolVersion"], negotiated.as_str());
        // Headerless subsequent request: the stateless HTTP transport has
        // no session to stick to, so the spec backwards-compatibility
        // assumption (2025-03-26) applies deterministically.
        let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
        assert_eq!(status, 200, "headerless status: {body}");
        assert_eq!(
            body["result"]["structuredContent"]["protocol_version"],
            "2025-03-26",
            "headerless after {} must assume 2025-03-26: {body}",
            negotiated.as_str()
        );
    }

    // An explicit legacy header still preserves the legacy shape.
    let (status, body) = call_tool(
        fx.addr,
        Some(&credential),
        &[("MCP-Protocol-Version", "2024-11-05")],
        "sweeper_status",
    );
    assert_eq!(status, 200, "legacy-header status: {body}");
    assert!(body["result"].get("structuredContent").is_none());
}

/// Assert the 2025-03-26 batch dispatch shape: the notification is
/// omitted and each request element is answered in order.
fn assert_batch_dispatch_entries(entries: &[serde_json::Value], body: &serde_json::Value) {
    assert_eq!(entries.len(), 2, "notification omitted: {body}");
    assert_batch_tools_entry(&entries[0], body);
    assert_batch_ping_entry(&entries[1]);
}

/// Assert the tools/list element of a dispatched 2025-03-26 batch.
fn assert_batch_tools_entry(entry: &serde_json::Value, body: &serde_json::Value) {
    assert_eq!(entry["id"], 2);
    assert!(entry["result"]["tools"].is_array(), "{body}");
}

/// Assert the ping element of a dispatched 2025-03-26 batch.
fn assert_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 3);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert an empty 2025-03-26 batch is a single -32600 error object.
fn assert_empty_batch_error(status: u16, body: &serde_json::Value) {
    assert_eq!(status, 200, "empty batch: {body}");
    assert_empty_batch_single_error(body);
}

/// Assert the single error object of an empty 2025-03-26 batch.
fn assert_empty_batch_single_error(body: &serde_json::Value) {
    assert!(body.is_object(), "empty batch is a single error: {body}");
    assert_eq!(body["id"], serde_json::Value::Null);
    assert_eq!(body["error"]["code"], -32600);
}

/// Assert a mixed 2025-03-26 batch answers per element: the valid ping
/// succeeds and the invalid member is a -32600 error with a null id.
fn assert_mixed_batch_entries(entries: &[serde_json::Value], body: &serde_json::Value) {
    assert_eq!(entries.len(), 2, "per-element errors: {body}");
    assert_mixed_batch_ping_entry(&entries[0]);
    assert_mixed_batch_invalid_entry(&entries[1]);
}

/// Assert the valid ping element of a mixed 2025-03-26 batch.
fn assert_mixed_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 1);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert the invalid member element of a mixed 2025-03-26 batch.
fn assert_mixed_batch_invalid_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], serde_json::Value::Null);
    assert_eq!(entry["error"]["code"], -32600);
}

#[test]
fn batch_at_2025_03_26_dispatches_each_element_and_omits_notifications() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Batch Host");

    let batch = serde_json::json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} },
        { "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} },
        { "jsonrpc": "2.0", "id": 3, "method": "ping" },
    ])
    .to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("2025-03-26"), &batch);
    assert_eq!(status, 200, "batch: {body}");
    let entries = body.as_array().expect("batch response array");
    assert_batch_dispatch_entries(entries, &body);

    // A batch of only notifications is accepted with an empty 202.
    let only_notif = serde_json::json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} }
    ])
    .to_string();
    let auth = format!("Bearer {credential}");
    let (status, raw) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &only_notif,
        headers: &[
            ("Authorization", &auth),
            ("MCP-Protocol-Version", "2025-03-26"),
        ],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "all-notification batch must be 202: {raw}");
    assert_eq!(raw, "", "all-notification batch must have no body");

    // Unauthenticated batches fail once, before any element dispatch.
    let (status, body) = post_mcp_body(fx.addr, None, Some("2025-03-26"), &batch);
    assert_eq!(status, 401, "unauthenticated batch: {body}");
    assert_eq!(
        body,
        serde_json::json!({ "error": "authentication required" })
    );
}

#[test]
fn batch_at_2025_03_26_empty_and_invalid_members_are_errors() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Batch Error Host");

    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("2025-03-26"), "[]");
    assert_empty_batch_error(status, &body);

    let mixed = serde_json::json!([
        { "jsonrpc": "2.0", "id": 1, "method": "ping" },
        42,
    ])
    .to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("2025-03-26"), &mixed);
    assert_eq!(status, 200, "mixed batch: {body}");
    let entries = body.as_array().expect("batch response array");
    assert_mixed_batch_entries(entries, &body);
}

#[test]
fn batch_at_2025_03_26_invalid_envelopes_are_errors_without_dispatch() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Batch Envelope Host");

    let batch = serde_json::json!([
        { "jsonrpc": "1.0", "id": 7, "method": "tools/call",
          "params": { "name": "sweeper_start_profile_scan", "arguments": { "profile": "developer-caches" } } },
        {},
        { "jsonrpc": "2.0", "id": 1.5, "method": "ping" },
        { "jsonrpc": "1.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": 3, "method": "ping" },
    ])
    .to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("2025-03-26"), &batch);
    assert_eq!(status, 200, "envelope batch: {body}");
    let entries = body.as_array().expect("batch response array");
    assert_eq!(entries.len(), 5, "valid notification omitted only: {body}");
    for entry in &entries[..4] {
        assert_eq!(entry["error"]["code"], -32600, "invalid envelope: {entry}");
    }
    assert_eq!(entries[0]["id"], 7, "validly extractable id echoed: {body}");
    for entry in &entries[1..4] {
        assert_eq!(
            entry["id"],
            serde_json::Value::Null,
            "unextractable id: {body}"
        );
    }
    assert_eq!(entries[4]["id"], 3);
    assert_eq!(entries[4]["result"], serde_json::json!({}));
}

#[test]
fn batch_outside_2025_03_26_keeps_single_request_behavior() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Batch Legacy Host");

    // Batching was removed after 2025-03-26: a latest-revision array keeps
    // the pre-existing single-message handling (one method-not-found).
    let batch = serde_json::json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]).to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("2025-11-25"), &batch);
    assert_eq!(status, 200, "latest batch: {body}");
    assert!(
        body.is_object(),
        "single-message shape outside batches: {body}"
    );
    assert_eq!(body["error"]["code"], -32601);
}

#[test]
fn stdio_bridge_notification_never_writes_a_response_line() {
    let fx = make_job_fixture(canned_runner());
    let _credential = redeem_job_host(&fx, "Bridge Notification Host");
    let notification = serde_json::json!({
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
    })
    .to_string();

    // Bad credential: the daemon's bare error object must not reach stdout.
    let input = format!("{notification}\n");
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: "bogus-credential",
        input: &input,
    });
    assert!(lines.is_empty(), "bad-credential notification: {lines:?}");

    // Unreachable daemon: the synthesized error must not reach stdout.
    let dead = BridgeConfig::new(unused_loopback_addr(), "whatever".to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(Cursor::new(input.as_bytes()), &mut out, &dead).expect("bridge run");
    assert!(
        out.is_empty(),
        "unreachable notification leaked to stdout: {}",
        String::from_utf8_lossy(&out)
    );

    // A request after the notification is still answered.
    let with_request = format!(
        "{notification}\n{}\n",
        tool_call_line(9, "sweeper_status", serde_json::json!({}))
    );
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: "bogus-credential",
        input: &with_request,
    });
    assert_eq!(lines.len(), 1, "only the request is answered: {lines:?}");
    assert_eq!(lines[0]["id"], 9);
    assert_eq!(lines[0]["error"]["code"], -32001);
}

/// Assert a bogus-credential bridge batch failure becomes one -32001
/// MCP error per request id; the notification gets none.
fn assert_bridge_batch_auth_error_entries(
    entries: &[serde_json::Value],
    lines: &[serde_json::Value],
) {
    assert_eq!(entries.len(), 2, "only request ids answered: {lines:?}");
    assert_bridge_batch_auth_first_error(&entries[0], entries);
    assert_bridge_batch_auth_second_error(&entries[1], entries);
}

/// Assert the first per-id -32001 error of a converted bridge batch.
fn assert_bridge_batch_auth_first_error(entry: &serde_json::Value, entries: &[serde_json::Value]) {
    assert_eq!(entry["jsonrpc"], "2.0");
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["error"]["code"], -32001, "{entries:?}");
}

/// Assert the second per-id -32001 error of a converted bridge batch.
fn assert_bridge_batch_auth_second_error(entry: &serde_json::Value, entries: &[serde_json::Value]) {
    assert_eq!(entry["id"], "req-3");
    assert_eq!(entry["error"]["code"], -32001, "{entries:?}");
}

/// Assert an unreachable-daemon bridge batch failure becomes one -32603
/// MCP error per request id.
fn assert_bridge_batch_unreachable_entries(
    entries: &[serde_json::Value],
    converted: &serde_json::Value,
) {
    assert_eq!(entries.len(), 2, "unreachable batch: {converted}");
    assert_bridge_batch_unreachable_first_error(&entries[0], converted);
    assert_bridge_batch_unreachable_second_error(&entries[1], converted);
}

/// Assert the first per-id -32603 error of an unreachable bridge batch.
fn assert_bridge_batch_unreachable_first_error(
    entry: &serde_json::Value,
    converted: &serde_json::Value,
) {
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["error"]["code"], -32603, "{converted}");
}

/// Assert the second per-id -32603 error of an unreachable bridge batch.
fn assert_bridge_batch_unreachable_second_error(
    entry: &serde_json::Value,
    converted: &serde_json::Value,
) {
    assert_eq!(entry["id"], "req-3");
    assert_eq!(entry["error"]["code"], -32603, "{converted}");
}

/// Assert a successful bridge batch answers each request element in
/// order and omits the notification.
fn assert_successful_bridge_batch_entries(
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
fn assert_successful_bridge_batch_ping_entry(entry: &serde_json::Value) {
    assert_eq!(entry["id"], 2);
    assert_eq!(entry["result"], serde_json::json!({}));
}

/// Assert the tools/list element of a successful bridge batch.
fn assert_successful_bridge_batch_tools_entry(
    entry: &serde_json::Value,
    lines: &[serde_json::Value],
) {
    assert_eq!(entry["id"], 3);
    assert!(entry["result"]["tools"].is_array(), "{lines:?}");
}

#[test]
fn stdio_bridge_batch_transport_failure_becomes_per_id_mcp_errors() {
    let fx = make_job_fixture(canned_runner());
    let _credential = redeem_job_host(&fx, "Bridge Batch Failure Host");

    let batch = serde_json::json!([
        { "jsonrpc": "2.0", "id": 2, "method": "tools/list" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": "req-3", "method": "ping" },
    ])
    .to_string();

    // Revoked/bogus credential: the daemon's bare 401 object must become
    // one valid MCP error per request id; the notification gets none.
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: "bogus-credential",
        input: &format!("{batch}\n"),
    });
    assert_eq!(lines.len(), 1, "converted batch is one line: {lines:?}");
    let entries = lines[0].as_array().expect("batch error array");
    assert_bridge_batch_auth_error_entries(entries, &lines);

    // Unreachable daemon: same per-id conversion, internal-error code.
    let dead = BridgeConfig::new(unused_loopback_addr(), "whatever".to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(
        Cursor::new(format!("{batch}\n").as_bytes()),
        &mut out,
        &dead,
    )
    .expect("bridge run");
    let text = String::from_utf8(out).expect("utf8");
    let converted: serde_json::Value = serde_json::from_str(text.trim()).expect("one JSON line");
    let entries = converted.as_array().expect("batch error array");
    assert_bridge_batch_unreachable_entries(entries, &converted);
}

#[test]
fn stdio_bridge_successful_batch_response_passes_through_unchanged() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Bridge Batch Success Host");

    let initialize = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "bridge-batch", "version": "0" } }
    })
    .to_string();
    let batch = serde_json::json!([
        { "jsonrpc": "2.0", "id": 2, "method": "ping" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": 3, "method": "tools/list" },
    ])
    .to_string();
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: &credential,
        input: &format!("{initialize}\n{batch}\n"),
    });
    assert_eq!(lines.len(), 2, "bridge lines: {lines:?}");
    let entries = lines[1].as_array().expect("successful batch array");
    assert_successful_bridge_batch_entries(entries, &lines);
}

/// Assert an invalid present batch id becomes `null` in synthesized
/// transport-failure errors, valid string/integer ids are preserved,
/// and the id-less notification member is omitted.
fn assert_bridge_batch_invalid_id_entries(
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

#[test]
fn stdio_bridge_batch_invalid_id_becomes_null_on_transport_failure() {
    let fx = make_job_fixture(canned_runner());
    let batch = serde_json::json!([
        { "jsonrpc": "2.0", "id": {}, "method": "ping" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": "req-3", "method": "ping" },
        { "jsonrpc": "2.0", "id": 2, "method": "ping" },
    ])
    .to_string();

    // Bare-HTTP-401 path: bogus credential against the live daemon.
    let lines = run_bridge(BridgeRun {
        addr: fx.addr,
        credential: "bogus-credential",
        input: &format!("{batch}\n"),
    });
    assert_eq!(lines.len(), 1, "converted batch is one line: {lines:?}");
    let entries = lines[0].as_array().expect("batch error array");
    assert_bridge_batch_invalid_id_entries(entries, -32001, &lines[0]);

    // Unreachable-daemon path: same conversion, internal-error code.
    let dead = BridgeConfig::new(unused_loopback_addr(), "whatever".to_string());
    let mut out: Vec<u8> = Vec::new();
    run_stdio_bridge(
        Cursor::new(format!("{batch}\n").as_bytes()),
        &mut out,
        &dead,
    )
    .expect("bridge run");
    let text = String::from_utf8(out).expect("utf8");
    let converted: serde_json::Value = serde_json::from_str(text.trim()).expect("one JSON line");
    let entries = converted.as_array().expect("batch error array");
    assert_bridge_batch_invalid_id_entries(entries, -32603, &converted);
}
