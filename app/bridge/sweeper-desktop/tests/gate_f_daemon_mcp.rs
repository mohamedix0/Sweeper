//! Gate F daemon MCP surface (#192): the single-tool discovery surface,
//! unknown/dangerous tool rejection, and JSON-RPC envelope behaviour
//! (405, parse errors, notifications) over loopback HTTP. Extracted from
//! `gate_f_daemon_pairing.rs` by theme; fixtures are shared through
//! `common::daemon_pairing`.

mod common;

use common::*;
use sweeper_desktop::commands_impl;

/// Whether `needle` occurs in `text` without an immediately preceding
/// negation word, so a description that says a tool "never deletes"
/// does not trip the dangerous-capability scan.
fn contains_unnegated(text: &str, needle: &str) -> bool {
    let hay = text.to_lowercase();
    let mut start = 0;
    while let Some(relative) = hay[start..].find(needle) {
        let index = start + relative;
        let prefix = hay[..index].trim_end();
        let previous_word = prefix
            .rsplit(|c: char| !c.is_ascii_alphabetic())
            .next()
            .unwrap_or("");
        if !matches!(previous_word, "no" | "never" | "not" | "cannot") {
            return true;
        }
        start = index + needle.len();
    }
    false
}

/// One `tools/list` call (status asserted under `label`); returns the body.
fn fetch_tools_list(
    addr: std::net::SocketAddr,
    credential: Option<&str>,
    label: &str,
) -> serde_json::Value {
    let (status, body) = call_mcp_method(
        addr,
        McpRequestParams {
            credential,
            extra_headers: &[],
            id: 12,
            method: "tools/list",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(status, 200, "{label} body: {body}");
    body
}

/// Assert the exact advertised tool names; returns them for the scan below.
fn assert_listed_tool_names<'a>(
    tools: &'a [serde_json::Value],
    body: &serde_json::Value,
) -> Vec<&'a str> {
    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(
        names,
        [
            "sweeper_status",
            "sweeper_start_profile_scan",
            "sweeper_get_scan_job",
            "sweeper_get_scan_report",
            "sweeper_cancel_scan_job",
            "sweeper_submit_decisions",
            "sweeper_execute_plan",
            "sweeper_get_effective_permissions",
            "sweeper_update_agent_roots",
            "sweeper_get_schedule",
        ],
        "exactly the status, scan-job, #194 decision, and #199 agent-settings tools may be listed: {body}"
    );
    names
}

/// No raw clean/delete capability is advertised: the #194 decision and
/// execution tools are the only removal-shaped surface, and they execute
/// only previously approved, revalidated plan items — never a free-form
/// path deletion. The scan covers DESCRIPTIONS as well as names, with
/// negation-aware matching so honest wording cannot false-trip.
fn assert_no_dangerous_capability_advertised(tools: &[serde_json::Value], names: &[&str]) {
    let descriptions: Vec<&str> = tools
        .iter()
        .map(|tool| {
            let description = tool["description"]
                .as_str()
                .expect("tool description present for the scan");
            assert!(
                !description.trim().is_empty(),
                "description must be scannable: {tool}"
            );
            description
        })
        .collect();
    for dangerous in ["clean", "delete"] {
        assert!(
            !names.iter().any(|name| name.contains(dangerous)),
            "tools/list must not advertise a {dangerous} capability: {names:?}"
        );
        for (name, description) in names.iter().zip(&descriptions) {
            let advertised = format!("{name} {description}");
            assert!(
                !contains_unnegated(&advertised, dangerous),
                "tools/list must not advertise a {dangerous} capability in {name}: {description}"
            );
        }
    }
}

/// Redeem a fresh host credential for the authenticated listing check.
fn redeem_list_host(fx: &Fixture) -> String {
    let created =
        commands_impl::create_pairing(&fx.state, "List Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string()
}

#[test]
fn tools_list_returns_status_scan_job_and_decision_tools() {
    let fx = make_fixture();

    // Unauthenticated discovery is rejected (#200: every MCP request is
    // authenticated, tools/list included).
    let (status, body) = call_mcp_method(
        fx.addr,
        McpRequestParams {
            credential: None,
            extra_headers: &[],
            id: 12,
            method: "tools/list",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(
        status, 401,
        "unauthenticated tools/list must be 401: {body}"
    );
    assert_eq!(
        body["error"]["code"], -32001,
        "unauthenticated tools/list: {body}"
    );

    // Authenticated discovery exposes exactly the status + #193 job tools
    // plus the #194 decision/execution/permissions tools and the #199
    // agent-settings tools (no trust write).
    let credential = redeem_list_host(&fx);
    let body = fetch_tools_list(fx.addr, Some(&credential), "authenticated tools/list");
    let tools = body["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 10, "exactly ten tools may be listed: {body}");
    let names = assert_listed_tool_names(tools, &body);
    assert_no_dangerous_capability_advertised(tools, &names);
}

#[test]
fn dangerous_and_unknown_tool_names_are_rejected_pre_and_post_auth() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Target Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();

    let dangerous = [
        "sweeper_clean",
        "clean",
        "delete",
        "execute_clean",
        "sweeper_delete",
        "scan",
        "unknown_tool",
    ];
    for tool in dangerous {
        // Pre-auth (#200): authentication gates every request before
        // dispatch, so an unauthenticated call never reaches the
        // unknown-tool check.
        let (status, body) = call_tool(fx.addr, None, &[], tool);
        assert_eq!(status, 401, "pre-auth {tool} body: {body}");
        assert_eq!(
            body["error"]["code"], -32001,
            "pre-auth {tool} must be an authentication error: {body}"
        );
        assert_eq!(body["error"]["message"], "authentication required");

        // Post-auth: a valid credential does not widen the tool surface.
        let (status, body) = call_tool(fx.addr, Some(&credential), &[], tool);
        assert_eq!(status, 200, "post-auth {tool} body: {body}");
        assert_eq!(
            body["error"]["code"], -32602,
            "post-auth {tool} must be an unknown-tool error: {body}"
        );
        assert_eq!(body["error"]["message"], "unknown tool");
    }

    // The one real tool still requires authentication.
    let (status, _) = call_tool(fx.addr, None, &[], "sweeper_status");
    assert_eq!(status, 401, "sweeper_status without credential must be 401");
}

#[test]
fn get_on_mcp_returns_405_with_allow_post() {
    let fx = make_fixture();
    let credential = redeem_list_host(&fx);

    // Unauthenticated GET /mcp is rejected before the method decision.
    let request = "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 401"),
        "unauthenticated GET /mcp must be 401: {raw}"
    );

    let request = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {credential}\r\nConnection: close\r\n\r\n"
    );
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "authenticated GET /mcp must be 405 (no SSE stream offered): {raw}"
    );
    assert!(
        raw.contains("\r\nAllow: POST\r\n"),
        "405 for /mcp must advertise Allow: POST: {raw}"
    );

    // Unknown endpoints keep their 404, and POST dispatch is preserved.
    let request = "GET /no-such-endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                   Connection: close\r\n\r\n";
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 404"),
        "GET on an unknown endpoint must stay 404: {raw}"
    );
    let (status, body) = call_initialize(fx.addr, "2025-11-25", Some(&credential));
    assert_eq!(status, 200, "POST /mcp must still dispatch: {body}");
}

#[test]
fn malformed_json_on_mcp_returns_parse_error_not_method_not_found() {
    let fx = make_fixture();

    for bogus in ["{", "not json", ""] {
        let (status, body) = http_post(fx.addr, "/mcp", bogus, &[]);
        assert_eq!(status, 200, "parse error is a JSON-RPC response: {body}");
        assert_eq!(
            body["error"]["code"], -32700,
            "malformed JSON {bogus:?} must be a parse error, not masked: {body}"
        );
        assert_eq!(body["id"], serde_json::Value::Null);
        // `body["id"]` is also `Null` when the member is absent entirely;
        // require the explicit `id` member so a parse-error reply that
        // omits it (violating JSON-RPC's id-null rule) fails here.
        assert_eq!(body.get("id"), Some(&serde_json::Value::Null));
    }

    // Valid JSON without a credential is authenticated first (#200).
    let credential = redeem_list_host(&fx);
    let (status, body) = call_mcp_method(
        fx.addr,
        McpRequestParams {
            credential: None,
            extra_headers: &[],
            id: 12,
            method: "no/such-method",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(status, 401, "unauthenticated unknown method body: {body}");
    assert_eq!(
        body["error"]["code"], -32001,
        "unauthenticated unknown method: {body}"
    );

    // Valid JSON on the existing routing path still reaches method dispatch.
    let (status, body) = call_mcp_method(
        fx.addr,
        McpRequestParams {
            credential: Some(&credential),
            extra_headers: &[],
            id: 12,
            method: "no/such-method",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(status, 200, "unknown method body: {body}");
    assert_eq!(
        body["error"]["code"], -32601,
        "valid JSON with an unknown method must stay method-not-found: {body}"
    );
    assert_eq!(body["id"], 12);
}

#[test]
fn notifications_without_id_return_202_empty() {
    let fx = make_fixture();
    let credential = redeem_list_host(&fx);
    let auth = format!("Bearer {credential}");

    // A cancelled notification carries no id: unauthenticated it is
    // rejected (#200); authenticated it must be accepted with an empty
    // 202, never answered with a JSON-RPC error body.
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": "req-1" }
    })
    .to_string();
    let (status, parsed) = http_post(fx.addr, "/mcp", &body, &[]);
    assert_eq!(
        status, 401,
        "unauthenticated notification must be 401: {parsed}"
    );
    assert_eq!(
        parsed,
        serde_json::json!({ "error": "authentication required" })
    );

    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[("Authorization", &auth)],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "cancelled notification must be accepted");
    assert_eq!(raw_body, "", "cancelled notification must have no body");

    // Ordinary requests keep their JSON-RPC responses: unknown methods
    // with an id still get method-not-found carrying that id.
    let (status, body) = call_mcp_method(
        fx.addr,
        McpRequestParams {
            credential: Some(&credential),
            extra_headers: &[],
            id: 12,
            method: "no/such-method",
            params: serde_json::json!({}),
        },
    );
    assert_eq!(status, 200, "unknown request body: {body}");
    assert_eq!(body["error"]["code"], -32601);
    assert_eq!(body["id"], 12);
}
