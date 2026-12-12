//! Gate F daemon authority and handshake (#192): `Host` / `Origin`
//! gating on both endpoints and the MCP `initialize` handshake, driven
//! over raw loopback HTTP. Extracted from `gate_f_daemon_pairing.rs` by
//! theme; fixtures are shared through `common::daemon_pairing`.

mod common;

use common::*;
use sweeper_desktop::commands_impl;

/// Redeem one host credential (initialize is authenticated since #200).
fn redeem_authority_host(fx: &Fixture) -> String {
    let created =
        commands_impl::create_pairing(&fx.state, "Authority Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string()
}

#[test]
fn initialize_handshake_echoes_supported_protocol_version() {
    let fx = make_fixture();
    let credential = redeem_authority_host(&fx);
    let (status, body) = call_initialize(fx.addr, "2025-11-25", Some(&credential));
    assert_eq!(status, 200, "initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");

    // Unsupported-version behaviour is pinned: the daemon negotiates by
    // answering with the latest supported revision, never echoing back an
    // unsupported request and never failing the handshake with an error.
    // Supported older revisions echo the requested revision (#200).
    for revision in ["2024-11-05", "2025-03-26"] {
        let (status, body) = call_initialize(fx.addr, revision, Some(&credential));
        assert_eq!(status, 200, "initialize {revision} body: {body}");
        assert_eq!(body["result"]["protocolVersion"], revision);
    }
    let (status, body) = call_initialize(fx.addr, "1999-01-01", Some(&credential));
    assert_eq!(status, 200, "unsupported initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(body["result"]["serverInfo"]["name"], "sweeper-daemon");
}

#[test]
fn initialized_notification_returns_202_with_empty_body() {
    let fx = make_fixture();
    let credential = redeem_authority_host(&fx);
    let auth = format!("Bearer {credential}");
    let body = serde_json::json!({
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
    })
    .to_string();
    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[("Authorization", &auth)],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "initialized notification must be accepted");
    assert_eq!(raw_body, "", "initialized notification must have no body");
}

#[test]
fn initialized_with_id_is_method_not_found_and_id_less_is_202() {
    let fx = make_fixture();
    let credential = redeem_authority_host(&fx);
    let auth = format!("Bearer {credential}");

    // Id-bearing `notifications/initialized` is a request, not a
    // notification: it falls through to JSON-RPC method-not-found
    // (-32601) echoing the request id.
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 5, "method": "notifications/initialized", "params": {}
    })
    .to_string();
    let (status, parsed) = http_post(fx.addr, "/mcp", &body, &[("Authorization", &auth)]);
    assert_eq!(
        status, 200,
        "id-bearing initialized must be a JSON-RPC response: {parsed}"
    );
    assert_eq!(
        parsed["id"], 5,
        "method-not-found must echo the request id: {parsed}"
    );
    assert_eq!(
        parsed["error"]["code"], -32601,
        "id-bearing initialized must be method-not-found: {parsed}"
    );
    assert_eq!(parsed["error"]["message"], "method not found");

    // Id-less `notifications/initialized` stays an accepted notification:
    // HTTP 202 with an empty body.
    let body = serde_json::json!({
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
    })
    .to_string();
    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[("Authorization", &auth)],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "id-less initialized must stay 202");
    assert_eq!(raw_body, "", "id-less initialized must have no body");
}

#[test]
fn origin_table_drive_on_both_endpoints() {
    let fx = make_fixture();
    let credential = redeem_authority_host(&fx);
    let auth = format!("Bearer {credential}");
    let allowed = [
        "http://localhost:43117",
        "http://127.0.0.1:43117",
        "http://[::1]:43117",
        "http://127.0.0.2:43117",
    ];
    let rejected = [
        "https://localhost.evil.example",
        "https://127.0.0.1.evil.example",
        "https://127.0.0.1.evil.example:443",
        "http://a127.0.0.1",
        "http://user@localhost:43117",
        "http://localhost@evil.example",
        "http://[localhost]:43117",
        "http://localhost.:43117",
        "http://evil.example",
        "http://::1",
    ];
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    for origin in allowed {
        // /mcp: a valid loopback Origin proceeds (authenticated initialize).
        let (status, _) = http_post(
            fx.addr,
            "/mcp",
            &init_body,
            &[("Authorization", &auth), ("Origin", origin)],
        );
        assert_eq!(status, 200, "allowed Origin must proceed on /mcp: {origin}");
        // /pairings/redeem: proceeds past the gate (401 for a garbage code,
        // which is distinct from a 403 gate rejection).
        let body = serde_json::json!({ "code": "garbage-code" }).to_string();
        let (status, _) = http_post(fx.addr, "/pairings/redeem", &body, &[("Origin", origin)]);
        assert_eq!(
            status, 401,
            "allowed Origin must proceed on redeem: {origin}"
        );
    }
    for origin in rejected {
        let (status, _) = http_post(
            fx.addr,
            "/mcp",
            &init_body,
            &[("Authorization", &auth), ("Origin", origin)],
        );
        assert_eq!(
            status, 403,
            "foreign Origin must be rejected on /mcp: {origin}"
        );
        let body = serde_json::json!({ "code": "garbage-code" }).to_string();
        let (status, _) = http_post(fx.addr, "/pairings/redeem", &body, &[("Origin", origin)]);
        assert_eq!(
            status, 403,
            "foreign Origin must be rejected on redeem: {origin}"
        );
    }
}

#[test]
fn host_header_must_be_present_and_loopback() {
    let fx = make_fixture();
    let credential = redeem_authority_host(&fx);
    let auth = format!("Bearer {credential}");
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    for (host, expected, label) in [
        (None, 403u16, "missing Host"),
        (Some("evil.example"), 403, "foreign Host"),
        (Some("localhost.evil.example"), 403, "suffix Host"),
        (Some("a127.0.0.1"), 403, "prefixed Host"),
        (Some("user@localhost:43117"), 403, "userinfo Host"),
        (Some("[localhost]:43117"), 403, "bracketed localhost Host"),
        (Some("localhost:43117"), 200, "localhost Host"),
        (Some("127.0.0.1:43117"), 200, "ipv4 Host"),
        (Some("[::1]:43117"), 200, "ipv6 Host"),
        (Some("127.0.0.2:43117"), 200, "127/8 Host"),
    ] {
        let (status, _) = http_post_with_host(HttpPostParams {
            addr: fx.addr,
            path: "/mcp",
            body: &init_body,
            headers: &[("Authorization", &auth)],
            host,
        });
        assert_eq!(status, expected, "{label} must yield {expected}");
    }
    // The requirement applies to the redeem endpoint too.
    let body = serde_json::json!({ "code": "garbage" }).to_string();
    let (status, _) = http_post_with_host(HttpPostParams {
        addr: fx.addr,
        path: "/pairings/redeem",
        body: &body,
        headers: &[],
        host: None,
    });
    assert_eq!(status, 403, "missing Host must be rejected on redeem");
}
