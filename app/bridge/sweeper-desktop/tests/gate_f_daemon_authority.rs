//! Gate F daemon authority and handshake (#192): `Host` / `Origin`
//! gating on both endpoints and the MCP `initialize` handshake, driven
//! over raw loopback HTTP. Extracted from `gate_f_daemon_pairing.rs` by
//! theme; fixtures are shared through `common::daemon_pairing`.

mod common;

use common::*;

#[test]
fn initialize_handshake_echoes_supported_protocol_version() {
    let fx = make_fixture();
    let (status, body) = call_initialize(fx.addr, "2025-11-25");
    assert_eq!(status, 200, "initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");

    // Unsupported-version behaviour is pinned: the tracer negotiates by
    // answering with its single supported revision, never echoing back an
    // unsupported request and never failing the handshake with an error.
    let (status, body) = call_initialize(fx.addr, "1999-01-01");
    assert_eq!(status, 200, "unsupported initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(body["result"]["serverInfo"]["name"], "sweeper-daemon");
}

#[test]
fn initialized_notification_returns_202_with_empty_body() {
    let fx = make_fixture();
    let body = serde_json::json!({
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
    })
    .to_string();
    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "initialized notification must be accepted");
    assert_eq!(raw_body, "", "initialized notification must have no body");
}

#[test]
fn origin_table_drive_on_both_endpoints() {
    let fx = make_fixture();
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
        // /mcp: a valid loopback Origin proceeds (unauthenticated initialize).
        let (status, _) = http_post(fx.addr, "/mcp", &init_body, &[("Origin", origin)]);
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
        let (status, _) = http_post(fx.addr, "/mcp", &init_body, &[("Origin", origin)]);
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
            headers: &[],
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
