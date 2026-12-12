//! Per-request authentication on every MCP route class and the
//! loopback `Origin` policy. Split from `gate_f_daemon_transport.rs`
//! (#200 round 7); shared helpers live in `super::support`.

use super::common::*;
use super::support::*;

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
