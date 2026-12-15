//! 2025-03-26 JSON-RPC batch dispatch (and single-request behaviour
//! outside that revision). Split from `gate_f_daemon_transport.rs`
//! (#200 round 7); shared helpers live in `super::support`.

use super::common::*;
use super::support::*;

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
