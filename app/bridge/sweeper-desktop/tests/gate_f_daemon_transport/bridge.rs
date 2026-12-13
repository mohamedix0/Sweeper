//! The stdio bridge over the shared daemon store: round trip,
//! fail-closed transport failures, notifications, and batches.
//! Split from `gate_f_daemon_transport.rs` (#200 round 7);
//! shared helpers live in `super::support`.

use std::io::Cursor;

use super::common::*;
use super::support::*;
use sweeper_desktop::daemon::{run_stdio_bridge, BridgeConfig};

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
