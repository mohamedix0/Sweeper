//! Gate F daemon transport compatibility and host onboarding (#200):
//! per-request authentication on every MCP route class, loopback
//! `Origin` policy, both supported MCP protocol revisions (plus the
//! current one), the stdio bridge over the shared daemon store,
//! disconnect/reconnect integrity, and simulated OpenCode / T3 Code
//! onboarding flows (pairing -> initialize -> status -> scan) against
//! temp stores only.

mod common;

#[path = "gate_f_daemon_transport/support.rs"]
mod support;

use std::io::Cursor;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use common::*;
use support::*;
use sweeper_desktop::commands_impl;
use sweeper_desktop::daemon::{run_stdio_bridge, BridgeConfig};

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
