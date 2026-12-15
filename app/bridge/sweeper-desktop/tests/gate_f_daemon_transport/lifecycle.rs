//! Disconnect/reconnect integrity, binding expiry/re-pairing, and
//! simulated OpenCode / T3 Code onboarding flows. Split from
//! `gate_f_daemon_transport.rs` (#200 round 7); shared helpers
//! live in `super::support`.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use super::common::*;
use super::support::*;
use sweeper_desktop::commands_impl;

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
