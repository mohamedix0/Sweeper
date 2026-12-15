//! Job-fixture daemon-call helpers (#193): pairing redemption, tool-call
//! act helpers, terminal polling, started/completed/GUI-list assertions,
//! and stored-scope rewriting shared by the job suites.

use std::time::{Duration, Instant};

use super::daemon_pairing::*;
use super::jobfix_paths::*;
use sweeper_desktop::commands_impl;
pub fn redeem_paired_host(fx: &JobFixture) -> String {
    let created =
        commands_impl::create_pairing(&fx.state, "Jobs Host".to_string()).expect("create pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string()
}

pub fn structured(body: &serde_json::Value) -> serde_json::Value {
    body["result"]["structuredContent"].clone()
}

/// Poll the job tool until a terminal status (the client-disconnect shape:
/// each poll is a fresh tool call with no held connection).
pub fn poll_until_terminal(
    addr: std::net::SocketAddr,
    credential: &str,
    job_id: &str,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, body) = call_tool_args(
            addr,
            Some(credential),
            GET_JOB_TOOL,
            serde_json::json!({ "job_id": job_id }),
        );
        assert_eq!(status, 200, "get job body: {body}");
        let job = structured(&body);
        let state = job["status"].as_str().expect("job status");
        if matches!(state, "completed" | "cancelled" | "failed" | "interrupted") {
            return job;
        }
        assert!(
            Instant::now() < deadline,
            "job did not reach a terminal state in time; last status {state}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Act helper: start a profile scan and return the structured job payload.
pub fn start_profile_scan(fx: &JobFixture, credential: &str, profile: &str) -> serde_json::Value {
    let (status, body) = call_tool_args(
        fx.addr,
        Some(credential),
        START_TOOL,
        serde_json::json!({ "profile": profile }),
    );
    assert_eq!(status, 200, "start body: {body}");
    structured(&body)
}

/// Assert the durable handle is high-entropy; returns it for later calls.
pub fn assert_started_full_handle(started: &serde_json::Value) -> String {
    let job_id = started["job_id"].as_str().expect("job_id").to_string();
    assert!(
        !job_id.is_empty() && job_id.len() >= 32,
        "durable handle must be high-entropy: {job_id}"
    );
    job_id
}

/// Assert the started Full job carries the anchor-in-plan flag and labels.
pub fn assert_started_full_profile(started: &serde_json::Value) {
    assert_eq!(started["profile"], "full");
    assert_eq!(
        started["includes_c_scan"], true,
        "Full includes the system-drive anchor in its plan: {started}"
    );
    assert!(
        started["scope_labels"]
            .as_array()
            .expect("scope labels")
            .iter()
            .any(|label| label == "C:"),
        "Full scope labels must name C:: {started}"
    );
}

/// Assert terminal status and target counts of the completed job.
pub fn assert_completed_job_progress(job: &serde_json::Value) {
    assert_eq!(job["status"], "completed", "terminal job: {job}");
    assert_eq!(job["completed_targets"], 2);
    assert_eq!(job["total_targets"], 2);
}

/// Assert the completed job reports the canned scan's item count.
pub fn assert_completed_job_scanned_items(job: &serde_json::Value) {
    assert_eq!(job["scanned_items"], "60");
}

pub fn set_stored_scopes(fx: &JobFixture, scopes: &[&str]) {
    let text = std::fs::read_to_string(&fx.state_path).expect("state readable");
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("state parses");
    value["pairings"][0]["scopes"] = serde_json::json!(scopes);
    std::fs::write(
        &fx.state_path,
        serde_json::to_string_pretty(&value).expect("serialize"),
    )
    .expect("state writable");
}

/// Assert the GUI list's identity fields for the one listed job.
pub fn assert_gui_listed_identity(listed: &[sweeper_contract::ScanJobDto], job_id: &str) {
    assert_eq!(listed.len(), 1, "one job listed: {listed:?}");
    assert_eq!(listed[0].job_id, job_id);
    assert_eq!(listed[0].principal_name, "Jobs Host");
}

/// Assert the GUI list's profile fields for the one listed job.
pub fn assert_gui_listed_profile(listed: &[sweeper_contract::ScanJobDto]) {
    assert_eq!(listed[0].profile, "full");
    assert!(listed[0].includes_c_scan);
    assert_eq!(
        listed[0].status,
        sweeper_contract::ScanJobStatusDto::Running
    );
}
