//! Gate F profile scan jobs (#193): a paired host starts an authorized
//! cleanup profile by name, the scan runs as a durable background job, and
//! the report is paginated + minimized (no full local paths). The scan
//! runner is injected by the fixture, so no real path is ever scanned.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use sweeper_core::scanner::{ScanItem, ScanProgress, ScanReport, TargetScanResult};
use sweeper_core::{Risk, Tier};
use sweeper_desktop::commands_impl;

const START_TOOL: &str = "sweeper_start_profile_scan";
const GET_JOB_TOOL: &str = "sweeper_get_scan_job";
const GET_REPORT_TOOL: &str = "sweeper_get_scan_report";
const CANCEL_JOB_TOOL: &str = "sweeper_cancel_scan_job";

fn canned_report() -> ScanReport {
    // Synthetic sandbox-shaped paths only; they must never cross the MCP
    // boundary (the leak assertion below checks the temp root string).
    let mk_item = |id: &str, target_id: &str, size: u64, eligible: bool| ScanItem {
        id: id.to_string(),
        target_id: target_id.to_string(),
        path: format!(r"C:\SandboxFixture\{id}.tmp"),
        file_identity: None,
        size,
        mtime_unix_secs: 1_700_000_000,
        age_eligible: eligible,
    };
    ScanReport {
        started_unix_secs: 1_800_000_000,
        min_age_hours: 24,
        targets: vec![
            TargetScanResult {
                target_id: "user-temp".to_string(),
                target_name: "User Temp".to_string(),
                tier: Tier::Tier1,
                risk: Risk::Safe,
                resolved_paths: vec![r"C:\SandboxFixture\Temp".to_string()],
                scanned: true,
                status_reason: None,
                total_bytes: 300,
                eligible_bytes: 100,
                file_count: 2,
                eligible_count: 1,
                skipped_count: 3,
                skipped_reasons: BTreeMap::from([("LinkPoint".to_string(), 3)]),
                skipped_diagnostics: Vec::new(),
                items: vec![
                    mk_item("user-temp::a", "user-temp", 100, true),
                    mk_item("user-temp::b", "user-temp", 200, false),
                ],
            },
            TargetScanResult {
                target_id: "npm-cache".to_string(),
                target_name: "npm Cache".to_string(),
                tier: Tier::Tier2,
                risk: Risk::Safe,
                resolved_paths: vec![r"C:\SandboxFixture\npm-cache".to_string()],
                scanned: true,
                status_reason: None,
                total_bytes: 300,
                eligible_bytes: 300,
                file_count: 1,
                eligible_count: 1,
                skipped_count: 0,
                skipped_reasons: BTreeMap::new(),
                skipped_diagnostics: Vec::new(),
                items: vec![mk_item("npm-cache::c", "npm-cache", 300, true)],
            },
        ],
    }
}

fn canned_runner() -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(|_settings, cancel: Arc<AtomicBool>, progress| {
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        if let Some(cb) = &progress {
            cb(ScanProgress {
                completed_targets: 2,
                total_targets: 2,
                current_target_id: None,
                current_target_name: None,
                scanned_items: 60,
                scanned_bytes: 600,
            });
        }
        Ok(canned_report())
    })
}

fn redeem_paired_host(fx: &JobFixture) -> String {
    let created =
        commands_impl::create_pairing(&fx.state, "Jobs Host".to_string()).expect("create pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string()
}

fn structured(body: &serde_json::Value) -> serde_json::Value {
    body["result"]["structuredContent"].clone()
}

/// Poll the job tool until a terminal status (the client-disconnect shape:
/// each poll is a fresh tool call with no held connection).
fn poll_until_terminal(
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

#[test]
fn full_profile_scan_returns_durable_handle_and_minimized_paginated_report() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);

    // Start returns a handle immediately; the Full profile always includes C:.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200, "start body: {body}");
    let started = structured(&body);
    let job_id = started["job_id"].as_str().expect("job_id").to_string();
    assert!(
        !job_id.is_empty() && job_id.len() >= 32,
        "durable handle must be high-entropy: {job_id}"
    );
    assert_eq!(started["profile"], "full");
    assert_eq!(
        started["includes_c_scan"], true,
        "Full always includes C: {started}"
    );
    assert!(
        started["scope_labels"]
            .as_array()
            .expect("scope labels")
            .iter()
            .any(|label| label == "C:"),
        "Full scope labels must name C:: {started}"
    );

    // Status/progress remain queryable on fresh calls (client disconnected).
    let job = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(job["status"], "completed", "terminal job: {job}");
    assert_eq!(job["completed_targets"], 2);
    assert_eq!(job["total_targets"], 2);
    assert_eq!(job["scanned_items"], "60");

    // Paginated minimized report: page 1 of 2, then cursor to page 2.
    let (status, page1) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 2 }),
    );
    assert_eq!(status, 200, "report page1 body: {page1}");
    let page1 = structured(&page1);
    assert_eq!(page1["total_item_count"], "3");
    let items1 = page1["items"].as_array().expect("page1 items");
    assert_eq!(items1.len(), 2, "page1: {page1}");
    let cursor = page1["next_cursor"]
        .as_str()
        .expect("next_cursor present when more items remain")
        .to_string();
    let first_item_id = items1[0]["item_id"].as_str().expect("item id").to_string();
    assert!(
        !first_item_id.contains("user-temp::"),
        "item id must be opaque, not the raw scan id: {first_item_id}"
    );
    assert_eq!(items1[0]["category"], "user-temp");
    assert_eq!(items1[0]["risk"], "Safe");
    assert_eq!(items1[0]["size_bytes"], "100");

    let (status, page2) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 2, "cursor": cursor }),
    );
    assert_eq!(status, 200, "report page2 body: {page2}");
    let page2 = structured(&page2);
    assert_eq!(page2["items"].as_array().expect("page2 items").len(), 1);
    assert_eq!(page2["next_cursor"], serde_json::Value::Null);

    // Stable ids: re-fetching page 1 yields the identical first item id.
    let (status, again) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 2 }),
    );
    assert_eq!(status, 200);
    assert_eq!(
        structured(&again)["items"][0]["item_id"],
        first_item_id.as_str(),
        "report item ids must be stable across fetches"
    );

    // Minimization: no full local path (item or resolved root) crosses MCP.
    for body in [&page1, &page2] {
        let text = body.to_string();
        assert!(
            !text.contains("SandboxFixture"),
            "report must not contain full local paths: {text}"
        );
    }
    let job_text = job.to_string();
    assert!(
        !job_text.contains("SandboxFixture"),
        "job payload must not contain full local paths: {job_text}"
    );
}

/// Rewrite the single pairing's stored scopes (mirrors the #192 authority
/// tests): the daemon reloads state per request, so this takes effect at once.
fn set_stored_scopes(fx: &JobFixture, scopes: &[&str]) {
    let text = std::fs::read_to_string(&fx.state_path).expect("state readable");
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("state parses");
    value["pairings"][0]["scopes"] = serde_json::json!(scopes);
    std::fs::write(
        &fx.state_path,
        serde_json::to_string_pretty(&value).expect("serialize"),
    )
    .expect("state writable");
}

#[test]
fn start_scan_rejects_unauthenticated_unknown_profile_and_path_scope() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);

    // No credential: 401 before any job work.
    let (status, body) = call_tool_args(
        fx.addr,
        None,
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 401, "unauthenticated start body: {body}");

    for profile in ["worktrees-only", "project", "everything", ""] {
        let (status, body) = call_tool_args(
            fx.addr,
            Some(&credential),
            START_TOOL,
            serde_json::json!({ "profile": profile }),
        );
        assert_eq!(status, 200, "unknown profile {profile} body: {body}");
        assert_eq!(body["error"]["code"], -32602, "profile {profile}: {body}");
        assert_eq!(body["error"]["message"], "invalid profile");
    }

    // A host can never widen scope with a path argument.
    for args in [
        serde_json::json!({ "profile": "full", "path": r"C:\SandboxFixture" }),
        serde_json::json!({ "profile": "full", "root": r"C:\SandboxFixture" }),
        serde_json::json!({ "profile": "full", "paths": [r"D:\Elsewhere"] }),
    ] {
        let (status, body) = call_tool_args(fx.addr, Some(&credential), START_TOOL, args);
        assert_eq!(status, 200, "path-scope body: {body}");
        assert_eq!(
            body["error"]["code"], -32602,
            "path scope must be rejected: {body}"
        );
        assert_eq!(body["error"]["message"], "arbitrary path scope not allowed");
    }

    // No job was created by any rejected start.
    let jobs = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone())
        .list()
        .expect("job list");
    assert!(jobs.is_empty(), "rejected starts must create no jobs");
}

#[test]
fn start_scan_rejects_principal_without_profile_scope() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    // Downgrade server-side: status only (a pre-#193 pairing shape).
    set_stored_scopes(&fx, &["status"]);

    for profile in ["full", "developer-caches"] {
        let (status, body) = call_tool_args(
            fx.addr,
            Some(&credential),
            START_TOOL,
            serde_json::json!({ "profile": profile }),
        );
        assert_eq!(status, 403, "insufficient scope body: {body}");
        assert_eq!(body["error"]["code"], -32001);
        assert_eq!(body["error"]["message"], "insufficient scope");
    }

    // The downgraded principal keeps its status tool.
    let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "status still works: {body}");
}

fn blocking_runner(
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<AtomicBool>,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel, progress| {
        entered.store(true, Ordering::Relaxed);
        let (lock, gate) = &*released;
        let mut done = lock.lock().expect("gate lock");
        while !*done {
            if cancel.load(Ordering::Relaxed) {
                return Err(sweeper_core::scanner::ScanError::Cancelled);
            }
            // Emit progress like the real scanner so cross-process cancel
            // polling (persisted flag -> worker atomic) is exercised.
            if let Some(cb) = &progress {
                cb(ScanProgress {
                    completed_targets: 0,
                    total_targets: 2,
                    current_target_id: None,
                    current_target_name: Some("User Temp".to_string()),
                    scanned_items: 1,
                    scanned_bytes: 10,
                });
            }
            let (guard, _) = gate
                .wait_timeout(done, Duration::from_millis(10))
                .expect("gate wait");
            done = guard;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        Ok(canned_report())
    })
}

fn release_gate(released: &Arc<(Mutex<bool>, std::sync::Condvar)>) {
    let (lock, gate) = &**released;
    *lock.lock().expect("gate lock") = true;
    gate.notify_all();
}

fn wait_entered(entered: &Arc<AtomicBool>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !entered.load(Ordering::Relaxed) {
        assert!(Instant::now() < deadline, "worker never entered the runner");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn equivalent_concurrent_scans_are_deduplicated() {
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let fx = make_job_fixture(blocking_runner(Arc::clone(&released), Arc::clone(&entered)));
    let credential = redeem_paired_host(&fx);

    let start = |profile: &str| {
        let (status, body) = call_tool_args(
            fx.addr,
            Some(&credential),
            START_TOOL,
            serde_json::json!({ "profile": profile }),
        );
        assert_eq!(status, 200, "start {profile} body: {body}");
        structured(&body)
    };

    let first = start("full");
    wait_entered(&entered);
    let second = start("full");
    assert_eq!(
        second["job_id"], first["job_id"],
        "equivalent concurrent scan must return the existing job: {second}"
    );
    assert_eq!(second["deduped"], true, "second start: {second}");

    // A different profile is not equivalent and gets its own job.
    let other = start("developer-caches");
    assert_ne!(other["job_id"], first["job_id"]);
    assert_eq!(other["deduped"], false);

    release_gate(&released);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, first["job_id"].as_str().unwrap())["status"],
        "completed"
    );
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, other["job_id"].as_str().unwrap())["status"],
        "completed"
    );

    // After completion the same request starts a fresh job (no stale dedupe).
    let third = start("full");
    assert_ne!(third["job_id"], first["job_id"]);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, third["job_id"].as_str().unwrap())["status"],
        "completed"
    );
}

#[test]
fn cancel_running_job_is_honored_and_idempotent_after_terminal() {
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let fx = make_job_fixture(blocking_runner(Arc::clone(&released), Arc::clone(&entered)));
    let credential = redeem_paired_host(&fx);

    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200, "start body: {body}");
    let job_id = structured(&body)["job_id"].as_str().unwrap().to_string();
    wait_entered(&entered);

    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        CANCEL_JOB_TOOL,
        serde_json::json!({ "job_id": job_id }),
    );
    assert_eq!(status, 200, "cancel body: {body}");
    assert_eq!(structured(&body)["cancel_requested"], true);

    let terminal = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(terminal["status"], "cancelled", "cancelled job: {terminal}");

    // Cancelling a terminal job is an idempotent success, status unchanged.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        CANCEL_JOB_TOOL,
        serde_json::json!({ "job_id": job_id }),
    );
    assert_eq!(status, 200, "re-cancel body: {body}");
    assert_eq!(structured(&body)["status"], "cancelled");
}

#[test]
fn another_principal_cannot_read_report_or_cancel_a_job() {
    let fx = make_job_fixture(canned_runner());
    let owner = redeem_paired_host(&fx);
    let created = commands_impl::create_pairing(&fx.state, "Other Host".to_string())
        .expect("create second pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem second body: {redeemed}");
    let other = redeemed["credential"]
        .as_str()
        .expect("other credential")
        .to_string();

    let (status, body) = call_tool_args(
        fx.addr,
        Some(&owner),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200);
    let job_id = structured(&body)["job_id"].as_str().unwrap().to_string();
    assert_eq!(
        poll_until_terminal(fx.addr, &owner, &job_id)["status"],
        "completed"
    );

    for (tool, args) in [
        (GET_JOB_TOOL, serde_json::json!({ "job_id": job_id })),
        (GET_REPORT_TOOL, serde_json::json!({ "job_id": job_id })),
        (CANCEL_JOB_TOOL, serde_json::json!({ "job_id": job_id })),
    ] {
        let (status, body) = call_tool_args(fx.addr, Some(&other), tool, args);
        assert_eq!(status, 200, "{tool} cross-principal body: {body}");
        assert_eq!(
            body["error"]["code"], -32004,
            "{tool} must hide foreign jobs: {body}"
        );
        assert_eq!(body["error"]["message"], "scan job not found");
    }

    // Unknown handles look exactly the same to the owner.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&owner),
        GET_JOB_TOOL,
        serde_json::json!({ "job_id": "no-such-job" }),
    );
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32004);
}

#[test]
fn completed_job_survives_service_restart_over_same_files() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200);
    let job_id = structured(&body)["job_id"].as_str().unwrap().to_string();
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    // Fresh store instance over the same file sees the durable job + items
    // (local paths exist only here, never in MCP/GUI projections).
    let reopened = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone());
    let stored = reopened.get(&job_id, None).expect("job persisted");
    assert_eq!(stored.items.len(), 3);
    assert!(
        stored
            .items
            .iter()
            .all(|item| item.local_path.contains("SandboxFixture")),
        "local store keeps paths for the local UI/audit: {:?}",
        stored.items[0].local_path
    );

    // A brand-new daemon service on a new port answers from the same files.
    let daemon_store = Arc::new(sweeper_desktop::pairing::PairingStore::with_path(
        fx.state_path.clone(),
    ));
    let service = sweeper_desktop::daemon::DaemonService::with_job_components(
        daemon_store,
        fx.clock.clone(),
        Arc::new(reopened),
        canned_runner(),
        Arc::new(sweeper_core::settings::SweeperSettings::default),
    );
    let (addr2, _join) =
        sweeper_desktop::daemon::spawn_loopback(service).expect("second daemon binds");
    let (status, body) = call_tool_args(
        addr2,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    assert_eq!(status, 200, "restarted report body: {body}");
    assert_eq!(structured(&body)["total_item_count"], "3");
    assert!(
        !body.to_string().contains("SandboxFixture"),
        "restarted report must stay minimized: {body}"
    );
}

#[test]
fn gui_lists_reports_and_cancels_jobs_from_the_shared_store() {
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let mut fx = make_job_fixture(blocking_runner(Arc::clone(&released), Arc::clone(&entered)));
    // The GUI side opens the same durable job file the daemon writes.
    fx.state.jobs = Arc::new(sweeper_desktop::jobs::JobStore::with_path(
        fx.job_path.clone(),
    ));
    let credential = redeem_paired_host(&fx);
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200, "start body: {body}");
    let job_id = structured(&body)["job_id"].as_str().unwrap().to_string();
    wait_entered(&entered);

    // GUI list shows the running job with owner/profile/progress summary.
    let listed = commands_impl::list_scan_jobs(&fx.state).expect("gui list jobs");
    assert_eq!(listed.len(), 1, "one job listed: {listed:?}");
    assert_eq!(listed[0].job_id, job_id);
    assert_eq!(listed[0].principal_name, "Jobs Host");
    assert_eq!(listed[0].profile, "full");
    assert!(listed[0].includes_c_scan);
    assert_eq!(
        listed[0].status,
        sweeper_contract::ScanJobStatusDto::Running
    );

    // GUI report page for an unfinished job is a well-formed empty page.
    let page = commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 50, None)
        .expect("gui report page");
    assert_eq!(page.total_item_count.0, 0);
    assert!(page.items.is_empty());

    // Unknown job is a typed NotFound for the GUI.
    let missing = commands_impl::get_scan_job_report(&fx.state, "no-such-job".into(), 50, None);
    assert!(matches!(
        missing,
        Err(sweeper_contract::ContractError::NotFound { .. })
    ));

    // GUI cancel sets the persisted flag; the daemon worker honors it.
    let cancelled = commands_impl::cancel_scan_job(&fx.state, job_id.clone()).expect("gui cancel");
    assert!(cancelled.cancel_requested);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "cancelled",
        "daemon worker must honor the GUI cancel"
    );
    release_gate(&released);
}

#[test]
fn developer_caches_profile_scans_tier2_only_without_custom_paths() {
    let seen: Arc<Mutex<Vec<sweeper_core::settings::SweeperSettings>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_scenario = Arc::clone(&seen);
    let runner: sweeper_desktop::daemon::ScanRunner =
        Arc::new(move |settings, _cancel, _progress| {
            seen_scenario
                .lock()
                .expect("seen lock")
                .push(settings.clone());
            Ok(canned_report())
        });
    let fx = make_job_fixture(runner);
    let credential = redeem_paired_host(&fx);

    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        START_TOOL,
        serde_json::json!({ "profile": "developer-caches" }),
    );
    assert_eq!(status, 200, "start body: {body}");
    let job = structured(&body);
    assert_eq!(job["includes_c_scan"], false);
    let job_id = job["job_id"].as_str().unwrap().to_string();
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    let seen = seen.lock().expect("seen lock");
    assert_eq!(seen.len(), 1, "runner invoked exactly once");
    assert!(!seen[0].enable_tier1, "Tier 1 off for developer-caches");
    assert!(seen[0].enable_tier2, "Tier 2 on for developer-caches");
    assert!(!seen[0].enable_tier3, "Tier 3 off for developer-caches");
    assert!(
        seen[0].custom_paths.is_empty(),
        "no Custom Paths for developer-caches"
    );
}
