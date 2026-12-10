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

/// Synthetic sandbox fixture root, built segment-by-segment so tracked
/// source carries no drive-letter path literal (Gate A privacy scrub). The
/// runtime value is the same absolute fixture path the leak assertions
/// check for below.
fn sandbox_fixture_root() -> String {
    std::path::PathBuf::from("C:")
        .join("SandboxFixture")
        .to_string_lossy()
        .into_owned()
}

fn sandbox_fixture_path(file_name: &str) -> String {
    std::path::PathBuf::from(sandbox_fixture_root())
        .join(file_name)
        .to_string_lossy()
        .into_owned()
}

/// A second-drive path used only as a rejected path-scope argument.
fn elsewhere_path() -> String {
    std::path::PathBuf::from("D:")
        .join("Elsewhere")
        .to_string_lossy()
        .into_owned()
}

fn canned_report() -> ScanReport {
    // Synthetic sandbox-shaped paths only; they must never cross the MCP
    // boundary (the leak assertion below checks the temp root string).
    let mk_item = |id: &str, target_id: &str, size: u64, eligible: bool| ScanItem {
        id: id.to_string(),
        target_id: target_id.to_string(),
        path: sandbox_fixture_path(&format!("{id}.tmp")),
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
                resolved_paths: vec![sandbox_fixture_path("Temp")],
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
                resolved_paths: vec![sandbox_fixture_path("npm-cache")],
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

/// Bounded wait for retained terminals to drain to zero. Each iteration
/// performs a normal store `get` (itself a flush-at-start operation), so
/// this also proves recovery through ordinary ops rather than a manual
/// flush call. Polling tolerates late worker retries landing after a
/// flush (the round-7 Major-1 race) instead of asserting instantaneously.
fn wait_pending_zero(jobs: &sweeper_desktop::jobs::JobStore, poke_job_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let _ = jobs.get(poke_job_id, None);
        let remaining = jobs.pending_terminal_count();
        if remaining == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "retained terminals did not drain in time; remaining {remaining}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Act helper: start a profile scan and return the structured job payload.
fn start_profile_scan(fx: &JobFixture, credential: &str, profile: &str) -> serde_json::Value {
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
fn assert_started_full_handle(started: &serde_json::Value) -> String {
    let job_id = started["job_id"].as_str().expect("job_id").to_string();
    assert!(
        !job_id.is_empty() && job_id.len() >= 32,
        "durable handle must be high-entropy: {job_id}"
    );
    job_id
}

/// Assert the started Full job names the C: scan in its scope labels.
fn assert_started_full_profile(started: &serde_json::Value) {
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
}

/// Assert terminal status and target counts of the completed job.
fn assert_completed_job_progress(job: &serde_json::Value) {
    assert_eq!(job["status"], "completed", "terminal job: {job}");
    assert_eq!(job["completed_targets"], 2);
    assert_eq!(job["total_targets"], 2);
}

/// Assert the completed job reports the canned scan's item count.
fn assert_completed_job_scanned_items(job: &serde_json::Value) {
    assert_eq!(job["scanned_items"], "60");
}

/// Act helper: fetch one minimized report page (status asserted here).
fn fetch_report_page(
    fx: &JobFixture,
    credential: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let (status, body) = call_tool_args(fx.addr, Some(credential), GET_REPORT_TOOL, arguments);
    assert_eq!(status, 200, "report page body: {body}");
    structured(&body)
}

/// Parameters for [`store_report_page`], mirroring the store's
/// `ReportPageQuery` shape (plus the store to read from).
struct StoreReportPageRequest<'a> {
    jobs: &'a sweeper_desktop::jobs::JobStore,
    job_id: &'a str,
    pairing_id: Option<&'a str>,
    offset: usize,
    limit: usize,
}

/// Direct store report-page read through the query API (no deadline: the
/// local test caller carries no MCP connection deadline).
fn store_report_page(
    request: StoreReportPageRequest<'_>,
) -> Result<sweeper_desktop::jobs::ReportPage, sweeper_desktop::jobs::JobError> {
    let StoreReportPageRequest {
        jobs,
        job_id,
        pairing_id,
        offset,
        limit,
    } = request;
    jobs.report_page_query(sweeper_desktop::jobs::ReportPageQuery {
        job_id,
        pairing_id,
        offset,
        limit,
        lock_deadline: None,
    })
}

/// Assert page shape (total, page size, opaque ids); returns cursor + first id.
fn assert_first_report_page(page: &serde_json::Value) -> (String, String) {
    assert_eq!(page["total_item_count"], "3");
    let items = page["items"].as_array().expect("page1 items");
    assert_eq!(items.len(), 2, "page1: {page}");
    let cursor = page["next_cursor"]
        .as_str()
        .expect("next_cursor present when more items remain")
        .to_string();
    let first_item_id = items[0]["item_id"].as_str().expect("item id").to_string();
    assert!(
        !first_item_id.contains("user-temp::"),
        "item id must be opaque, not the raw scan id: {first_item_id}"
    );
    (cursor, first_item_id)
}

/// Assert the minimized fields of the first report item.
fn assert_first_report_item(page: &serde_json::Value) {
    let items = page["items"].as_array().expect("page1 items");
    assert_eq!(items[0]["category"], "user-temp");
    assert_eq!(items[0]["risk"], "Safe");
    assert_eq!(items[0]["size_bytes"], "100");
}

/// Assert the second (final) page holds the last item and ends the cursor.
fn assert_second_report_page(page: &serde_json::Value) {
    assert_eq!(page["items"].as_array().expect("page2 items").len(), 1);
    assert_eq!(page["next_cursor"], serde_json::Value::Null);
}

/// Assert no full local path (item or resolved root) crosses the boundary.
fn assert_reports_minimized(pages: &[&serde_json::Value], job: &serde_json::Value) {
    for body in pages {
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

#[test]
fn full_profile_scan_returns_durable_handle_and_minimized_paginated_report() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);

    // Start returns a handle immediately; the Full profile always includes C:.
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_started_full_profile(&started);

    // Status/progress remain queryable on fresh calls (client disconnected).
    let job = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_completed_job_progress(&job);
    assert_completed_job_scanned_items(&job);

    // Paginated minimized report: page 1 of 2, then cursor to page 2.
    let page1 = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 2 }),
    );
    let (cursor, first_item_id) = assert_first_report_page(&page1);
    assert_first_report_item(&page1);

    let page2 = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 2, "cursor": cursor }),
    );
    assert_second_report_page(&page2);

    // Stable ids: re-fetching page 1 yields the identical first item id.
    let again = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 2 }),
    );
    assert_eq!(
        again["items"][0]["item_id"],
        first_item_id.as_str(),
        "report item ids must be stable across fetches"
    );

    // Minimization: no full local path (item or resolved root) crosses MCP.
    assert_reports_minimized(&[&page1, &page2], &job);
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

    // A host can never widen scope with a path argument. The start
    // argument object may contain ONLY the supported `profile` key: any
    // other key (a path-shaped name such as `directory`, or any unknown
    // key at all) is rejected instead of being silently ignored.
    for args in [
        serde_json::json!({ "profile": "full", "path": sandbox_fixture_root() }),
        serde_json::json!({ "profile": "full", "root": sandbox_fixture_root() }),
        serde_json::json!({ "profile": "full", "paths": [elsewhere_path()] }),
        serde_json::json!({ "profile": "full", "directory": elsewhere_path() }),
        serde_json::json!({ "profile": "full", "bogus": 1 }),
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
    // (local paths exist only here, never in MCP/GUI projections). Items are
    // read through the bounded per-job report page, never via job metadata.
    let reopened = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone());
    let stored = reopened.get(&job_id, None).expect("job persisted");
    assert_eq!(stored.status, sweeper_desktop::jobs::JobStatus::Completed);
    let stored_page = store_report_page(StoreReportPageRequest {
        jobs: &reopened,
        job_id: &job_id,
        pairing_id: None,
        offset: 0,
        limit: 50,
    })
    .expect("stored report page");
    assert_eq!(stored_page.items.len(), 3);
    assert!(
        stored_page
            .items
            .iter()
            .all(|item| item.local_path.contains("SandboxFixture")),
        "local store keeps paths for the local UI/audit: {:?}",
        stored_page.items[0].local_path
    );

    // A brand-new daemon service on a new port answers from the same files.
    let daemon_store = Arc::new(sweeper_desktop::pairing::PairingStore::with_path(
        fx.state_path.clone(),
    ));
    let service = sweeper_desktop::daemon::DaemonService::with_job_components(
        daemon_store,
        fx.clock.clone(),
        sweeper_desktop::daemon::JobComponents {
            jobs: Arc::new(reopened),
            runner: canned_runner(),
            settings_provider: Arc::new(sweeper_core::settings::SweeperSettings::default),
            spawner: sweeper_desktop::daemon::production_thread_spawner(),
        },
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

/// Assert the GUI list's identity fields for the one listed job.
fn assert_gui_listed_identity(listed: &[sweeper_contract::ScanJobDto], job_id: &str) {
    assert_eq!(listed.len(), 1, "one job listed: {listed:?}");
    assert_eq!(listed[0].job_id, job_id);
    assert_eq!(listed[0].principal_name, "Jobs Host");
}

/// Assert the GUI list's profile fields for the one listed job.
fn assert_gui_listed_profile(listed: &[sweeper_contract::ScanJobDto]) {
    assert_eq!(listed[0].profile, "full");
    assert!(listed[0].includes_c_scan);
    assert_eq!(
        listed[0].status,
        sweeper_contract::ScanJobStatusDto::Running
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
    assert_gui_listed_identity(&listed, &job_id);
    assert_gui_listed_profile(&listed);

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

/// Assert the seen settings shape for the developer-caches profile (tiers).
fn assert_developer_caches_tiers(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert_eq!(seen.len(), 1, "runner invoked exactly once");
    assert!(!seen[0].enable_tier1, "Tier 1 off for developer-caches");
    assert!(seen[0].enable_tier2, "Tier 2 on for developer-caches");
}

/// Assert the seen settings exclusions for developer-caches (Tier 3, paths).
fn assert_developer_caches_exclusions(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert!(!seen[0].enable_tier3, "Tier 3 off for developer-caches");
    assert!(
        seen[0].custom_paths.is_empty(),
        "no Custom Paths for developer-caches"
    );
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
    assert_developer_caches_tiers(&seen);
    assert_developer_caches_exclusions(&seen);
}

/// A runner double that honours tier toggles exactly like the production
/// scanner (a disabled tier contributes no targets), records the settings it
/// was handed, and drops Protected-risk targets (the scanner's downstream
/// Protected Path exclusion at this seam). Optionally adds one Protected
/// Tier 1 target so tests can prove it never reaches a report.
fn tier_respecting_runner(
    seen: Arc<Mutex<Vec<sweeper_core::settings::SweeperSettings>>>,
    include_protected_target: bool,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |settings, _cancel, _progress| {
        seen.lock().expect("seen lock").push(settings.clone());
        let mut report = canned_report();
        if include_protected_target {
            report.targets.push(TargetScanResult {
                target_id: "protected-fixture".to_string(),
                target_name: "Protected Fixture".to_string(),
                tier: Tier::Tier1,
                risk: Risk::Protected,
                resolved_paths: vec![sandbox_fixture_path("Protected")],
                scanned: true,
                status_reason: None,
                total_bytes: 10,
                eligible_bytes: 10,
                file_count: 1,
                eligible_count: 1,
                skipped_count: 0,
                skipped_reasons: BTreeMap::new(),
                skipped_diagnostics: Vec::new(),
                items: vec![ScanItem {
                    id: "protected::x".to_string(),
                    target_id: "protected-fixture".to_string(),
                    path: sandbox_fixture_path("Protected/secret.tmp"),
                    file_identity: None,
                    size: 10,
                    mtime_unix_secs: 1_700_000_000,
                    age_eligible: true,
                }],
            });
        }
        report.targets.retain(|target| {
            let tier_enabled = match target.tier {
                Tier::Tier1 => settings.enable_tier1,
                Tier::Tier2 => settings.enable_tier2,
                Tier::Tier3 => settings.enable_tier3,
            };
            tier_enabled && target.risk != Risk::Protected
        });
        Ok(report)
    })
}

fn settings_provider_with(
    settings: sweeper_core::settings::SweeperSettings,
) -> sweeper_desktop::daemon::SettingsProvider {
    Arc::new(move || settings.clone())
}

#[test]
fn developer_caches_forces_tier2_when_user_disabled_it() {
    let seen: Arc<Mutex<Vec<sweeper_core::settings::SweeperSettings>>> =
        Arc::new(Mutex::new(Vec::new()));
    let user = sweeper_core::settings::SweeperSettings {
        enable_tier2: false,
        enable_tier3: true,
        custom_paths: vec![sandbox_fixture_path("Custom")],
        ..Default::default()
    };
    let fx = make_job_fixture_with_provider(
        tier_respecting_runner(Arc::clone(&seen), false),
        settings_provider_with(user),
    );
    let credential = redeem_paired_host(&fx);

    let started = start_profile_scan(&fx, &credential, "developer-caches");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    let seen = seen.lock().expect("seen lock");
    assert_developer_caches_tiers(&seen);
    assert_developer_caches_exclusions(&seen);
    assert!(
        !seen[0].enable_elevation_targets,
        "no elevation targets for developer-caches"
    );
    drop(seen);

    // The Tier 2 sandbox item is reported even though the user disabled Tier 2.
    let page = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    let categories: Vec<&str> = page["items"]
        .as_array()
        .expect("page items")
        .iter()
        .filter_map(|item| item["category"].as_str())
        .collect();
    assert_eq!(categories, vec!["npm-cache"], "page: {page}");
}

#[test]
fn full_profile_forces_c_scan_when_all_tiers_disabled() {
    let seen: Arc<Mutex<Vec<sweeper_core::settings::SweeperSettings>>> =
        Arc::new(Mutex::new(Vec::new()));
    let user = sweeper_core::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: false,
        custom_paths: Vec::new(),
        ..Default::default()
    };
    let fx = make_job_fixture_with_provider(
        tier_respecting_runner(Arc::clone(&seen), true),
        settings_provider_with(user),
    );
    let credential = redeem_paired_host(&fx);

    let started = start_profile_scan(&fx, &credential, "full");
    assert_started_full_profile(&started);
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    let seen = seen.lock().expect("seen lock");
    assert_eq!(seen.len(), 1, "runner invoked exactly once");
    assert!(seen[0].enable_tier1, "full forces Tier 1 (C:) coverage");
    assert!(seen[0].enable_tier2, "full forces Tier 2 coverage");
    assert!(seen[0].enable_tier3, "full forces Tier 3 coverage");
    drop(seen);

    // The C: (sandbox-root) items are reported and the Protected target the
    // tier-visible runner offered never reaches the minimized report.
    let page = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    let items = page["items"].as_array().expect("page items");
    let categories: Vec<&str> = items
        .iter()
        .filter_map(|item| item["category"].as_str())
        .collect();
    assert!(
        categories.contains(&"user-temp"),
        "C: sandbox items reported: {page}"
    );
    assert!(
        !categories.contains(&"protected-fixture"),
        "protected items remain excluded: {page}"
    );
    assert!(
        items.iter().all(|item| item["risk"] != "Protected"),
        "no Protected-risk item in report: {page}"
    );
    assert_reports_minimized(&[&page], &page);
}

/// Bounded report reads (#6): a page request returns only its slice of the
/// per-job items, list/metadata reads carry totals without items, and the
/// slice survives a store reopen over the same files.
#[test]
fn report_pages_are_bounded_slices_without_item_clones_in_metadata() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    // Metadata (list) reports the total but is not the items carrier.
    let listed = fx.jobs.list().expect("list jobs");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].total_item_count, 3);

    let page1 = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id: &job_id,
        pairing_id: None,
        offset: 0,
        limit: 2,
    })
    .expect("page 1");
    assert_eq!(page1.items.len(), 2);
    assert_eq!(page1.total_item_count, 3);
    assert_eq!(page1.job.job_id, job_id);

    let page2 = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id: &job_id,
        pairing_id: None,
        offset: 2,
        limit: 2,
    })
    .expect("page 2");
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].category, "npm-cache");

    let past_end = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id: &job_id,
        pairing_id: None,
        offset: 99,
        limit: 2,
    })
    .expect("past end");
    assert!(past_end.items.is_empty());
    assert_eq!(past_end.total_item_count, 3);

    // Another principal still cannot read the page.
    assert!(matches!(
        store_report_page(StoreReportPageRequest {
            jobs: &fx.jobs,
            job_id: &job_id,
            pairing_id: Some("other-pairing"),
            offset: 0,
            limit: 2,
        }),
        Err(sweeper_desktop::jobs::JobError::NotFound)
    ));

    // The metadata file itself carries NO report items: items live in the
    // per-job items file, so no local item path may appear in metadata.
    let metadata = std::fs::read_to_string(&fx.job_path).expect("metadata readable");
    assert!(
        !metadata.contains("SandboxFixture"),
        "metadata file must not carry item local paths"
    );
    assert!(
        !metadata.contains(".tmp"),
        "metadata file must not carry report items: {metadata}"
    );
}

/// Store-layer limit enforcement: the store rejects `0` and oversized
/// limits with `InvalidInput` regardless of caller (MCP/GUI parsers still
/// validate first for their own error shapes).
#[test]
fn store_report_page_rejects_zero_and_oversized_limits() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );
    for limit in [0usize, 201, 10_000] {
        assert_eq!(
            store_report_page(StoreReportPageRequest {
                jobs: &fx.jobs,
                job_id: &job_id,
                pairing_id: None,
                offset: 0,
                limit,
            })
            .err(),
            Some(sweeper_desktop::jobs::JobError::InvalidInput),
            "limit {limit} must be rejected by the store"
        );
    }
    let page = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id: &job_id,
        pairing_id: None,
        offset: 0,
        limit: 200,
    })
    .expect("max in-bound limit");
    assert_eq!(page.items.len(), 3);
}

fn canned_report_with_item_count(count: usize) -> ScanReport {
    let items = (0..count)
        .map(|index| ScanItem {
            id: format!("user-temp::item-{index}"),
            target_id: "user-temp".to_string(),
            path: sandbox_fixture_path(&format!("item-{index}.tmp")),
            file_identity: None,
            size: 10,
            mtime_unix_secs: 1_700_000_000,
            age_eligible: true,
        })
        .collect();
    ScanReport {
        started_unix_secs: 1_800_000_000,
        min_age_hours: 24,
        targets: vec![TargetScanResult {
            target_id: "user-temp".to_string(),
            target_name: "User Temp".to_string(),
            tier: Tier::Tier1,
            risk: Risk::Safe,
            resolved_paths: vec![sandbox_fixture_path("Temp")],
            scanned: true,
            status_reason: None,
            total_bytes: 10 * count as u64,
            eligible_bytes: 10 * count as u64,
            file_count: count as u64,
            eligible_count: count as u64,
            skipped_count: 0,
            skipped_reasons: BTreeMap::new(),
            skipped_diagnostics: Vec::new(),
            items,
        }],
    }
}

fn runner_with_item_count(count: usize) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel: Arc<AtomicBool>, _progress| {
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        Ok(canned_report_with_item_count(count))
    })
}

/// Real-path 51-item boundary: through the actual desktop pagination and
/// store (GUI command + MCP report tool), page 1 holds 50 items with
/// `next_cursor = "50"` and page 2 holds the last item with no cursor;
/// an exactly-50 report ends on page 1.
#[test]
fn report_pages_at_51_item_boundary_and_exactly_50() {
    let mut fx = make_job_fixture(runner_with_item_count(51));
    fx.state.jobs = Arc::new(sweeper_desktop::jobs::JobStore::with_path(
        fx.job_path.clone(),
    ));
    let credential = redeem_paired_host(&fx);
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    // GUI desktop path (parse + store + cursor derivation).
    let gui_page1 = commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 50, None)
        .expect("gui page 1");
    assert_eq!(gui_page1.items.len(), 50);
    assert_eq!(gui_page1.next_cursor.as_deref(), Some("50"));
    assert_eq!(gui_page1.total_item_count.0, 51);
    let gui_page2 =
        commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 50, Some("50".to_string()))
            .expect("gui page 2");
    assert_eq!(gui_page2.items.len(), 1);
    assert_eq!(gui_page2.next_cursor, None);
    assert_eq!(gui_page2.total_item_count.0, 51);

    // GUI default limit: 0 selects the 50-item default page.
    let gui_default = commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 0, None)
        .expect("gui default-limit page");
    assert_eq!(gui_default.items.len(), 50);
    assert_eq!(gui_default.next_cursor.as_deref(), Some("50"));

    // MCP service path over the same store.
    let mcp_page1 = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    assert_eq!(mcp_page1["items"].as_array().expect("mcp page1").len(), 50);
    assert_eq!(mcp_page1["next_cursor"], "50");
    assert_eq!(mcp_page1["total_item_count"], "51");
    let mcp_page2 = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 50, "cursor": "50" }),
    );
    assert_eq!(mcp_page2["items"].as_array().expect("mcp page2").len(), 1);
    assert_eq!(mcp_page2["next_cursor"], serde_json::Value::Null);

    // Exactly 50 items: page 1 is also the last page.
    let mut fx50 = make_job_fixture(runner_with_item_count(50));
    fx50.state.jobs = Arc::new(sweeper_desktop::jobs::JobStore::with_path(
        fx50.job_path.clone(),
    ));
    let credential50 = redeem_paired_host(&fx50);
    let started50 = start_profile_scan(&fx50, &credential50, "full");
    let job_id50 = assert_started_full_handle(&started50);
    assert_eq!(
        poll_until_terminal(fx50.addr, &credential50, &job_id50)["status"],
        "completed"
    );
    let only_page = commands_impl::get_scan_job_report(&fx50.state, job_id50, 50, None)
        .expect("exactly-50 page");
    assert_eq!(only_page.items.len(), 50);
    assert_eq!(only_page.next_cursor, None);
    assert_eq!(only_page.total_item_count.0, 50);
}

/// A blocking runner that NEVER emits progress: the scanner cancellation
/// flag is its only exit, so persisted-cancel delivery depends entirely
/// on the worker's watcher thread polling the store.
fn no_progress_blocking_runner(
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<AtomicBool>,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel, _progress| {
        entered.store(true, Ordering::Relaxed);
        let (lock, gate) = &*released;
        let mut done = lock.lock().expect("gate lock");
        while !*done {
            if cancel.load(Ordering::Relaxed) {
                return Err(sweeper_core::scanner::ScanError::Cancelled);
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

/// Integration cancel discrimination: a GUI-side cancel (separate store
/// instance over the same file, so NO same-process cancel signal exists)
/// against a worker whose runner emits no progress must still land
/// Cancelled — only the watcher thread can deliver it. (The existing
/// progress-emitting cancel test above covers the progress-callback
/// fast path; this variant isolates the watcher.)
#[test]
fn gui_cancel_without_progress_events_is_honored_by_watcher_thread() {
    let released = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let entered = Arc::new(AtomicBool::new(false));
    let mut fx = make_job_fixture(no_progress_blocking_runner(
        Arc::clone(&released),
        Arc::clone(&entered),
    ));
    // GUI side: its OWN store instance over the same durable file.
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

    let cancelled = commands_impl::cancel_scan_job(&fx.state, job_id.clone()).expect("gui cancel");
    assert!(cancelled.cancel_requested);
    let terminal = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(terminal["status"], "cancelled", "cancelled job: {terminal}");
    release_gate(&released);
}

/// Terminal-write retention (#3): when every bounded `finish` attempt fails
/// transiently, the outcome is retained in memory — polling reaches the
/// terminal state, an equivalent start does NOT resurrect the dead handle,
/// and once the store recovers the retained outcomes flush to disk.
/// Recovery is proven TWO ways (round-7 + code-review): first via a
/// normal status poll with NO manual flush call (the flush-at-start of
/// job operations), then via an explicit manual flush for a third job.
/// Pending-count assertions poll with a bounded deadline so a late
/// worker retry cannot flake the verdict (Major-1).
#[test]
fn terminal_write_failure_is_retained_and_does_not_resurrect_dead_handle() {
    let fx = make_job_fixture(canned_runner());
    // Large pool: flush-at-start inside every poll also consumes an
    // injected failure per retained job, and the pool must outlast the
    // whole failing window for both workers.
    fx.jobs.inject_finish_failures(100_000);
    let credential = redeem_paired_host(&fx);

    let first = start_profile_scan(&fx, &credential, "full");
    let first_id = assert_started_full_handle(&first);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &first_id)["status"],
        "completed",
        "polling must reach terminal from the retained outcome"
    );
    assert_eq!(fx.jobs.pending_terminal_count(), 1);

    // Equivalent start must create a NEW job, not dedupe onto the dead one.
    let second = start_profile_scan(&fx, &credential, "full");
    let second_id = assert_started_full_handle(&second);
    assert_ne!(second_id, first_id, "dead handle must not be resurrected");
    assert_eq!(second["deduped"], false);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &second_id)["status"],
        "completed"
    );
    assert_eq!(fx.jobs.pending_terminal_count(), 2);

    // Store recovers: a NORMAL status poll (no manual flush call anywhere
    // in this phase) flushes-at-start and persists both retained outcomes.
    fx.jobs.inject_finish_failures(0);
    let recovered = poll_until_terminal(fx.addr, &credential, &first_id);
    assert_eq!(recovered["status"], "completed");
    wait_pending_zero(&fx.jobs, &first_id);
    assert_eq!(fx.jobs.pending_terminal_count(), 0);

    let reopened = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone());
    let stored = reopened.get(&first_id, None).expect("first job persisted");
    assert_eq!(stored.status, sweeper_desktop::jobs::JobStatus::Completed);
    let second_stored = reopened
        .get(&second_id, None)
        .expect("second job persisted by the same poll flush");
    assert_eq!(
        second_stored.status,
        sweeper_desktop::jobs::JobStatus::Completed
    );
    let page = store_report_page(StoreReportPageRequest {
        jobs: &reopened,
        job_id: &first_id,
        pairing_id: None,
        offset: 0,
        limit: 50,
    })
    .expect("persisted page");
    assert_eq!(page.items.len(), 3);

    // Manual-flush reconciliation coverage (kept): a third job retained
    // under a fresh failing window flushes via the explicit call.
    fx.jobs.inject_finish_failures(100_000);
    let third = start_profile_scan(&fx, &credential, "full");
    let third_id = assert_started_full_handle(&third);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &third_id)["status"],
        "completed"
    );
    assert_eq!(fx.jobs.pending_terminal_count(), 1);
    fx.jobs.inject_finish_failures(0);
    let flushed = fx.jobs.flush_pending_terminals();
    assert!(
        flushed >= 1,
        "manual flush must reconcile the retained outcome"
    );
    wait_pending_zero(&fx.jobs, &third_id);
    let third_stored = reopened
        .get(&third_id, None)
        .expect("third job persisted by manual flush");
    assert_eq!(
        third_stored.status,
        sweeper_desktop::jobs::JobStatus::Completed
    );
}
