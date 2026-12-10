//! Shared fixtures and helpers for the Gate F profile scan job suites
//! (#193): `tests/gate_f_daemon_jobs.rs` (lifecycle/dedupe/cancel),
//! `tests/gate_f_daemon_jobs_reports.rs` (pagination/boundary/
//! minimization), and `tests/gate_f_daemon_jobs_retention.rs`
//! (restart durability, metadata-vs-items parity, handle validation).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::daemon_pairing::*;
use sweeper_core::scanner::{ScanItem, ScanProgress, ScanReport, TargetScanResult};
use sweeper_core::{Risk, Tier};
use sweeper_desktop::commands_impl;
pub const START_TOOL: &str = "sweeper_start_profile_scan";
pub const GET_JOB_TOOL: &str = "sweeper_get_scan_job";
pub const GET_REPORT_TOOL: &str = "sweeper_get_scan_report";
pub const CANCEL_JOB_TOOL: &str = "sweeper_cancel_scan_job";

/// Synthetic sandbox fixture root, built segment-by-segment so tracked
/// source carries no drive-letter path literal (Gate A privacy scrub). The
/// runtime value is the same absolute fixture path the leak assertions
/// check for below.
pub fn sandbox_fixture_root() -> String {
    std::path::PathBuf::from("C:")
        .join("SandboxFixture")
        .to_string_lossy()
        .into_owned()
}

pub fn sandbox_fixture_path(file_name: &str) -> String {
    std::path::PathBuf::from(sandbox_fixture_root())
        .join(file_name)
        .to_string_lossy()
        .into_owned()
}

/// A second-drive path used only as a rejected path-scope argument.
pub fn elsewhere_path() -> String {
    std::path::PathBuf::from("D:")
        .join("Elsewhere")
        .to_string_lossy()
        .into_owned()
}

pub fn canned_report() -> ScanReport {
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

pub fn canned_runner() -> sweeper_desktop::daemon::ScanRunner {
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

/// Bounded wait for retained terminals to drain to zero. Each iteration
/// performs a normal store `get` (itself a flush-at-start operation), so
/// this also proves recovery through ordinary ops rather than a manual
/// flush call. Polling tolerates late worker retries landing after a
/// flush instead of asserting instantaneously.
pub fn wait_pending_zero(jobs: &sweeper_desktop::jobs::JobStore, poke_job_id: &str) {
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

/// Assert the started Full job names the C: scan in its scope labels.
pub fn assert_started_full_profile(started: &serde_json::Value) {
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
pub fn assert_completed_job_progress(job: &serde_json::Value) {
    assert_eq!(job["status"], "completed", "terminal job: {job}");
    assert_eq!(job["completed_targets"], 2);
    assert_eq!(job["total_targets"], 2);
}

/// Assert the completed job reports the canned scan's item count.
pub fn assert_completed_job_scanned_items(job: &serde_json::Value) {
    assert_eq!(job["scanned_items"], "60");
}

/// Act helper: fetch one minimized report page (status asserted here).
pub fn fetch_report_page(
    fx: &JobFixture,
    credential: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let (status, body) = call_tool_args(fx.addr, Some(credential), GET_REPORT_TOOL, arguments);
    assert_eq!(status, 200, "report page body: {body}");
    structured(&body)
}

/// Bundled daemon-call context (fixture + credential) shared by the
/// report helpers, so call sites pass one typed context instead of
/// repeating raw string arguments.
pub struct DaemonContext<'a> {
    pub fx: &'a JobFixture,
    pub credential: &'a str,
}

/// Bundled job-call context (fixture + credential + job handle) shared
/// by the report helpers once a job handle exists.
pub struct JobContext<'a> {
    pub fx: &'a JobFixture,
    pub credential: &'a str,
    pub job_id: &'a str,
}

/// Request to plant the drive-relative canary file for one
/// caller-supplied id shape.
pub struct DriveCanaryRequest<'a> {
    pub cwd: &'a std::path::Path,
    pub drive_relative_id: &'a str,
}

/// Indistinguishability check inputs: the store to read from and the
/// drive-relative id that must read like an unknown handle.
pub struct UnknownHandleCheck<'a> {
    pub jobs: &'a sweeper_desktop::jobs::JobStore,
    pub drive_id: &'a str,
}

/// Parameters for [`store_report_page`], mirroring the store's
/// `ReportPageQuery` shape (plus the store to read from).
pub struct StoreReportPageRequest<'a> {
    pub jobs: &'a sweeper_desktop::jobs::JobStore,
    pub job_id: &'a str,
    pub pairing_id: Option<&'a str>,
    pub offset: usize,
    pub limit: usize,
}

/// Direct store report-page read through the query API (no deadline: the
/// local test caller carries no MCP connection deadline).
pub fn store_report_page(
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
pub fn assert_first_report_page(page: &serde_json::Value) -> (String, String) {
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
pub fn assert_first_report_item(page: &serde_json::Value) {
    let items = page["items"].as_array().expect("page1 items");
    assert_eq!(items[0]["category"], "user-temp");
    assert_eq!(items[0]["risk"], "Safe");
    assert_eq!(items[0]["size_bytes"], "100");
}

/// Assert the second (final) page holds the last item and ends the cursor.
pub fn assert_second_report_page(page: &serde_json::Value) {
    assert_eq!(page["items"].as_array().expect("page2 items").len(), 1);
    assert_eq!(page["next_cursor"], serde_json::Value::Null);
}

/// Assert no full local path (item or resolved root) crosses the boundary.
pub fn assert_reports_minimized(pages: &[&serde_json::Value], job: &serde_json::Value) {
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

/// Rewrite the single pairing's stored scopes (mirrors the #192 authority
/// tests): the daemon reloads state per request, so this takes effect at once.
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

pub fn blocking_runner(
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

pub fn release_gate(released: &Arc<(Mutex<bool>, std::sync::Condvar)>) {
    let (lock, gate) = &**released;
    *lock.lock().expect("gate lock") = true;
    gate.notify_all();
}

pub fn wait_entered(entered: &Arc<AtomicBool>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !entered.load(Ordering::Relaxed) {
        assert!(Instant::now() < deadline, "worker never entered the runner");
        std::thread::sleep(Duration::from_millis(10));
    }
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

/// Assert the seen settings shape for the developer-caches profile (tiers).
pub fn assert_developer_caches_tiers(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert_eq!(seen.len(), 1, "runner invoked exactly once");
    assert!(!seen[0].enable_tier1, "Tier 1 off for developer-caches");
    assert!(seen[0].enable_tier2, "Tier 2 on for developer-caches");
}

/// Assert the seen settings exclusions for developer-caches (Tier 3, paths).
pub fn assert_developer_caches_exclusions(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert!(!seen[0].enable_tier3, "Tier 3 off for developer-caches");
    assert!(
        seen[0].custom_paths.is_empty(),
        "no Custom Paths for developer-caches"
    );
}

/// A runner double that honours tier toggles exactly like the production
/// scanner (a disabled tier contributes no targets), records the settings it
/// was handed, and drops Protected-risk targets (the scanner's downstream
/// Protected Path exclusion at this seam). Optionally adds one Protected
/// Tier 1 target so tests can prove it never reaches a report.
pub fn tier_respecting_runner(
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

pub fn settings_provider_with(
    settings: sweeper_core::settings::SweeperSettings,
) -> sweeper_desktop::daemon::SettingsProvider {
    Arc::new(move || settings.clone())
}

pub fn canned_report_with_item_count(count: usize) -> ScanReport {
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

pub fn runner_with_item_count(count: usize) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel: Arc<AtomicBool>, _progress| {
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        Ok(canned_report_with_item_count(count))
    })
}

/// A blocking runner that NEVER emits progress: the scanner cancellation
/// flag is its only exit, so persisted-cancel delivery depends entirely
/// on the worker's watcher thread polling the store.
pub fn no_progress_blocking_runner(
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

// Helpers for the retention suite (`tests/gate_f_daemon_jobs_retention.rs`):
// restart durability over the same files, plus the shared completed-job
// arrange used by the reports boundary suite.

/// Arrange: start a Full scan through the tool seam and poll it to
/// completion; returns the job handle.
pub fn start_completed_job_via_tool(ctx: &DaemonContext<'_>) -> String {
    let (status, body) = call_tool_args(
        ctx.fx.addr,
        Some(ctx.credential),
        START_TOOL,
        serde_json::json!({ "profile": "full" }),
    );
    assert_eq!(status, 200);
    let job_id = structured(&body)["job_id"].as_str().unwrap().to_string();
    assert_eq!(
        poll_until_terminal(ctx.fx.addr, ctx.credential, &job_id)["status"],
        "completed"
    );
    job_id
}

/// Assert a fresh store over the same file sees the durable completed job
/// and its local-path items; returns that reopened store.
pub fn assert_reopened_completed_store(ctx: &JobContext<'_>) -> sweeper_desktop::jobs::JobStore {
    let job_id = ctx.job_id;
    let reopened = sweeper_desktop::jobs::JobStore::with_path(ctx.fx.job_path.clone());
    let stored = reopened.get(job_id, None).expect("job persisted");
    assert_eq!(stored.status, sweeper_desktop::jobs::JobStatus::Completed);
    let stored_page = store_report_page(StoreReportPageRequest {
        jobs: &reopened,
        job_id,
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
    reopened
}

/// Act: a brand-new daemon service on a new port answers the report from
/// the reopened store's files; returns the response body.
pub fn restarted_daemon_report_body(
    ctx: &JobContext<'_>,
    reopened: sweeper_desktop::jobs::JobStore,
) -> serde_json::Value {
    let daemon_store = Arc::new(sweeper_desktop::pairing::PairingStore::with_path(
        ctx.fx.state_path.clone(),
    ));
    let service = sweeper_desktop::daemon::DaemonService::with_job_components(
        daemon_store,
        ctx.fx.clock.clone(),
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
        Some(ctx.credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": ctx.job_id, "limit": 50 }),
    );
    assert_eq!(status, 200, "restarted report body: {body}");
    body
}

/// Assert the restarted report carries the total and stays minimized.
pub fn assert_restarted_report_minimized(body: &serde_json::Value) {
    assert_eq!(structured(body)["total_item_count"], "3");
    assert!(
        !body.to_string().contains("SandboxFixture"),
        "restarted report must stay minimized: {body}"
    );
}

/// Arrange: a completed job with exactly `count` items on a fresh
/// file-backed fixture; returns the fixture, credential, and job handle.
pub fn completed_job_with_item_count(count: usize) -> (JobFixture, String, String) {
    let mut fx = make_job_fixture(runner_with_item_count(count));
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
    (fx, credential, job_id)
}

/// Rewrite the sole committed job record in `fx`'s metadata file through
/// `mutate` (single read/parse/write path for the parity arrangements).
fn rewrite_first_job_metadata(fx: &JobFixture, mutate: impl FnOnce(&mut serde_json::Value)) {
    let metadata_text = std::fs::read_to_string(&fx.job_path).expect("metadata readable");
    let mut metadata: serde_json::Value =
        serde_json::from_str(&metadata_text).expect("metadata parses");
    mutate(&mut metadata);
    std::fs::write(
        &fx.job_path,
        serde_json::to_string_pretty(&metadata).expect("serialize"),
    )
    .expect("metadata writable");
}

/// Arrange: inflate the committed metadata total to 10 while the items
/// file still holds the canned 3 items (a truncated report store).
pub fn inflate_metadata_total(fx: &JobFixture) {
    rewrite_first_job_metadata(fx, |metadata| {
        metadata["jobs"][0]["total_item_count"] = serde_json::json!(10);
    });
}

/// Arrange: rewrite the committed metadata as Cancelled with zero items,
/// leaving the items file orphaned on disk.
pub fn cancel_committed_metadata(fx: &JobFixture) {
    rewrite_first_job_metadata(fx, |metadata| {
        metadata["jobs"][0]["status"] = serde_json::json!("cancelled");
        metadata["jobs"][0]["total_item_count"] = serde_json::json!(0);
    });
}

// Drive-relative canary arrangement for the retention suite's handle
// validation test.

/// Guard for the drive-relative canary: renames it into a stash TempDir
/// on drop, whose own cleanup then deletes it.
pub struct CanaryGuard {
    canary: std::path::PathBuf,
    stash: tempfile::TempDir,
}

impl Drop for CanaryGuard {
    fn drop(&mut self) {
        let _ = std::fs::rename(&self.canary, self.stash.path().join("canary.json"));
    }
}

/// The current drive prefix, derived at runtime (no drive literal in source).
pub fn current_drive_prefix() -> String {
    std::env::current_dir()
        .expect("current dir")
        .components()
        .next()
        .and_then(|component| match component {
            std::path::Component::Prefix(prefix) => {
                Some(prefix.as_os_str().to_string_lossy().into_owned())
            }
            _ => None,
        })
        .expect("current dir has a drive prefix")
}

/// Plant the canary where the OLD drive-relative join would resolve it;
/// the stash TempDir lives on the same drive under `cwd` so the drop-time
/// rename stays same-volume.
pub fn plant_drive_canary(request: &DriveCanaryRequest<'_>) -> (std::path::PathBuf, CanaryGuard) {
    let (cwd, drive_relative_id) = (request.cwd, request.drive_relative_id);
    let canary_path = cwd
        .join("daemon-jobs-items")
        .join(format!("{drive_relative_id}.json"));
    std::fs::write(&canary_path, "canary: definitely not json").expect("plant canary");
    let guard = CanaryGuard {
        canary: canary_path.clone(),
        stash: tempfile::Builder::new()
            .prefix("canary-stash-")
            .tempdir_in(cwd)
            .expect("canary stash"),
    };
    (canary_path, guard)
}

/// Drive-relative and unknown handles must be indistinguishable `NotFound`s.
pub fn assert_drive_id_not_found_like_unknown(check: &UnknownHandleCheck<'_>) {
    let (jobs, drive_id) = (check.jobs, check.drive_id);
    let drive_err = store_report_page(StoreReportPageRequest {
        jobs,
        job_id: drive_id,
        pairing_id: Some("foreign-pairing"),
        offset: 0,
        limit: 50,
    })
    .err();
    let unknown_id = "0".repeat(32);
    let unknown_err = store_report_page(StoreReportPageRequest {
        jobs,
        job_id: &unknown_id,
        pairing_id: Some("foreign-pairing"),
        offset: 0,
        limit: 50,
    })
    .err();
    assert_eq!(
        drive_err,
        Some(sweeper_desktop::jobs::JobError::NotFound),
        "drive-relative id must read as a plain unknown handle"
    );
    assert_eq!(
        drive_err, unknown_err,
        "drive-relative and unknown handles must be indistinguishable"
    );
}

/// Arrange: append one corrupt (non-JSON) trailing line to the sole
/// per-job items file of the completed canned job in `fx`.
pub fn append_corrupt_items_tail(fx: &JobFixture) {
    let items_dir = fx
        .job_path
        .parent()
        .expect("job path parent")
        .join("daemon-jobs-items");
    let mut item_files: Vec<std::path::PathBuf> = std::fs::read_dir(&items_dir)
        .expect("items dir readable")
        .map(|entry| entry.expect("items entry").path())
        .filter(|path| path.is_file())
        .collect();
    assert_eq!(item_files.len(), 1, "exactly one per-job items file");
    let items_file = item_files.pop().expect("items file");
    let mut content = std::fs::read_to_string(&items_file).expect("items readable");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    content.push_str("this trailing line is not json\n");
    std::fs::write(&items_file, content).expect("corrupt tail writable");
}

/// Assert page 1 still serves its window despite the corrupt tail.
pub fn assert_page_one_ignores_corrupt_tail(ctx: &JobContext<'_>) {
    let page = store_report_page(StoreReportPageRequest {
        jobs: &ctx.fx.jobs,
        job_id: ctx.job_id,
        pairing_id: None,
        offset: 0,
        limit: 2,
    })
    .expect("page 1 must not deserialize the corrupt trailing line");
    assert_eq!(page.items.len(), 2);
    assert_eq!(page.total_item_count, 3);
}
