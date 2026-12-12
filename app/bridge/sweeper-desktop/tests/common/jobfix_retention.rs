//! Job-fixture retention/durability arrangement (#193): retained-terminal
//! draining, restart-over-the-same-files helpers, committed-metadata
//! rewrites, and the corrupt-items-tail arrangement.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::daemon_pairing::*;
use super::jobfix_daemon::*;
use super::jobfix_paths::*;
use super::jobfix_reports::*;
use super::jobfix_runners::canned_runner;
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
            settings_provider: Arc::new(|| sweeper_core::settings::SanitizedSettings {
                settings: sweeper_core::settings::SweeperSettings::default(),
                warnings: Vec::new(),
                discovery_warnings: Vec::new(),
            }),
            spawner: sweeper_desktop::daemon::production_thread_spawner(),
            system_anchor_provider: Arc::new(|| None),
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
