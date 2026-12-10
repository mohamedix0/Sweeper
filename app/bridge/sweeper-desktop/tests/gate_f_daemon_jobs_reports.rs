//! Gate F profile scan job reports (#193): paginated, minimized report
//! reads over the durable store — bounded slices, the 51-item boundary,
//! store-layer limit enforcement, service-restart durability, and the
//! report-serving invariants (drive-relative ids, orphaned disk
//! items, page-only NDJSON reads). The lifecycle theme lives in
//! `tests/gate_f_daemon_jobs.rs`; shared helpers live in
//! `common::job_fixtures`.

mod common;

use std::sync::Arc;

use common::*;
use sweeper_desktop::commands_impl;
/// Assert re-fetching page 1 yields the identical first item id.
fn assert_report_refetch_stable(ctx: &JobContext<'_>, first_item_id: &str) {
    let again = fetch_report_page(
        ctx.fx,
        ctx.credential,
        serde_json::json!({ "job_id": ctx.job_id, "limit": 2 }),
    );
    assert_eq!(
        again["items"][0]["item_id"], first_item_id,
        "report item ids must be stable across fetches"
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

    let ctx = JobContext {
        fx: &fx,
        credential: &credential,
        job_id: &job_id,
    };
    assert_report_refetch_stable(&ctx, &first_item_id);

    // Minimization: no full local path (item or resolved root) crosses MCP.
    assert_reports_minimized(&[&page1, &page2], &job);
}

/// Arrange: start a Full scan through the tool seam and poll it to
/// completion; returns the job handle.
fn start_completed_job_via_tool(ctx: &DaemonContext<'_>) -> String {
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
fn assert_reopened_completed_store(ctx: &JobContext<'_>) -> sweeper_desktop::jobs::JobStore {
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
fn restarted_daemon_report_body(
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
fn assert_restarted_report_minimized(body: &serde_json::Value) {
    assert_eq!(structured(body)["total_item_count"], "3");
    assert!(
        !body.to_string().contains("SandboxFixture"),
        "restarted report must stay minimized: {body}"
    );
}

#[test]
fn completed_job_survives_service_restart_over_same_files() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let daemon_ctx = DaemonContext {
        fx: &fx,
        credential: &credential,
    };
    let job_id = start_completed_job_via_tool(&daemon_ctx);
    let ctx = JobContext {
        fx: &fx,
        credential: &credential,
        job_id: &job_id,
    };
    let reopened = assert_reopened_completed_store(&ctx);
    let body = restarted_daemon_report_body(&ctx, reopened);
    assert_restarted_report_minimized(&body);
}

/// Assert the bounded store pages for the canned 3-item job: page 1,
/// page 2, a past-end page, and another principal's `NotFound`.
fn assert_bounded_store_pages(ctx: &JobContext<'_>) {
    let (fx, job_id) = (ctx.fx, ctx.job_id);
    let page1 = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id,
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
        job_id,
        pairing_id: None,
        offset: 2,
        limit: 2,
    })
    .expect("page 2");
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].category, "npm-cache");

    let past_end = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id,
        pairing_id: None,
        offset: 99,
        limit: 2,
    })
    .expect("past end");
    assert!(past_end.items.is_empty());
    assert_eq!(past_end.total_item_count, 3);

    assert!(matches!(
        store_report_page(StoreReportPageRequest {
            jobs: &fx.jobs,
            job_id,
            pairing_id: Some("other-pairing"),
            offset: 0,
            limit: 2,
        }),
        Err(sweeper_desktop::jobs::JobError::NotFound)
    ));
}

/// Assert the metadata file itself carries no report items or local paths.
fn assert_metadata_has_no_report_items(fx: &JobFixture) {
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

    let ctx = JobContext {
        fx: &fx,
        credential: &credential,
        job_id: &job_id,
    };
    assert_bounded_store_pages(&ctx);
    assert_metadata_has_no_report_items(&fx);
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

/// Arrange: a completed job with exactly `count` items on a fresh
/// file-backed fixture; returns the fixture, credential, and job handle.
fn completed_job_with_item_count(count: usize) -> (JobFixture, String, String) {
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

/// GUI desktop path at the 51 boundary, plus the 0-limit default page.
fn assert_gui_51_boundary_pages(ctx: &JobContext<'_>) {
    let (fx, job_id) = (ctx.fx, ctx.job_id);
    let gui_page1 = commands_impl::get_scan_job_report(&fx.state, job_id.to_string(), 50, None)
        .expect("gui page 1");
    assert_eq!(gui_page1.items.len(), 50);
    assert_eq!(gui_page1.next_cursor.as_deref(), Some("50"));
    assert_eq!(gui_page1.total_item_count.0, 51);
    let gui_page2 = commands_impl::get_scan_job_report(
        &fx.state,
        job_id.to_string(),
        50,
        Some("50".to_string()),
    )
    .expect("gui page 2");
    assert_eq!(gui_page2.items.len(), 1);
    assert_eq!(gui_page2.next_cursor, None);
    assert_eq!(gui_page2.total_item_count.0, 51);

    let gui_default = commands_impl::get_scan_job_report(&fx.state, job_id.to_string(), 0, None)
        .expect("gui default-limit page");
    assert_eq!(gui_default.items.len(), 50);
    assert_eq!(gui_default.next_cursor.as_deref(), Some("50"));
}

/// MCP service path at the 51 boundary over the same store.
fn assert_mcp_51_boundary_pages(ctx: &JobContext<'_>) {
    let mcp_page1 = fetch_report_page(
        ctx.fx,
        ctx.credential,
        serde_json::json!({ "job_id": ctx.job_id, "limit": 50 }),
    );
    assert_eq!(mcp_page1["items"].as_array().expect("mcp page1").len(), 50);
    assert_eq!(mcp_page1["next_cursor"], "50");
    assert_eq!(mcp_page1["total_item_count"], "51");
    let mcp_page2 = fetch_report_page(
        ctx.fx,
        ctx.credential,
        serde_json::json!({ "job_id": ctx.job_id, "limit": 50, "cursor": "50" }),
    );
    assert_eq!(mcp_page2["items"].as_array().expect("mcp page2").len(), 1);
    assert_eq!(mcp_page2["next_cursor"], serde_json::Value::Null);
}

/// Exactly 50 items: page 1 is also the last page.
fn assert_exactly_50_page(ctx: &JobContext<'_>) {
    let (fx, job_id) = (ctx.fx, ctx.job_id);
    let only_page = commands_impl::get_scan_job_report(&fx.state, job_id.to_string(), 50, None)
        .expect("exactly-50 page");
    assert_eq!(only_page.items.len(), 50);
    assert_eq!(only_page.next_cursor, None);
    assert_eq!(only_page.total_item_count.0, 50);
}

/// Real-path 51-item boundary: through the actual desktop pagination and
/// store (GUI command + MCP report tool), page 1 holds 50 items with
/// `next_cursor = "50"` and page 2 holds the last item with no cursor;
/// an exactly-50 report ends on page 1.
#[test]
fn report_pages_at_51_item_boundary_and_exactly_50() {
    let (fx, credential, job_id) = completed_job_with_item_count(51);
    let ctx = JobContext {
        fx: &fx,
        credential: &credential,
        job_id: &job_id,
    };
    assert_gui_51_boundary_pages(&ctx);
    assert_mcp_51_boundary_pages(&ctx);

    let (fx50, credential50, job_id50) = completed_job_with_item_count(50);
    let ctx50 = JobContext {
        fx: &fx50,
        credential: &credential50,
        job_id: &job_id50,
    };
    assert_exactly_50_page(&ctx50);
}

/// Arrange: inflate the committed metadata total to 10 while the items
/// file still holds the canned 3 items (a truncated report store).
fn inflate_metadata_total(fx: &JobFixture) {
    let metadata_text = std::fs::read_to_string(&fx.job_path).expect("metadata readable");
    let mut metadata: serde_json::Value =
        serde_json::from_str(&metadata_text).expect("metadata parses");
    metadata["jobs"][0]["total_item_count"] = serde_json::json!(10);
    std::fs::write(
        &fx.job_path,
        serde_json::to_string_pretty(&metadata).expect("serialize"),
    )
    .expect("metadata writable");
}

/// A short page (fewer items than the requested limit) against metadata
/// claiming more items must end pagination with a null cursor on BOTH the
/// GUI and MCP paths — re-emitting `offset + len` would loop a client
/// forever (the follow-up page is empty at the same offset).
#[test]
fn short_page_against_inflated_total_has_null_next_cursor_on_gui_and_mcp() {
    let mut fx = make_job_fixture(canned_runner());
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

    inflate_metadata_total(&fx);

    let gui_page = commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 50, None)
        .expect("gui short page");
    assert_eq!(gui_page.items.len(), 3);
    assert_eq!(gui_page.total_item_count.0, 10);
    assert_eq!(
        gui_page.next_cursor, None,
        "GUI short page must not emit a cursor"
    );

    let mcp_page = fetch_report_page(
        &fx,
        &credential,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    assert_eq!(mcp_page["items"].as_array().expect("mcp items").len(), 3);
    assert_eq!(mcp_page["total_item_count"], "10");
    assert_eq!(
        mcp_page["next_cursor"],
        serde_json::Value::Null,
        "MCP short page must not emit a cursor: {mcp_page}"
    );
}

/// Guard for the drive-relative canary: renames it into a stash TempDir
/// on drop, whose own cleanup then deletes it.
struct CanaryGuard {
    canary: std::path::PathBuf,
    stash: tempfile::TempDir,
}

impl Drop for CanaryGuard {
    fn drop(&mut self) {
        let _ = std::fs::rename(&self.canary, self.stash.path().join("canary.json"));
    }
}

/// The current drive prefix, derived at runtime (no drive literal in source).
fn current_drive_prefix() -> String {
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
fn plant_drive_canary(request: &DriveCanaryRequest<'_>) -> (std::path::PathBuf, CanaryGuard) {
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
fn assert_drive_id_not_found_like_unknown(check: &UnknownHandleCheck<'_>) {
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

/// Drive-relative job ids: a caller-supplied id shaped like a
/// drive-relative path must be indistinguishable from an unknown handle —
/// in particular a malformed canary planted where the OLD path join would
/// resolve it must NOT surface as a parse/persist failure (that oracle
/// distinguishes missing from unparseable foreign files). The canary is
/// planted on the current drive (derived at runtime; no drive literal in
/// source) and removed on drop.
#[test]
fn drive_relative_report_id_is_not_found_like_unknown_handle() {
    let cwd = std::env::current_dir().expect("current dir");
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    );
    let drive_relative_id = format!("{}probe-{unique}", current_drive_prefix());
    let (_canary_path, _canary) = plant_drive_canary(&DriveCanaryRequest {
        cwd: &cwd,
        drive_relative_id: &drive_relative_id,
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let jobs = sweeper_desktop::jobs::JobStore::with_path(dir.path().join("daemon-jobs.json"));
    assert_drive_id_not_found_like_unknown(&UnknownHandleCheck {
        jobs: &jobs,
        drive_id: &drive_relative_id,
    });
}

/// Arrange: rewrite the committed metadata as Cancelled with zero items,
/// leaving the items file orphaned on disk.
fn cancel_committed_metadata(fx: &JobFixture) {
    let metadata_text = std::fs::read_to_string(&fx.job_path).expect("metadata readable");
    let mut metadata: serde_json::Value =
        serde_json::from_str(&metadata_text).expect("metadata parses");
    metadata["jobs"][0]["status"] = serde_json::json!("cancelled");
    metadata["jobs"][0]["total_item_count"] = serde_json::json!(0);
    std::fs::write(
        &fx.job_path,
        serde_json::to_string_pretty(&metadata).expect("serialize"),
    )
    .expect("metadata writable");
}

/// Orphan items: if an items write lands but the terminal
/// metadata write fails, a later Cancelled record (zero items in metadata)
/// must NOT resurrect the orphaned disk items. Disk items are served only
/// for a committed Completed job; the same file serves normally while the
/// committed status is Completed.
#[test]
fn orphaned_disk_items_are_not_served_for_cancelled_job() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );
    let completed_page = store_report_page(StoreReportPageRequest {
        jobs: &fx.jobs,
        job_id: &job_id,
        pairing_id: None,
        offset: 0,
        limit: 50,
    })
    .expect("completed page");
    assert_eq!(completed_page.items.len(), 3);
    assert_eq!(completed_page.total_item_count, 3);

    cancel_committed_metadata(&fx);

    let reopened = sweeper_desktop::jobs::JobStore::with_path(fx.job_path.clone());
    let orphan_page = store_report_page(StoreReportPageRequest {
        jobs: &reopened,
        job_id: &job_id,
        pairing_id: None,
        offset: 0,
        limit: 50,
    })
    .expect("cancelled page");
    assert_eq!(
        orphan_page.job.status,
        sweeper_desktop::jobs::JobStatus::Cancelled
    );
    assert!(
        orphan_page.items.is_empty(),
        "orphaned disk items must not surface for a Cancelled job"
    );
    assert_eq!(orphan_page.total_item_count, 0);
}

/// Arrange: append one corrupt (non-JSON) trailing line to the sole
/// per-job items file of the completed canned job in `fx`.
fn append_corrupt_items_tail(fx: &JobFixture) {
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
fn assert_page_one_ignores_corrupt_tail(ctx: &JobContext<'_>) {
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

/// Page-only reads: items are stored one JSON object per line
/// and a page read deserializes only its own window — a corrupt trailing
/// line beyond the requested page (and beyond the metadata item count)
/// must not break page 1.
#[test]
fn corrupt_trailing_items_line_beyond_page_does_not_break_page_one() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let started = start_profile_scan(&fx, &credential, "full");
    let job_id = assert_started_full_handle(&started);
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    append_corrupt_items_tail(&fx);
    let ctx = JobContext {
        fx: &fx,
        credential: &credential,
        job_id: &job_id,
    };
    assert_page_one_ignores_corrupt_tail(&ctx);
}
