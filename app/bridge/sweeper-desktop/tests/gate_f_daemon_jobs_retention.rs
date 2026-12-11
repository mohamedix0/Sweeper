//! Gate F profile scan job retention (#193): durable-store integrity
//! reads — service-restart durability, metadata-vs-items parity
//! (inflated totals, orphaned disk items), drive-relative handle
//! validation, and page-only reads past a corrupt items tail. The
//! pagination/boundary/minimization theme lives in
//! `tests/gate_f_daemon_jobs_reports.rs`; the lifecycle theme lives in
//! `tests/gate_f_daemon_jobs.rs`; shared helpers live in the themed
//! `common::jobfix_*` modules (paths, runners, daemon calls, reports,
//! retention, canary), re-exported through `common`.

mod common;

use std::sync::Arc;

use common::*;
use sweeper_desktop::commands_impl;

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

/// Metadata claiming more items than the items file holds (inflated
/// total) is a truncated/corrupt store (#193 CR): an in-range page must
/// fail closed on BOTH the GUI and MCP paths instead of presenting the
/// short read as a legitimate final page. (The null-cursor rule for a
/// genuinely short page — file consistent with metadata — stays covered
/// by `next_report_cursor_is_null_for_short_or_empty_pages`.)
#[test]
fn short_page_against_inflated_total_fails_closed_on_gui_and_mcp() {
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

    let gui_result = commands_impl::get_scan_job_report(&fx.state, job_id.clone(), 50, None);
    assert_eq!(
        gui_result.err(),
        Some(sweeper_contract::ContractError::Internal {
            reason: "failed to persist scan jobs".into()
        }),
        "GUI must fail closed on the truncated store"
    );

    let (status, mcp_body) = call_tool_args(
        fx.addr,
        Some(&credential),
        GET_REPORT_TOOL,
        serde_json::json!({ "job_id": job_id, "limit": 50 }),
    );
    assert_eq!(status, 500, "mcp body: {mcp_body}");
    assert_eq!(
        mcp_body["error"]["code"], -32603,
        "MCP must fail closed on the truncated store: {mcp_body}"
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
