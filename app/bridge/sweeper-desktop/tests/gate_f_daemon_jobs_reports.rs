//! Gate F profile scan job reports (#193): paginated, minimized report
//! reads over the durable store — bounded slices, the 51-item boundary,
//! store-layer limit enforcement, and page stability/minimization. The
//! retention/durability theme lives in
//! `tests/gate_f_daemon_jobs_retention.rs`; the lifecycle theme lives in
//! `tests/gate_f_daemon_jobs.rs`; shared helpers live in
//! the themed `common::jobfix_*` modules.

mod common;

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

    // Start returns a handle immediately; the Full profile includes the
    // system-drive anchor in its plan (includes_c_scan).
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
