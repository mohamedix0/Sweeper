//! Job-fixture canned reports and report-page arrangement/assertions
//! (#193): the canned scan shapes, the direct store report-page read, and
//! the minimized-page assertions for the reports/retention suites.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::daemon_pairing::*;
use super::jobfix_daemon::structured;
use super::jobfix_paths::*;
use sweeper_core::scanner::{ScanItem, ScanReport, TargetScanResult};
use sweeper_core::{Risk, Tier};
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
