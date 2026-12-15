//! Gate F profile scan jobs — cancellation theme (#193): cancelling a
//! running job through MCP (honored, and idempotent after the terminal
//! state), cross-principal cancellation denial, and GUI-side cancel
//! over the shared store (including the watcher-thread path when the
//! runner emits no progress). Lifecycle, deduplication, profile
//! steering, retention, and request-id gating live in
//! `tests/gate_f_daemon_jobs.rs`; report pagination lives in
//! `tests/gate_f_daemon_jobs_reports.rs`; shared helpers live in the
//! themed `common::jobfix_*` modules. The scan runner is injected by
//! the fixture, so no real path is ever scanned.

mod common;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use common::*;
use sweeper_desktop::commands_impl;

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
