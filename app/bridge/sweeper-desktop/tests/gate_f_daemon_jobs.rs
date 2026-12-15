//! Gate F profile scan jobs (#193): a paired host starts an authorized
//! cleanup profile by name and the scan runs as a durable background
//! job — start authorization/scope and request-id gating,
//! deduplication and terminal-write retention, and profile steering.
//! The cancellation theme (MCP/GUI cancel, watcher path, cross-principal
//! cancel denial) lives in `tests/gate_f_daemon_jobs_cancel.rs`; the
//! report theme (pagination/minimization/boundaries) lives in
//! `tests/gate_f_daemon_jobs_reports.rs`; shared helpers live in
//! the themed `common::jobfix_*` modules. The scan runner is injected by the fixture,
//! so no real path is ever scanned.

mod common;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use common::*;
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

/// Terminal-write retention (#3): when every bounded `finish` attempt fails
/// transiently, the outcome is retained in memory — polling reaches the
/// terminal state, an equivalent start does NOT resurrect the dead handle,
/// and once the store recovers the retained outcomes flush to disk.
/// Recovery is proven two ways: first via a
/// normal status poll with NO manual flush call (the flush-at-start of
/// job operations), then via an explicit manual flush for a third job.
/// Pending-count assertions poll with a bounded deadline so a late
/// worker retry cannot flake the verdict.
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

/// MCP request-id validation (#193 CR): a `tools/call` envelope whose id is
/// missing, null, or a non-string/non-integer value is rejected with
/// JSON-RPC `-32600` BEFORE any job handler runs — no durable job is created
/// and no cancellation is applied. Valid string and integer ids keep working.
#[test]
fn tool_call_with_invalid_request_id_is_rejected_before_any_job_work() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_paired_host(&fx);
    let auth = format!("Bearer {credential}");
    let headers: Vec<(&str, &str)> = vec![("Authorization", &auth)];
    let post_raw = |body: &str| http_post(fx.addr, "/mcp", body, &headers);

    let start_params = r#"{"name":"sweeper_start_profile_scan","arguments":{"profile":"full"}}"#;
    for (label, id_fragment) in [
        ("null id", r#""id":null,"#),
        ("missing id", ""),
        ("boolean id", r#""id":true,"#),
        ("array id", r#""id":[1],"#),
    ] {
        let body = format!(
            r#"{{"jsonrpc":"2.0",{id_fragment}"method":"tools/call","params":{start_params}}}"#
        );
        let (status, response) = post_raw(&body);
        assert_eq!(status, 200, "{label} start body: {response}");
        assert_eq!(
            response["error"]["code"], -32600,
            "{label} start must be invalid_request: {response}"
        );
        assert_eq!(
            response["id"],
            serde_json::Value::Null,
            "{label}: {response}"
        );
        assert!(
            fx.jobs.list().expect("list jobs").is_empty(),
            "{label} start must not create a durable job: {response}"
        );
    }

    // Valid string id starts a job; integer id echoes back unchanged.
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":"req-string","method":"tools/call","params":{start_params}}}"#
    );
    let (status, response) = post_raw(&body);
    assert_eq!(status, 200, "string-id start body: {response}");
    assert_eq!(response["id"], "req-string");
    let job_id = structured(&response)["job_id"]
        .as_str()
        .expect("job_id")
        .to_string();
    assert_eq!(
        poll_until_terminal(fx.addr, &credential, &job_id)["status"],
        "completed"
    );

    // Cancel with a missing id is rejected before the handler: job unchanged.
    let cancel_params =
        format!(r#"{{"name":"sweeper_cancel_scan_job","arguments":{{"job_id":"{job_id}"}}}}"#);
    let body = format!(r#"{{"jsonrpc":"2.0","method":"tools/call","params":{cancel_params}}}"#);
    let (status, response) = post_raw(&body);
    assert_eq!(status, 200, "missing-id cancel body: {response}");
    assert_eq!(
        response["error"]["code"], -32600,
        "missing-id cancel must be invalid_request: {response}"
    );
    let polled = poll_until_terminal(fx.addr, &credential, &job_id);
    assert_eq!(polled["status"], "completed");
    assert_eq!(polled["cancel_requested"], false);

    // Integer id cancel works and echoes the integer back.
    let body =
        format!(r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{cancel_params}}}"#);
    let (status, response) = post_raw(&body);
    assert_eq!(status, 200, "int-id cancel body: {response}");
    assert_eq!(response["id"], 7);
    assert_eq!(structured(&response)["job_id"], job_id.as_str());
}
