//! Gate F daemon lifecycle (#201): retention purge retires per-job
//! items files on disk, the daemon binary exposes dry-run autostart
//! planning, a real daemon restart marks leftover active jobs
//! Interrupted (audited, never resumed), and the NSIS hooks register /
//! unregister autostart exactly once each way. Scheduler-touching
//! paths are never exercised against the real user scheduler here —
//! autostart unit tests drive a fake runner instead.

mod common;

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use sweeper_core::settings::SweeperSettings;
use sweeper_desktop::jobs::{
    config_fingerprint, profile_by_name, retention_secs, CreateJobParams, FinishJobParams,
    JobError, JobOutcome, JobProgress, JobStatus, JobStore, StoredReportItem,
};

const DAY: u64 = 86_400;

fn completed_file_job(store: &JobStore, now: u64) -> String {
    let (job, _) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-1".to_string(),
            principal_name: "Host".to_string(),
            profile: profile_by_name("full").expect("profile"),
            fingerprint: config_fingerprint("full", &SweeperSettings::default()),
            now_unix_secs: now,
        })
        .expect("create");
    store.mark_running(&job.job_id, now).expect("running");
    store
        .finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items: vec![StoredReportItem {
                    item_id: "item-1".to_string(),
                    category: "user-temp".to_string(),
                    label: "Temp".to_string(),
                    risk: sweeper_core::Risk::Safe,
                    size_bytes: 10,
                    reason_codes: vec!["eligible".to_string()],
                    eligible: true,
                    local_path: "fixture.tmp".to_string(),
                    target_root: String::new(),
                    mtime_unix_secs: None,
                    file_identity: None,
                    worktree_repository_path: None,
                    worktree_branch: None,
                    worktree_head_oid: None,
                }],
            },
            progress: JobProgress::default(),
            now_unix_secs: now,
        })
        .expect("finish");
    job.job_id
}

fn items_file_for(jobs_path: &Path, job_id: &str) -> PathBuf {
    jobs_path
        .parent()
        .expect("jobs parent")
        .join("daemon-jobs-items")
        .join(format!("{job_id}.ndjson"))
}

/// Retention purge on the file backend: metadata, decisions, and the
/// on-disk items file all expire; an orphaned items file with no
/// metadata job retires too; a recent job and its items stay.
#[test]
fn file_backed_purge_retires_items_files_and_keeps_recent_job() {
    let dir = tempfile::tempdir().expect("tempdir");
    let jobs_path = dir.path().join("daemon-jobs.json");
    let store = JobStore::with_path(jobs_path.clone());
    let old_job = completed_file_job(&store, 1000);
    let old_items = items_file_for(&jobs_path, &old_job);
    assert!(old_items.exists(), "items file written at finish");

    // Orphan: items file whose job metadata was never recorded.
    let orphan_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let orphan = items_file_for(&jobs_path, orphan_id);
    std::fs::create_dir_all(orphan.parent().expect("items dir")).expect("mkdir");
    std::fs::write(&orphan, b"{}\n").expect("seed orphan");

    let recent_job = completed_file_job(&store, 1000 + 20 * DAY);
    let recent_items = items_file_for(&jobs_path, &recent_job);

    let report = store
        .purge_expired(1000 + 31 * DAY, retention_secs(30))
        .expect("purge");
    assert_eq!(report.purged_jobs, 1, "{report:?}");
    assert!(!old_items.exists(), "expired items file retired");
    assert!(!orphan.exists(), "orphaned items file retired");
    assert!(recent_items.exists(), "recent items file kept");
    assert_eq!(store.get(&old_job, None).err(), Some(JobError::NotFound));
    assert_eq!(
        store.get(&recent_job, None).expect("recent kept").status,
        JobStatus::Completed
    );
}

/// `--autostart-plan` is a pure dry run: prints the validated plan and
/// exits without serving (and without touching the scheduler).
#[test]
fn daemon_binary_autostart_plan_prints_and_exits() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .arg("--autostart-plan")
        .output()
        .expect("run daemon --autostart-plan");
    assert!(output.status.success(), "exit: {:?}", output.status);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("SweeperDaemon"),
        "plan names the task: {stdout}"
    );
    assert!(
        stdout.contains("sweeper-daemon.exe"),
        "plan names the daemon executable: {stdout}"
    );
}

/// Spawn the real daemon binary over a seeded jobs file and wait (with
/// a bounded budget) for its startup line, mirroring
/// `gate_f_daemon_binary`'s reader-thread discipline.
fn spawn_daemon(state_path: &Path) -> std::process::Child {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .env("SWEEPER_DAEMON_STATE", state_path)
        .env("SWEEPER_DAEMON_PORT", "0")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn daemon");
    let stdout = child.stdout.take().expect("stdout piped");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = tx.send(line);
        }
    });
    match rx.recv_timeout(std::time::Duration::from_secs(15)) {
        Ok(line) => {
            assert!(
                line.contains("sweeper-daemon listening on"),
                "startup line: {line:?}"
            );
            child
        }
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("daemon did not print its startup line: {error}");
        }
    }
}

/// Real daemon restart over a jobs file with an active job: the job is
/// marked Interrupted (never resumed) and the interruption is audited
/// in the same store a later GUI audit review reads.
#[test]
fn daemon_binary_startup_marks_active_job_interrupted_and_audited() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    let jobs_path = JobStore::path_for_state_path(&state_path);
    let seeder = JobStore::with_path(jobs_path.clone());
    let (job, _) = seeder
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-1".to_string(),
            principal_name: "Host".to_string(),
            profile: profile_by_name("full").expect("profile"),
            fingerprint: config_fingerprint("full", &SweeperSettings::default()),
            now_unix_secs: 1000,
        })
        .expect("seed job");
    seeder.mark_running(&job.job_id, 1000).expect("running");
    drop(seeder);

    let mut child = spawn_daemon(&state_path);
    let _ = child.kill();
    let _ = child.wait();

    let reopened = JobStore::with_path(jobs_path);
    let swept = reopened.get(&job.job_id, None).expect("swept job");
    assert_eq!(swept.status, JobStatus::Interrupted);
    let entries = reopened.audit_review_entries().expect("audit entries");
    assert!(
        entries
            .iter()
            .any(|e| e.event == "scan_job_interrupted" && e.job_id == job.job_id),
        "interruption audited: {entries:?}"
    );
}

/// The NSIS hooks file wires exactly the install/uninstall autostart
/// verbs, with no elevation and no foreign-task operations.
#[test]
fn nsis_hooks_register_and_unregister_autostart() {
    let hooks_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("windows/hooks.nsh");
    let hooks = std::fs::read_to_string(&hooks_path).expect("read hooks.nsh");
    assert!(hooks.contains("NSIS_HOOK_POSTINSTALL"), "{hooks}");
    assert!(hooks.contains("NSIS_HOOK_PREUNINSTALL"), "{hooks}");
    assert!(hooks.contains("--register-autostart"), "{hooks}");
    assert!(hooks.contains("--unregister-autostart"), "{hooks}");
    assert!(!hooks.contains("HKLM\\"), "never machine-wide: {hooks}");
    assert!(
        !hooks.contains("WriteRegStr HKLM"),
        "never machine-wide: {hooks}"
    );
    assert!(
        !hooks.contains("/RU "),
        "never an elevated run level: {hooks}"
    );
    // Round 4 (#201): an upgrade that stopped the daemon for the
    // file replacement must restart it in POSTINSTALL (after a
    // successful registration) instead of leaving it down until the
    // next logon. PREINSTALL records whether the daemon was running
    // (Restart Manager probe); POSTINSTALL restarts only then, and
    // the uninstall path never restarts.
    assert!(
        hooks.contains("SweeperDaemonWasRunning"),
        "running-state probe result: {hooks}"
    );
    assert!(
        hooks.contains("RmGetList"),
        "Restart Manager probe: {hooks}"
    );
    let postinstall = hooks
        .split("NSIS_HOOK_POSTINSTALL")
        .nth(1)
        .expect("postinstall macro")
        .split("NSIS_HOOK_PREUNINSTALL")
        .next()
        .expect("postinstall section");
    assert!(
        postinstall.contains("Exec `\"$INSTDIR\\sweeper-daemon.exe\"`"),
        "postinstall restarts the daemon: {postinstall}"
    );
    let preuninstall = hooks
        .split("NSIS_HOOK_PREUNINSTALL")
        .nth(1)
        .expect("preuninstall macro");
    assert!(
        !preuninstall.contains("Exec `\"$INSTDIR\\sweeper-daemon.exe\"`"),
        "uninstall stays stop-only, never restarts: {preuninstall}"
    );
}
