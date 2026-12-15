//! Scan-worker machinery for the daemon service: spawn-failure
//! retention, the cancel registry guards, the cancellation watcher,
//! and the worker body that runs the scanner and records the terminal
//! outcome. Split out of `service` (which keeps the request surface).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sweeper_core::scanner::{ScanError, ScanProgressCallback, ScanReport};
use sweeper_core::settings::SweeperSettings;

use crate::jobs::{FinishJobParams, JobOutcome, JobProgress, JobStore, WORKTREES_ONLY_PROFILE};

use super::service::ScanRunner;
use super::target_roots::completed_report;
use super::worktree_items::completed_worktree_report;

/// Record the terminal outcome for a job whose worker thread could not be
/// spawned by retaining it in memory ONLY: this runs on the start-request
/// thread, which must return the persisted job handle within the caller's
/// deadline even when the store is failing — a durable retry here could
/// stall the request for seconds. Polling reaches the terminal `Failed`
/// state through the retained overlay, dedupe never resurrects the dead
/// handle, and the existing flush-on-next-operation / recovery flush
/// reconciles it durably once the store recovers.
pub(crate) fn record_spawn_failure(jobs: &JobStore, job_id: &str, now_unix_secs: u64) {
    jobs.retain_spawn_failure(job_id, now_unix_secs);
}

/// Releases one cancel-registry entry on drop, including panic unwinds,
/// so a dead worker can never leave its handle registered.
pub(crate) struct CancelRegistryGuard {
    pub(crate) cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    pub(crate) job_id: String,
}

impl Drop for CancelRegistryGuard {
    fn drop(&mut self) {
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.job_id);
    }
}

/// Raises the watcher stop flag and joins the watcher on drop, including
/// panic unwinds, so the watcher can never outlive its worker polling
/// the store forever.
pub(crate) struct WatcherGuard {
    pub(crate) stop: Arc<AtomicBool>,
    pub(crate) handle: Option<std::thread::JoinHandle<()>>,
}

impl WatcherGuard {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

pub(crate) struct ScanWorker<'a> {
    pub(crate) job_id: &'a str,
    pub(crate) jobs: Arc<JobStore>,
    pub(crate) runner: &'a ScanRunner,
    pub(crate) settings: &'a SweeperSettings,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) now: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Profile wire name: `worktrees-only` runs Git discovery
    /// instead of the target scanner (#197).
    pub(crate) profile_name: &'a str,
}

/// How often the cancellation watcher re-reads the persisted cancel flag
/// while a worker runs. Short enough that a GUI cancel lands promptly even
/// during progress-silent scanner stretches; long enough that the shared
/// (file-locked) reload stays cheap.
const CANCEL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Spawn the independent cancellation watcher for one worker: it polls the
/// persisted `cancelRequested` flag on its own cadence and sets the
/// scanner's cancellation flag, so a GUI-side cancel in another process is
/// honored even while the scanner emits no progress callbacks (e.g. during
/// stale-project discovery). The watcher stops when `stop` is raised after
/// the runner returns; spawn failure simply leaves the progress-callback
/// poll (below) as the fallback path.
fn spawn_cancellation_watcher(
    jobs: Arc<JobStore>,
    job_id: String,
    cancel_flag: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("sweeper-cancel-watch".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if jobs.is_cancel_requested(&job_id) {
                    cancel_flag.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(CANCEL_POLL_INTERVAL);
            }
        })
        .ok()
}

/// Worker body: mark running, scan with progress persisted per callback,
/// then record the terminal outcome. The persisted cancel flag is polled
/// on every (already throttled) progress callback as a fast path, and
/// independently by a watcher thread at [`CANCEL_POLL_INTERVAL`] so a
/// GUI-side cancel in another process is honored at the next safe boundary
/// even during progress-silent stretches.
pub(crate) fn run_scan_worker(worker: ScanWorker<'_>) {
    let now_fn = Arc::clone(&worker.now);
    // Best-effort Queued -> Running: if this write is dropped transiently
    // progress callbacks still land (`update_progress` accepts any active
    // state, Queued included, and its first landed snapshot promotes the
    // job to Running) and the terminal finish records the outcome — a
    // dropped mark_running must never abort the scan, so the discard is
    // deliberate here.
    let _ = worker.jobs.mark_running(worker.job_id, now_fn());
    let jobs = Arc::clone(&worker.jobs);
    let job_id = worker.job_id.to_string();
    let cancel_flag = Arc::clone(&worker.cancel);
    let cb_now = Arc::clone(&now_fn);
    // In-hand copy of the latest progress (`None` until a progress
    // callback fires): the terminal snapshot `summarize_outcome`
    // prefers, because the final callback's persist write may have
    // been dropped transiently while this copy still advanced.
    let last_progress: Arc<Mutex<Option<JobProgress>>> = Arc::new(Mutex::new(None));
    let cb_last_progress = Arc::clone(&last_progress);
    let progress_cb: ScanProgressCallback = Arc::new(move |progress| {
        if jobs.is_cancel_requested(&job_id) {
            cancel_flag.store(true, Ordering::Relaxed);
        }
        let mapped = JobProgress {
            completed_targets: progress.completed_targets,
            total_targets: progress.total_targets,
            scanned_items: progress.scanned_items,
            scanned_bytes: progress.scanned_bytes,
            current_target_name: progress.current_target_name.clone(),
        };
        *cb_last_progress.lock().unwrap_or_else(|e| e.into_inner()) = Some(mapped.clone());
        let _ = jobs.update_progress(&job_id, mapped, cb_now());
    });
    let watcher_stop = Arc::new(AtomicBool::new(false));
    // Drop-guard owns the watcher: its stop flag is raised and the thread
    // joined on every path out of this function (panic included), not
    // only on the happy path below.
    let mut watcher = WatcherGuard {
        stop: Arc::clone(&watcher_stop),
        handle: spawn_cancellation_watcher(
            Arc::clone(&worker.jobs),
            worker.job_id.to_string(),
            Arc::clone(&worker.cancel),
            Arc::clone(&watcher_stop),
        ),
    };
    // Worktrees Only (#197) runs Git discovery instead of the target
    // scanner; every other profile keeps the runner path below. A
    // panicking runner must be converted into the ordinary terminal
    // failure path below (watcher stop, bounded finish, registry release
    // by the spawner's guard) instead of unwinding past all of it and
    // stranding the job active. The panic payload is deliberately NOT
    // read: it can carry local detail that must never be persisted or
    // surfaced, and `summarize_outcome` maps every `Targets` error to
    // the fixed `scan_failed` reason.
    let (outcome, final_progress) = if worker.profile_name == WORKTREES_ONLY_PROFILE {
        worktree_terminal_outcome(&worker)
    } else {
        let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (worker.runner)(
                worker.settings,
                Arc::clone(&worker.cancel),
                Some(progress_cb),
            )
        })) {
            Ok(result) => result,
            Err(_) => Err(ScanError::Targets("scan runner panicked".to_string())),
        };
        let in_hand_progress = last_progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        summarize_outcome(&worker.jobs, worker.job_id, result, in_hand_progress)
    };
    watcher.stop_and_join();
    // Bounded retry/backoff on the terminal write happens HERE, inside the
    // worker, before ownership (the cancel registry entry) is released by
    // the spawner. If every attempt still fails transiently, the store
    // retains the outcome in memory — polling reaches the terminal state
    // and dedupe will not resurrect this handle.
    let _ = worker.jobs.finish_with_retry(FinishJobParams {
        job_id: worker.job_id,
        outcome,
        progress: final_progress,
        now_unix_secs: now_fn(),
    });
}

/// Worktrees Only terminal outcome (#197): discovery over the
/// configured `git_worktree_roots` (already inside `settings`),
/// projected to Safe Merged report items. Cancellation is honored
/// before and after the bounded discovery pass.
fn worktree_terminal_outcome(worker: &ScanWorker<'_>) -> (JobOutcome, JobProgress) {
    if worker.cancel.load(Ordering::Relaxed) || worker.jobs.is_cancel_requested(worker.job_id) {
        return (JobOutcome::Cancelled, JobProgress::default());
    }
    // #215: activity evidence is evaluated against this worker's
    // injected clock and the sanitized inactivity threshold from
    // settings, never the wall clock inside core logic.
    let inspection_config = sweeper_core::git_worktrees::GitInspectionConfig {
        worktree_inactivity_days: worker.settings.worktree_inactivity_days,
        activity_now_unix_secs: Some((worker.now)()),
        ..sweeper_core::git_worktrees::GitInspectionConfig::default()
    };
    let discovery = sweeper_core::git_worktrees::discover_worktrees_in_roots_cancellable(
        &worker.settings.git_worktree_roots,
        &inspection_config,
        &worker.cancel,
    );
    if worker.cancel.load(Ordering::Relaxed) || worker.jobs.is_cancel_requested(worker.job_id) {
        return (JobOutcome::Cancelled, JobProgress::default());
    }
    let report = completed_worktree_report(&discovery);
    let progress = JobProgress {
        completed_targets: 1,
        total_targets: 1,
        scanned_items: report.items.len() as u64,
        scanned_bytes: report.items.iter().map(|item| item.size_bytes).sum(),
        current_target_name: Some("Git worktree".to_string()),
    };
    let _ = worker
        .jobs
        .update_progress(worker.job_id, progress.clone(), (worker.now)());
    (
        JobOutcome::Completed {
            categories: report.categories,
            items: report.items,
        },
        progress,
    )
}

pub(crate) fn summarize_outcome(
    jobs: &JobStore,
    job_id: &str,
    result: Result<ScanReport, ScanError>,
    in_hand_progress: Option<JobProgress>,
) -> (JobOutcome, JobProgress) {
    // Prefer the worker's in-hand latest progress whenever a callback
    // supplied one: the final callback's persist write may have failed
    // transiently, and a recovered reread would then return the older
    // persisted snapshot and strand the newer progress. Only scans
    // that emitted no progress fall back to the persisted record
    // (internal worker read: no flush-at-start, see
    // `get_without_flush`); if that reread also fails, default.
    let progress = match in_hand_progress {
        Some(progress) => progress,
        None => match jobs.get_without_flush(job_id, None) {
            Ok(job) => job.progress,
            Err(_) => JobProgress::default(),
        },
    };
    match result {
        Ok(report) => {
            let completed = completed_report(&report);
            (
                JobOutcome::Completed {
                    categories: completed.categories,
                    items: completed.items,
                },
                progress,
            )
        }
        Err(ScanError::Cancelled) => (JobOutcome::Cancelled, progress),
        Err(ScanError::Targets(_)) => (JobOutcome::Failed("scan_failed"), progress),
    }
}
