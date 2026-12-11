//! Durable job store core: backend state, locked load-modify-save
//! transactions, and the job lifecycle operations (create/read/list,
//! progress, cancel request, terminal finish, startup sweep). Pending
//! terminal retention lives in `pending`, per-job items reads in `items`,
//! and the daemon singleton guard in `singleton`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::pairing::{
    acquire_file_lock, load_json_from_path, persist_json, persist_text, random_hex,
};

use super::model::{
    CancelJobRequest, CreateJobParams, FinishJobParams, JobError, JobOutcome, JobProgress,
    JobStatus, StoredJob, StoredReportItem,
};
use super::pending::{apply_pending_overlay, PendingTerminal};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct JobAuditEvent {
    pub(crate) ts_unix_secs: u64,
    pub(crate) event: String,
    pub(crate) job_id: String,
    pub(crate) pairing_id: String,
    /// Item the event concerns (#194 decision/execution outcomes).
    #[serde(default)]
    pub(crate) item_id: Option<String>,
    /// Per-item outcome label when the event records one (`deleted`,
    /// `skipped:<reason>`, `failed:<reason>`).
    #[serde(default)]
    pub(crate) outcome: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct JobsState {
    #[serde(default)]
    pub(crate) jobs: Vec<StoredJob>,
    #[serde(default)]
    pub(crate) audit: Vec<JobAuditEvent>,
    /// Report items by job id. In-memory backends keep them here; for the
    /// file backend this map is scratch within one locked operation (the
    /// finishing job's items for writes) and is never serialized into the
    /// metadata file — items are persisted to their per-job NDJSON files
    /// instead, and page reads stream only the requested lines from disk.
    #[serde(default, skip)]
    pub(crate) items_by_job: HashMap<String, Vec<StoredReportItem>>,
    /// Per-item agent/local decisions (#194). Append-only; effective
    /// decisions are derived fail-closed (reject/hold wins).
    #[serde(default)]
    pub(crate) item_decisions: Vec<super::decisions::StoredItemDecision>,
    /// Decision-submission idempotency records (#194).
    #[serde(default)]
    pub(crate) decision_submissions: Vec<super::decisions::DecisionSubmissionRecord>,
    /// Execution claims/results for idempotent replay (#194).
    #[serde(default)]
    pub(crate) executions: Vec<super::decisions::ExecutionRecord>,
    /// Sensitive items awaiting local confirmation (#194). No timeout ever
    /// deletes these; only an explicit local resolution changes them.
    #[serde(default)]
    pub(crate) pending_notifications: Vec<super::decisions::StoredPendingNotification>,
    /// User-only trust policy rules (#194). Written only by GUI commands;
    /// the MCP surface exposes no write operation for this setting.
    #[serde(default)]
    pub(crate) trust_rules: Vec<super::decisions::TrustRule>,
    /// Current plan version per job (#194): starts at 1 on completion and
    /// bumps on every recorded decision submission, local resolution, and
    /// completed execution.
    #[serde(default)]
    pub(crate) plan_versions: Vec<super::decisions::PlanVersionRecord>,
}

/// Bounded terminal-write attempts by a worker before it releases
/// ownership with the outcome retained in memory.
pub(crate) const FINISH_MAX_ATTEMPTS: u32 = 5;

/// Parameters for one locked-state transaction: lock mode and the
/// caller's absolute lock-wait deadline when it carries its original
/// connection deadline. Report-item files are never preloaded here:
/// callers prove metadata ownership inside the locked section first and
/// only then touch that job's items (see `items`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LockedStateContext {
    pub(crate) exclusive: bool,
    pub(crate) lock_deadline: Option<Instant>,
}

/// Parameters for one job-metadata read (the non-`self` arguments of
/// `get_inner`): the handle and owning pairing, the caller's lock
/// deadline when it carries one, and whether a recovered store first
/// flushes retained terminals (`true` for client reads,
/// `false` for internal non-flushing polls).
struct GetJobQuery<'a> {
    job_id: &'a str,
    pairing_id: Option<&'a str>,
    lock_deadline: Option<Instant>,
    flush: bool,
}

/// Parameters for one locked terminal-persist attempt (the non-`self`
/// arguments of `persist_terminal_attempt`).
pub(crate) struct PersistTerminalAttempt<'a> {
    pub(crate) job_id: &'a str,
    pub(crate) outcome: JobOutcome,
    pub(crate) progress: JobProgress,
    pub(crate) now: u64,
    pub(crate) lock_deadline: Option<Instant>,
    /// Whether a retained outcome already existed when the attempt's
    /// pre-read snapshot was taken (then the provisional outcome passed
    /// in already derives from it and needs no lock-side override).
    pub(crate) had_pre_existing: bool,
}

/// Parameters for settling one finished terminal-persist attempt: the
/// job, its provisional retained outcome (selected by the pre-read
/// snapshot at attempt start), and the caller's original lock deadline
/// (when it carries one), which caps every settlement lock wait so a
/// failed attempt never outlives its operation. When the locked
/// transaction selected a different outcome than the provisional one,
/// settlement replaces `retained.outcome` with that lock-selected
/// outcome before retaining on failure.
pub(crate) struct TerminalSettlement<'a> {
    pub(crate) job_id: &'a str,
    pub(crate) retained: PendingTerminal,
    pub(crate) lock_deadline: Option<Instant>,
}

/// Result of one locked terminal-persist attempt: the persist result
/// plus, when the outcome selected INSIDE the exclusive transaction
/// differs from the attempt's provisional outcome, that lock-selected
/// outcome (`None` keeps the provisional). Threaded out of the
/// transaction so a failed write retains exactly what the locked
/// section selected.
pub(crate) struct TerminalPersistOutcome {
    pub(crate) result: Result<(), JobError>,
    pub(crate) selected_override: Option<JobOutcome>,
}

/// The lock-wait deadline for one bounded store check: the caller's
/// original deadline capped at a fresh 250 ms budget, so deadline-less
/// callers keep the store's own window and deadline-carrying callers
/// never start a second one.
fn bounded_lock_deadline(lock_deadline: Option<Instant>) -> Instant {
    let own_deadline = Instant::now() + Duration::from_millis(250);
    lock_deadline.map_or(own_deadline, |deadline| deadline.min(own_deadline))
}

#[derive(Debug)]
pub(crate) enum Backend {
    File(PathBuf),
    Memory(Box<Mutex<JobsState>>),
    Unconfigured,
}

/// Durable job store (file-backed in production, in-memory in tests).
#[derive(Debug)]
pub struct JobStore {
    pub(crate) backend: Backend,
    /// Terminal outcomes retained after a failed durable write, by job id,
    /// behind shared references so metadata reads snapshot outcomes without
    /// deep-copying their report items under the lock.
    pub(crate) pending_terminals: Mutex<HashMap<String, std::sync::Arc<PendingTerminal>>>,
    /// Test seam: the next N `finish` attempts fail transiently
    /// (`PersistFailed`) before the real write is attempted. Always zero in
    /// production wiring.
    pub(crate) injected_finish_failures: AtomicU32,
}

impl JobStore {
    fn fresh(backend: Backend) -> Self {
        Self {
            backend,
            pending_terminals: Mutex::new(HashMap::new()),
            injected_finish_failures: AtomicU32::new(0),
        }
    }

    /// Create a store persisted at `path` (beside `daemon-state.json`).
    pub fn with_path(path: PathBuf) -> Self {
        Self::fresh(Backend::File(path))
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self::fresh(Backend::Memory(Box::new(Mutex::new(JobsState::default()))))
    }

    /// Create a store with no durable backing: operations fail closed.
    pub fn unconfigured() -> Self {
        Self::fresh(Backend::Unconfigured)
    }

    /// Test seam: make the next `count` terminal writes fail transiently so
    /// retention/reconciliation can be exercised against a
    /// failing-then-recovering store.
    pub fn inject_finish_failures(&self, count: u32) {
        self.injected_finish_failures.store(count, Ordering::SeqCst);
    }

    fn consume_injected_finish_failure(&self) -> bool {
        loop {
            let remaining = self.injected_finish_failures.load(Ordering::SeqCst);
            if remaining == 0 {
                return false;
            }
            if self
                .injected_finish_failures
                .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// The jobs file belonging to a daemon state file: a sibling named
    /// `daemon-jobs.json`, so the GUI and daemon derive it identically.
    pub fn path_for_state_path(state_path: &Path) -> PathBuf {
        match state_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => parent.join("daemon-jobs.json"),
            None => PathBuf::from("daemon-jobs.json"),
        }
    }

    pub(crate) fn with_locked_state<T>(
        &self,
        ctx: LockedStateContext,
        f: impl FnOnce(&mut JobsState) -> (Result<T, JobError>, bool),
    ) -> Result<T, JobError> {
        match &self.backend {
            Backend::File(path) => self.with_file_state(path, &ctx, f),
            Backend::Memory(memory) => {
                let mut guard = memory.lock().unwrap_or_else(|e| e.into_inner());
                let (result, _) = f(&mut guard);
                result
            }
            Backend::Unconfigured => Err(JobError::PersistFailed),
        }
    }

    /// File-backed locked transaction: acquire the interprocess lock
    /// (bounded by `ctx.lock_deadline` when the caller carries the original
    /// connection deadline), load the metadata state, run `f`, and persist
    /// when `f` reports the state dirty.
    fn with_file_state<T>(
        &self,
        path: &Path,
        ctx: &LockedStateContext,
        f: impl FnOnce(&mut JobsState) -> (Result<T, JobError>, bool),
    ) -> Result<T, JobError> {
        let _lock = acquire_file_lock(path, ctx.exclusive, ctx.lock_deadline)
            .map_err(|_| JobError::PersistFailed)?;
        let mut state: JobsState =
            load_json_from_path(path).map_err(|_| JobError::PersistFailed)?;
        let (result, dirty) = f(&mut state);
        if dirty {
            Self::persist_items(path, &state)?;
            persist_json(path, &state).map_err(|_| JobError::PersistFailed)?;
        }
        result
    }

    /// Persist every staged per-job items file as NDJSON (one JSON item
    /// per line), so a later page read streams only its own window of
    /// lines. Items land BEFORE the metadata that makes a job terminal,
    /// so a crash can never leave a completed job whose items were never
    /// written.
    fn persist_items(path: &Path, state: &JobsState) -> Result<(), JobError> {
        for (job_id, items) in &state.items_by_job {
            let Some(items_path) = Self::items_path_for(path, job_id) else {
                // Invariant: `items_by_job` only ever holds ids
                // minted by the create path (`random_hex(16)` — exactly 32
                // lowercase hex chars), which always resolve to an items
                // path. An id that does not resolve can only come from a
                // handcrafted/corrupt metadata record; fail the persist
                // (the caller retains the terminal outcome for retry)
                // rather than silently committing terminal metadata whose
                // items were never written.
                return Err(JobError::PersistFailed);
            };
            let mut text = String::new();
            for item in items {
                text.push_str(&serde_json::to_string(item).map_err(|_| JobError::PersistFailed)?);
                text.push('\n');
            }
            persist_text(&items_path, &text).map_err(|_| JobError::PersistFailed)?;
        }
        Ok(())
    }

    fn record(state: &mut JobsState, now: u64, event: &str, job: &StoredJob) {
        state.audit.push(JobAuditEvent {
            ts_unix_secs: now,
            event: event.to_string(),
            job_id: job.job_id.clone(),
            pairing_id: job.pairing_id.clone(),
            item_id: None,
            outcome: None,
        });
    }

    /// Append one audit event (decision/execution paths, #194).
    pub(crate) fn record_event(
        state: &mut JobsState,
        now: u64,
        event: &str,
        job_id: &str,
        pairing_id: &str,
        item_id: Option<&str>,
        outcome: Option<String>,
    ) {
        state.audit.push(JobAuditEvent {
            ts_unix_secs: now,
            event: event.to_string(),
            job_id: job_id.to_string(),
            pairing_id: pairing_id.to_string(),
            item_id: item_id.map(str::to_string),
            outcome,
        });
    }

    /// Create a job, or return the equivalent active job (same principal,
    /// profile, and configuration fingerprint) with `deduped == true`. A
    /// job whose terminal outcome is retained in memory after a failed
    /// write is NOT equivalent-active: dedupe skips it so a fresh job (and
    /// worker) is created instead of resurrecting the dead handle.
    pub fn create_or_existing(
        &self,
        params: CreateJobParams,
    ) -> Result<(StoredJob, bool), JobError> {
        self.create_or_existing_with_deadline(params, None)
    }

    /// [`Self::create_or_existing`] with the caller's original absolute
    /// lock deadline carried into the store lock wait (the MCP connection
    /// deadline), instead of a fresh lock-budget window.
    pub fn create_or_existing_with_deadline(
        &self,
        params: CreateJobParams,
        lock_deadline: Option<Instant>,
    ) -> Result<(StoredJob, bool), JobError> {
        let job_id = random_hex(16).map_err(|_| JobError::RandomUnavailable)?;
        let profile_name = params.profile.name.to_string();
        // Flush attempt at the start of the operation (same process): a
        // recovered store persists retained terminals before dedupe reads.
        let _ = self.flush_pending_terminals_bounded(lock_deadline);
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                // Snapshot retained outcomes INSIDE the locked section so
                // dedupe decides against the same instant as the persisted
                // records (a retain landing after an outside snapshot
                // could otherwise resurrect the dead handle).
                let retained: std::collections::HashSet<String> = self
                    .pending_terminals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .keys()
                    .cloned()
                    .collect();
                if let Some(existing) = state.jobs.iter().find(|job| {
                    job.pairing_id == params.pairing_id
                        && job.profile == profile_name
                        && job.config_fingerprint == params.fingerprint
                        && job.status.is_active()
                        && !retained.contains(&job.job_id)
                }) {
                    return (Ok((existing.clone(), true)), false);
                }
                let job = StoredJob {
                    job_id: job_id.clone(),
                    pairing_id: params.pairing_id.clone(),
                    principal_name: params.principal_name.clone(),
                    profile: profile_name,
                    status: JobStatus::Queued,
                    created_at_unix_secs: params.now_unix_secs,
                    updated_at_unix_secs: params.now_unix_secs,
                    progress: JobProgress::default(),
                    cancel_requested: false,
                    includes_c_scan: params.profile.includes_c_scan,
                    scope_labels: params
                        .profile
                        .scope_labels
                        .iter()
                        .map(|label| label.to_string())
                        .collect(),
                    config_fingerprint: params.fingerprint.clone(),
                    failure_reason: None,
                    categories: Vec::new(),
                    total_item_count: 0,
                    total_skipped_count: 0,
                    total_size_bytes: 0,
                };
                Self::record(state, params.now_unix_secs, "scan_job_started", &job);
                state.jobs.push(job.clone());
                (Ok((job, false)), true)
            },
        )
    }

    /// Fetch one job's metadata (never its items). `pairing_id` restricts
    /// visibility to the owning principal (`None` is the local GUI user,
    /// who may see every job). A retained terminal outcome overlays the
    /// persisted record so polling reaches the terminal state even while
    /// the durable write is still failing.
    pub fn get(&self, job_id: &str, pairing_id: Option<&str>) -> Result<StoredJob, JobError> {
        self.get_with_deadline(job_id, pairing_id, None)
    }

    /// [`Self::get`] with the caller's original absolute lock deadline
    /// carried into the store lock wait instead of a fresh window.
    pub fn get_with_deadline(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
        lock_deadline: Option<Instant>,
    ) -> Result<StoredJob, JobError> {
        self.get_inner(GetJobQuery {
            job_id,
            pairing_id,
            lock_deadline,
            flush: true,
        })
    }

    /// Overlay-aware read WITHOUT the flush-at-start: the internal
    /// watcher/progress polls use this so a retained terminal on a
    /// failing store cannot stall them with a flush attempt on every
    /// 50 ms poll. The lock wait is capped at the bounded 250 ms budget
    /// ([`bounded_lock_deadline`]) instead of the store's fresh 10 s
    /// window, so a watcher join at terminal finish can never stall
    /// behind a contended lock. Client operations keep
    /// [`Self::get_with_deadline`]'s flush-on-op and caller deadlines.
    /// The retained overlay still applies, so internal readers observe
    /// the same terminal state.
    pub(crate) fn get_without_flush(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
    ) -> Result<StoredJob, JobError> {
        self.get_inner(GetJobQuery {
            job_id,
            pairing_id,
            lock_deadline: Some(bounded_lock_deadline(None)),
            flush: false,
        })
    }

    fn get_inner(&self, query: GetJobQuery<'_>) -> Result<StoredJob, JobError> {
        let GetJobQuery {
            job_id,
            pairing_id,
            lock_deadline,
            flush,
        } = query;
        // Flush attempt at the start of the operation (same process): a
        // recovered store persists retained terminals on this poll.
        // Skipped for internal reads (see `get_without_flush`).
        if flush {
            let _ = self.flush_pending_terminals_bounded(lock_deadline);
        }
        let (mut job, pending) = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                // Snapshot the retained outcome INSIDE the locked section
                // so the overlay matches the persisted record read here.
                let pending = self.pending_terminal(job_id);
                let found = find_owned(state, job_id, pairing_id)
                    .cloned()
                    .ok_or(JobError::NotFound);
                (found.map(|job| (job, pending)), false)
            },
        )?;
        if let Some(pending) = pending {
            apply_pending_overlay(&mut job, &pending);
        }
        Ok(job)
    }

    /// List every job's metadata, newest first (GUI surface). Items are
    /// never loaded or cloned here — only totals ride along.
    pub fn list(&self) -> Result<Vec<StoredJob>, JobError> {
        // Bounded flush attempt at the start of the operation (same
        // process): GUI polling must not stall unbounded on a failing
        // store. The whole list path gets an internal 1 s deadline —
        // the flush-at-start is capped by it, and the read's lock wait
        // by the bounded 250 ms budget capped at the same deadline.
        // Outcomes the flush could not persist stay retained and are
        // reconciled by the flush-on-next-operation once the store
        // recovers.
        let list_deadline = Instant::now() + Duration::from_secs(1);
        let _ = self.flush_pending_terminals_bounded(Some(list_deadline));
        let (mut jobs, pending) = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: Some(bounded_lock_deadline(Some(list_deadline))),
            },
            |state| {
                // Snapshot retained outcomes INSIDE the locked section.
                let pending: HashMap<String, std::sync::Arc<PendingTerminal>> = self
                    .pending_terminals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut jobs = state.jobs.clone();
                jobs.reverse();
                (Ok((jobs, pending)), false)
            },
        )?;
        for job in &mut jobs {
            if let Some(pending) = pending.get(&job.job_id) {
                apply_pending_overlay(job, pending);
            }
        }
        Ok(jobs)
    }

    /// Transition a queued job to running (worker start).
    pub fn mark_running(&self, job_id: &str, now: u64) -> Result<(), JobError> {
        self.update_job(job_id, now, |job| {
            if job.status == JobStatus::Queued {
                job.status = JobStatus::Running;
                true
            } else {
                false
            }
        })
    }

    /// Persist the latest progress snapshot for a running job.
    pub fn update_progress(
        &self,
        job_id: &str,
        progress: JobProgress,
        now: u64,
    ) -> Result<(), JobError> {
        self.update_job(job_id, now, |job| {
            if job.status.is_active() {
                // First successful progress promotes Queued -> Running:
                // `mark_running` shares the bounded lock budget and can
                // be dropped under contention, and a started worker must
                // never sit in Queued while progress keeps landing.
                if job.status == JobStatus::Queued {
                    job.status = JobStatus::Running;
                }
                job.progress = progress;
                true
            } else {
                false
            }
        })
    }

    /// Shared locked mutate-or-miss shape for worker-driven updates: the
    /// closure reports whether it changed the job; only then is the update
    /// timestamp stamped and the state persisted. A missing job is
    /// `NotFound`; an inapplicable job is an unchanged success. The lock
    /// wait is capped at the bounded 250 ms budget (b3), mirroring the
    /// internal reads: a scanner-thread progress emit must never sit on
    /// the store's fresh 10 s window while a contended lock is held, or
    /// the persisted cancel flag stays unobservable for the whole stall.
    /// `mark_running` shares the bound (its write is best-effort with a
    /// progress fallback, so a dropped transition is already tolerated).
    fn update_job(
        &self,
        job_id: &str,
        now: u64,
        update: impl FnOnce(&mut StoredJob) -> bool,
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: Some(bounded_lock_deadline(None)),
            },
            |state| match find_mut(state, job_id) {
                Some(job) => {
                    let dirty = update(job);
                    if dirty {
                        job.updated_at_unix_secs = now;
                    }
                    (Ok(()), dirty)
                }
                None => (Err(JobError::NotFound), false),
            },
        )
    }

    /// Whether cancellation was requested for this job (worker poll). Any
    /// store failure reads as `false` so a transient error never aborts a
    /// scan on its own; the in-process cancel registry is the fast path.
    pub fn is_cancel_requested(&self, job_id: &str) -> bool {
        // Internal watcher/progress read: never flush retained terminals
        // here, or a failing store would stall every poll.
        self.get_without_flush(job_id, None)
            .map(|job| job.cancel_requested)
            .unwrap_or(false)
    }

    /// Request cancellation. Terminal jobs are returned unchanged
    /// (idempotent); `pairing_id` restricts the request to the owner.
    pub fn request_cancel(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
        now: u64,
    ) -> Result<StoredJob, JobError> {
        self.request_cancel_with_deadline(CancelJobRequest {
            job_id,
            pairing_id,
            now_unix_secs: now,
            lock_deadline: None,
        })
    }

    /// [`Self::request_cancel`] with the caller's original absolute lock
    /// deadline carried into the store lock wait instead of a fresh window.
    pub fn request_cancel_with_deadline(
        &self,
        request: CancelJobRequest<'_>,
    ) -> Result<StoredJob, JobError> {
        let CancelJobRequest {
            job_id,
            pairing_id,
            now_unix_secs: now,
            lock_deadline,
        } = request;
        // Flush attempt at the start of the operation (same process): if
        // the retained outcome persists now, the locked section below sees
        // the durable terminal record; if it still cannot, the retained
        // snapshot inside the lock makes this cancel a no-op.
        let _ = self.flush_pending_terminals_bounded(lock_deadline);
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                // Snapshot the retained outcome INSIDE the locked section:
                // a finish that retained after an outside snapshot must
                // not be overridden by a cancel flag persisted here.
                let pending = self.pending_terminal(job_id);
                let Some(job) = find_mut_owned(state, job_id, pairing_id) else {
                    return (Err(JobError::NotFound), false);
                };
                // A retained terminal outcome is already terminal: cancelling
                // is an idempotent no-op returning the overlaid job, and no
                // flag is left behind for a worker that no longer exists.
                if let Some(pending) = &pending {
                    let mut snapshot = job.clone();
                    apply_pending_overlay(&mut snapshot, pending);
                    return (Ok(snapshot), false);
                }
                if job.status.is_active() && !job.cancel_requested {
                    job.cancel_requested = true;
                    job.updated_at_unix_secs = now;
                    let snapshot = job.clone();
                    Self::record(state, now, "scan_job_cancel_requested", &snapshot);
                    return (Ok(snapshot), true);
                }
                (Ok(job.clone()), false)
            },
        )
    }

    /// Record the worker's terminal outcome (one attempt). A completion
    /// that raced a cancellation request lands as `Cancelled` with no
    /// report items, unless an earlier attempt already retained the
    /// outcome (then the retained completion wins; see `apply_outcome`).
    /// A late attempt over an already-terminal persisted record is a
    /// no-op success and never re-retains a stale overlay. The lock wait
    /// per attempt is short (250 ms) so a
    /// wedged peer cannot stall the worker: on `PersistFailed` the outcome
    /// is retained in memory (consulted by polling/report/dedupe) and the
    /// caller reconciles it via [`Self::finish_with_retry`] or
    /// [`Self::flush_pending_terminals`] once the store recovers.
    pub fn finish(&self, params: FinishJobParams<'_>) -> Result<(), JobError> {
        self.finish_inner(params, None)
    }

    /// [`Self::finish`] with the caller's original operation deadline
    /// capping the per-attempt lock wait (used by the flush-at-start of
    /// job operations so a flush never outlives its operation).
    pub(crate) fn finish_with_deadline(
        &self,
        params: FinishJobParams<'_>,
        lock_deadline: Option<Instant>,
    ) -> Result<(), JobError> {
        self.finish_inner(params, lock_deadline)
    }

    /// The persisted record for `job_id`, cloned inside the shared lock
    /// and read without any retained overlay. The lock wait is capped by
    /// the caller's original deadline via `bounded_lock_deadline` (never
    /// a fresh budget when one is carried); any failure reads as
    /// `None`, so callers fall back to their conservative default.
    fn load_persisted_job(
        &self,
        job_id: &str,
        lock_deadline: Option<Instant>,
    ) -> Option<StoredJob> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: Some(bounded_lock_deadline(lock_deadline)),
            },
            |state| (Ok(find_owned(state, job_id, None).cloned()), false),
        )
        .ok()
        .flatten()
    }

    /// Whether the PERSISTED record for `job_id` is already terminal;
    /// any failure reads as "not terminal" so callers retain
    /// conservatively.
    fn persisted_is_terminal(&self, job_id: &str, lock_deadline: Option<Instant>) -> bool {
        self.load_persisted_job(job_id, lock_deadline)
            .is_some_and(|job| !job.status.is_active())
    }

    /// Whether a cancellation was already PERSISTED for `job_id` when a
    /// finish attempt starts; any failure reads as "not requested" so
    /// the normal persist path decides.
    fn persisted_cancel_requested(&self, job_id: &str, lock_deadline: Option<Instant>) -> bool {
        self.load_persisted_job(job_id, lock_deadline)
            .is_some_and(|job| job.cancel_requested)
    }

    fn finish_inner(
        &self,
        params: FinishJobParams<'_>,
        lock_deadline: Option<Instant>,
    ) -> Result<(), JobError> {
        let FinishJobParams {
            job_id,
            outcome,
            progress,
            now_unix_secs: now,
        } = params;
        // Provisional ordering at attempt start (a retained outcome wins;
        // pre-persisted cancel converts a completion). A cancel landing
        // between this pre-read and the locked transaction is re-selected
        // under that lock and overrides this provisional outcome in
        // settlement. Selection is by MOVE (clone only a retained prior;
        // the one remaining deep copy is the retained overlay below).
        let pre_existing = self.pending_terminal(job_id);
        let had_pre_existing = pre_existing.is_some();
        let effective_outcome = if let Some(previous) = &pre_existing {
            previous.outcome.clone()
        } else if matches!(outcome, JobOutcome::Completed { .. })
            && self.persisted_cancel_requested(job_id, lock_deadline)
        {
            JobOutcome::Cancelled
        } else {
            outcome
        };
        let retained = PendingTerminal {
            outcome: effective_outcome.clone(),
            progress: progress.clone(),
            now_unix_secs: now,
        };
        let settlement = TerminalSettlement {
            job_id,
            retained,
            lock_deadline,
        };
        if self.consume_injected_finish_failure() {
            return self.retain_unless_persisted_terminal(settlement);
        }
        let persist_outcome = self.persist_terminal_attempt(PersistTerminalAttempt {
            job_id,
            outcome: effective_outcome,
            progress,
            now,
            lock_deadline,
            had_pre_existing,
        });
        self.settle_finish_attempt(settlement, persist_outcome)
    }

    /// Retain `retained` for later reconciliation — unless the PERSISTED
    /// record is already terminal (a flush won the race), which makes
    /// this late attempt a no-op success, never a stale re-retained
    /// overlay.
    fn retain_unless_persisted_terminal(
        &self,
        settlement: TerminalSettlement<'_>,
    ) -> Result<(), JobError> {
        if self.persisted_is_terminal(settlement.job_id, settlement.lock_deadline) {
            self.clear_pending(settlement.job_id);
            return Ok(());
        }
        self.retain_pending(settlement.job_id, std::sync::Arc::new(settlement.retained));
        Err(JobError::PersistFailed)
    }

    /// One locked terminal-persist attempt under the bounded deadline.
    /// The outcome is (re-)selected inside the exclusive transaction
    /// (`select_lock_outcome`); a differing selection is threaded out
    /// via a cell (a failed write discards the transaction's return
    /// value) so settlement retains the lock-selected outcome.
    fn persist_terminal_attempt(
        &self,
        attempt: PersistTerminalAttempt<'_>,
    ) -> TerminalPersistOutcome {
        let PersistTerminalAttempt {
            job_id,
            outcome,
            progress,
            now,
            lock_deadline,
            had_pre_existing,
        } = attempt;
        let deadline = bounded_lock_deadline(lock_deadline);
        let lock_selected = std::cell::RefCell::new(None);
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: Some(deadline),
            },
            |state| {
                // Split the state borrow so the job record and the items map
                // can be mutated in the same locked section.
                let JobsState {
                    jobs: state_jobs,
                    items_by_job,
                    ..
                } = state;
                let Some(job) = state_jobs.iter_mut().find(|job| job.job_id == job_id) else {
                    return (Err(JobError::NotFound), false);
                };
                if !job.status.is_active() {
                    return (Ok(()), false);
                }
                // Retained-outcome snapshot INSIDE the lock:
                // re-select under the lock and thread any differing
                // lock-selected outcome out for settlement.
                let retained_at_lock = self.pending_terminal(job_id);
                let (selected, retained_wins, selected_override) = select_lock_outcome(
                    outcome,
                    retained_at_lock,
                    job.cancel_requested,
                    had_pre_existing,
                );
                if selected_override.is_some() {
                    *lock_selected.borrow_mut() = selected_override;
                }
                job.updated_at_unix_secs = now;
                job.progress = progress;
                let event = apply_outcome(job, selected, items_by_job, retained_wins);
                let snapshot = job.clone();
                Self::record(state, now, event, &snapshot);
                (Ok(()), true)
            },
        );
        TerminalPersistOutcome {
            result,
            selected_override: lock_selected.into_inner(),
        }
    }

    /// Settle one terminal-persist attempt: success clears any retained
    /// outcome; a persist failure retains it (subject to the
    /// persisted-is-terminal check), substituting the outcome selected
    /// inside the locked transaction when it differs from the
    /// provisional pre-read outcome; other errors pass through.
    fn settle_finish_attempt(
        &self,
        mut settlement: TerminalSettlement<'_>,
        persist_outcome: TerminalPersistOutcome,
    ) -> Result<(), JobError> {
        match persist_outcome.result {
            Ok(()) => {
                self.clear_pending(settlement.job_id);
                Ok(())
            }
            Err(JobError::PersistFailed) => {
                if let Some(selected) = persist_outcome.selected_override {
                    settlement.retained.outcome = selected;
                }
                self.retain_unless_persisted_terminal(settlement)
            }
            Err(error) => Err(error),
        }
    }

    /// Record the terminal outcome with bounded retry/backoff inside the
    /// calling worker, BEFORE it releases ownership: transient lock
    /// timeouts and write errors are ridden out here. If every attempt
    /// still fails, the outcome stays retained in memory (see
    /// [`Self::finish`]) and the error is returned.
    pub fn finish_with_retry(&self, params: FinishJobParams<'_>) -> Result<(), JobError> {
        let FinishJobParams {
            job_id,
            outcome,
            progress,
            now_unix_secs: now,
        } = params;
        let job_id = job_id.to_string();
        let mut last_error = JobError::PersistFailed;
        for attempt in 0..FINISH_MAX_ATTEMPTS {
            match self.finish(FinishJobParams {
                job_id: &job_id,
                outcome: outcome.clone(),
                progress: progress.clone(),
                now_unix_secs: now,
            }) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    last_error = error;
                    if attempt + 1 < FINISH_MAX_ATTEMPTS {
                        let backoff_ms = 50u64 << attempt.min(4);
                        std::thread::sleep(Duration::from_millis(backoff_ms));
                    }
                }
            }
        }
        Err(last_error)
    }

    /// Daemon-startup sweep: first reconcile any retained terminal
    /// outcomes from this process, then jobs left active by a previous
    /// daemon process are marked interrupted rather than blindly resumed.
    /// Retained outcomes that still cannot be written are cleared here —
    /// the sweep's Interrupted is their durable terminal state.
    pub fn mark_interrupted_on_startup(&self, now: u64) -> Result<(), JobError> {
        let _ = self.flush_pending_terminals();
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let mut dirty = false;
                for job in &mut state.jobs {
                    if job.status.is_active() {
                        job.status = JobStatus::Interrupted;
                        job.updated_at_unix_secs = now;
                        dirty = true;
                    }
                }
                (Ok(()), dirty)
            },
        )
    }
}

/// Re-select the terminal outcome inside the exclusive transaction:
/// a retained outcome present at lock time wins, else a
/// persisted cancel flag converts a completion to `Cancelled`, else
/// the attempt outcome stands. Returns the outcome to apply, whether
/// a retained outcome wins, and — when the lock selection differs
/// from the provisional pre-read outcome — that selection as an
/// override for settlement to retain on failure.
fn select_lock_outcome(
    outcome: JobOutcome,
    retained_at_lock: Option<std::sync::Arc<PendingTerminal>>,
    cancel_requested: bool,
    had_pre_existing: bool,
) -> (JobOutcome, bool, Option<JobOutcome>) {
    if let Some(retained) = retained_at_lock {
        if had_pre_existing {
            (outcome, true, None)
        } else {
            let selected = retained.outcome.clone();
            let selected_override = selected.clone();
            (selected, true, Some(selected_override))
        }
    } else if matches!(outcome, JobOutcome::Completed { .. }) && cancel_requested {
        (JobOutcome::Cancelled, false, Some(JobOutcome::Cancelled))
    } else {
        (outcome, false, None)
    }
}

fn apply_outcome(
    job: &mut StoredJob,
    outcome: JobOutcome,
    items_by_job: &mut HashMap<String, Vec<StoredReportItem>>,
    retained_wins: bool,
) -> &'static str {
    match outcome {
        // A completion with no retained predecessor still loses to a
        // cancel persisted during the scan; once an earlier finish attempt
        // retained this outcome (runner already returned), it wins over a
        // cancel flag persisted afterwards.
        JobOutcome::Completed { categories, items } if !job.cancel_requested || retained_wins => {
            job.total_size_bytes = categories.iter().map(|c| c.size_bytes).sum();
            job.total_skipped_count = categories.iter().map(|c| c.skipped_count).sum();
            job.total_item_count = items.len() as u64;
            job.categories = categories;
            items_by_job.insert(job.job_id.clone(), items);
            job.status = JobStatus::Completed;
            "scan_job_completed"
        }
        JobOutcome::Completed { .. } | JobOutcome::Cancelled => {
            job.status = JobStatus::Cancelled;
            "scan_job_cancelled"
        }
        JobOutcome::Failed(reason) => {
            job.failure_reason = Some(reason.to_string());
            job.status = JobStatus::Failed;
            "scan_job_failed"
        }
    }
}

/// Whether `job` matches the mutable lookup by handle and, when a
/// principal is named, by owning pairing. `None` names the local GUI user,
/// who may reach every job.
fn job_matches(job: &StoredJob, job_id: &str, pairing_id: Option<&str>) -> bool {
    job.job_id == job_id && pairing_id.is_none_or(|owner| job.pairing_id == owner)
}

pub(crate) fn find_owned<'a>(
    state: &'a JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a StoredJob> {
    state
        .jobs
        .iter()
        .find(|job| job_matches(job, job_id, pairing_id))
}

pub(crate) fn find_mut<'a>(state: &'a mut JobsState, job_id: &str) -> Option<&'a mut StoredJob> {
    find_mut_owned(state, job_id, None)
}

pub(crate) fn find_mut_owned<'a>(
    state: &'a mut JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a mut StoredJob> {
    state
        .jobs
        .iter_mut()
        .find(|job| job_matches(job, job_id, pairing_id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{config_fingerprint, profile_by_name, CreateJobParams, JobError};
    use sweeper_core::settings::SweeperSettings;

    #[test]
    fn deadline_bounded_ops_fail_by_original_deadline_not_a_fresh_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let _held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");

        let deadline = Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        let err = store
            .get_with_deadline("any-job", None, Some(deadline))
            .err();
        let elapsed = started.elapsed();
        assert_eq!(err, Some(JobError::PersistFailed));
        assert!(
            elapsed < Duration::from_secs(2),
            "near-deadline request must fail bounded by the original deadline, took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "locked request should wait until its deadline, gave up after {elapsed:?}"
        );
        drop(_held_lock);

        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant arithmetic");
        let started = Instant::now();
        let profile = profile_by_name("full").expect("full profile");
        let err = store
            .create_or_existing_with_deadline(
                CreateJobParams {
                    pairing_id: "pairing-1".to_string(),
                    principal_name: "Host".to_string(),
                    profile,
                    fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                    now_unix_secs: 1000,
                },
                Some(expired),
            )
            .err();
        assert_eq!(err, Some(JobError::PersistFailed));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expired deadline must fail immediately"
        );
        assert!(
            store.list().expect("list jobs").is_empty(),
            "expired-deadline create must not persist a job"
        );
    }

    fn create_running_job(store: &JobStore) -> StoredJob {
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        job
    }

    fn completed_outcome() -> JobOutcome {
        JobOutcome::Completed {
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
            }],
        }
    }

    /// Retained-terminal-wins (#code-review B): a completion whose durable
    /// write failed transiently (outcome retained after the runner already
    /// returned) must not be converted to Cancelled by a cancel flag that
    /// lands afterwards; the flush persists the retained completion. A
    /// cancel persisted BEFORE any finish attempt (no retained outcome)
    /// still converts a completion to Cancelled — covered by
    /// `cancel_before_any_finish_attempt_still_wins_over_completion`.
    #[test]
    fn retained_completion_wins_over_late_cancel_flag_on_flush() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store.inject_finish_failures(1);
        let first = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        assert_eq!(first, Err(JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);

        // Simulate the racy cancel that slipped in after the failed finish
        // attempt retained the outcome (direct locked mutation stands in
        // for the interleave the snapshot-inside-lock fix narrows).
        store
            .with_locked_state(
                LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    let found = find_mut(state, &job.job_id).expect("job present");
                    found.cancel_requested = true;
                    found.updated_at_unix_secs = 1002;
                    (Ok(()), true)
                },
            )
            .expect("set cancel flag");

        assert_eq!(store.flush_pending_terminals(), 1);
        let flushed = store.get(&job.job_id, None).expect("flushed job");
        assert_eq!(flushed.status, JobStatus::Completed);
        let page = store
            .report_page_query(crate::jobs::ReportPageQuery {
                job_id: &job.job_id,
                pairing_id: None,
                offset: 0,
                limit: 50,
                lock_deadline: None,
            })
            .expect("report page");
        assert_eq!(page.items.len(), 1, "retained completion keeps its items");
    }

    /// Cancel-before-finish precedence on a FAILED write: cancellation is
    /// already persisted when the first finish attempt starts, so the
    /// retained overlay (and the later flush) must record `Cancelled`,
    /// never the original `Completed` with report items.
    #[test]
    fn cancel_persisted_before_failed_finish_retains_cancelled() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store
            .request_cancel(&job.job_id, Some("pairing-1"), 1001)
            .expect("persist cancel");
        store.inject_finish_failures(1);
        let first = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1002,
        });
        assert_eq!(first, Err(JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);
        // The retained record is what polling/report overlay onto the
        // persisted job (a `get` here would flush-at-start and persist
        // it before the explicit flush below), so it must already carry
        // the pre-finish cancellation decision.
        let pending = store
            .pending_terminal(&job.job_id)
            .expect("outcome retained after failed write");
        assert!(
            matches!(pending.outcome, JobOutcome::Cancelled),
            "pre-finish cancel must win in the retained overlay"
        );
        assert_eq!(store.flush_pending_terminals(), 1);
        let flushed = store.get(&job.job_id, None).expect("flushed job");
        assert_eq!(flushed.status, JobStatus::Cancelled);
        let page = store
            .report_page_query(crate::jobs::ReportPageQuery {
                job_id: &job.job_id,
                pairing_id: None,
                offset: 0,
                limit: 50,
                lock_deadline: None,
            })
            .expect("report page");
        assert!(page.items.is_empty(), "cancelled flush keeps no items");
        assert_eq!(page.total_item_count, 0);
    }

    /// Persist `cancel_requested` for one job directly in the metadata
    /// file (a stand-in for a locked cancel write), then make the file
    /// read-only so the next metadata rename fails. Returns the file's
    /// original permissions for later restoration.
    #[cfg(windows)]
    fn persist_cancel_flag_readonly(path: &Path, job_id: &str) -> std::fs::Permissions {
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read jobs file"))
                .expect("parse jobs file");
        let entries = doc
            .get_mut("jobs")
            .and_then(serde_json::Value::as_array_mut)
            .expect("jobs array");
        let entry = entries
            .iter_mut()
            .find(|entry| entry.get("job_id").and_then(serde_json::Value::as_str) == Some(job_id))
            .expect("job entry present");
        entry["cancel_requested"] = serde_json::Value::Bool(true);
        std::fs::write(
            path,
            serde_json::to_string_pretty(&doc).expect("render jobs file"),
        )
        .expect("persist cancel flag");
        let original = std::fs::metadata(path)
            .expect("jobs file metadata")
            .permissions();
        let mut permissions = original.clone();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).expect("make jobs file read-only");
        original
    }

    /// Lock-selected retention: a cancel persisted AFTER the
    /// finish pre-read but BEFORE the exclusive terminal-write transaction
    /// selects `Cancelled` inside that transaction; when the write then
    /// fails, the retained outcome must be that lock-selected `Cancelled`
    /// (never the pre-read `Completed` snapshot), and the later flush
    /// persists `Cancelled` with an empty report page.
    ///
    /// Deterministic interleave against the real file lock: the test
    /// thread holds the exclusive store lock, so the spawned finish
    /// thread's pre-read (bounded 250 ms shared-lock wait) times out
    /// before it can observe any cancellation. While still holding the
    /// lock, the test persists the cancel flag directly in the metadata
    /// file and makes that file read-only, then releases the lock inside
    /// the finish thread's second bounded window (the exclusive
    /// terminal-write wait). The transaction therefore runs, selects
    /// `Cancelled` under the lock, and its metadata write fails at the
    /// rename over the read-only destination (Windows semantics). This
    /// test is Windows-gated for exactly that rename behaviour.
    #[cfg(windows)]
    #[test]
    fn cancel_between_preread_and_write_retains_lock_selected_cancelled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = std::sync::Arc::new(JobStore::with_path(path.clone()));
        let job = create_running_job(&store);
        let held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");

        let finish_store = std::sync::Arc::clone(&store);
        let finish_job_id = job.job_id.clone();
        let spawned_at = Instant::now();
        let finish_thread = std::thread::spawn(move || {
            finish_store.finish(FinishJobParams {
                job_id: &finish_job_id,
                outcome: completed_outcome(),
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
        });

        // Persist the cancel flag (direct locked-section stand-in) and
        // make the metadata write fail, all while the finish thread is
        // still blocked out of its pre-read by the held lock.
        let original_permissions = persist_cancel_flag_readonly(&path, &job.job_id);

        // Drop the lock in the middle of the second bounded window:
        // after the pre-read's 250 ms wait expires, before the terminal
        // write's own 250 ms wait expires.
        let drop_at = spawned_at + Duration::from_millis(375);
        std::thread::sleep(drop_at.saturating_duration_since(Instant::now()));
        drop(held_lock);

        let first = finish_thread.join().expect("finish thread");
        assert_eq!(first, Err(JobError::PersistFailed));
        let pending = store
            .pending_terminal(&job.job_id)
            .expect("outcome retained after failed write");
        assert!(
            matches!(pending.outcome, JobOutcome::Cancelled),
            "lock-selected outcome must be retained on failure, got {:?}",
            pending.outcome
        );

        std::fs::set_permissions(&path, original_permissions)
            .expect("restore jobs file permissions");
        assert_eq!(store.flush_pending_terminals(), 1);
        let flushed = store.get(&job.job_id, None).expect("flushed job");
        assert_eq!(flushed.status, JobStatus::Cancelled);
        let page = store
            .report_page_query(crate::jobs::ReportPageQuery {
                job_id: &job.job_id,
                pairing_id: None,
                offset: 0,
                limit: 50,
                lock_deadline: None,
            })
            .expect("report page");
        assert!(page.items.is_empty(), "cancelled flush keeps no items");
        assert_eq!(page.total_item_count, 0);
    }

    /// Deadline through settlement: with the store lock contended and the
    /// caller deadline already expired, a failed finish attempt must
    /// settle (persisted-terminal check) within the caller deadline, not
    /// a fresh 250 ms budget, while still retaining the outcome. The
    /// no-deadline path keeps its current retaining behavior.
    #[test]
    fn failed_finish_settlement_respects_expired_caller_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let _held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");
        store.inject_finish_failures(1);
        let expired = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("instant arithmetic");
        let started = Instant::now();
        let err = store
            .finish_with_deadline(
                FinishJobParams {
                    job_id: &job.job_id,
                    outcome: completed_outcome(),
                    progress: JobProgress::default(),
                    now_unix_secs: 1001,
                },
                Some(expired),
            )
            .err();
        let elapsed = started.elapsed();
        assert_eq!(err, Some(JobError::PersistFailed));
        assert!(
            elapsed < Duration::from_millis(150),
            "settlement must stop at the caller deadline, took {elapsed:?}"
        );
        assert_eq!(store.pending_terminal_count(), 1, "outcome still retained");
        drop(_held_lock);

        store.inject_finish_failures(1);
        let no_deadline = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1002,
        });
        assert_eq!(no_deadline, Err(JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);
    }

    #[test]
    fn cancel_before_any_finish_attempt_still_wins_over_completion() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store
            .request_cancel(&job.job_id, Some("pairing-1"), 1001)
            .expect("persist cancel");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: completed_outcome(),
                progress: JobProgress::default(),
                now_unix_secs: 1002,
            })
            .expect("finish");
        let finished = store.get(&job.job_id, None).expect("finished job");
        assert_eq!(finished.status, JobStatus::Cancelled);
    }

    /// Snapshot-inside-lock (a): with a retained terminal outcome present,
    /// an equivalent create must skip the dead handle even though the
    /// persisted record still reads active.
    #[test]
    fn create_after_retained_terminal_does_not_dedupe_dead_handle() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store.inject_finish_failures(1);
        let _ = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        let (second, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1003,
            })
            .expect("equivalent start");
        assert!(!deduped, "dead handle must not be resurrected");
        assert_ne!(second.job_id, job.job_id);
    }

    /// Snapshot-inside-lock (b) at the request surface: cancelling after a
    /// retained completion returns the terminal overlay and persists no
    /// cancel flag, so the later flush lands the completion untouched.
    #[test]
    fn cancel_after_retained_completion_is_noop_returning_terminal() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store.inject_finish_failures(1);
        let _ = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        let cancelled = store
            .request_cancel(&job.job_id, Some("pairing-1"), 1002)
            .expect("cancel after retained completion");
        assert_eq!(cancelled.status, JobStatus::Completed);
        assert!(!cancelled.cancel_requested);
    }

    /// `mark_running` fallback semantics: when the Queued -> Running write
    /// is dropped transiently, progress callbacks still land (active
    /// includes Queued) instead of aborting the scan — and the first
    /// landed snapshot promotes the job to Running.
    #[test]
    fn progress_lands_while_job_still_queued() {
        let store = JobStore::new_in_memory();
        let (job, _) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        let progress = JobProgress {
            completed_targets: 1,
            total_targets: 2,
            scanned_items: 5,
            scanned_bytes: 50,
            current_target_name: Some("User Temp".to_string()),
        };
        store
            .update_progress(&job.job_id, progress.clone(), 1001)
            .expect("progress on queued job");
        let stored = store.get(&job.job_id, None).expect("stored job");
        assert_eq!(stored.status, JobStatus::Running);
        assert_eq!(stored.progress, progress);
    }

    /// Queued-stuck fallback: when `mark_running` is dropped under a held
    /// store lock (the bounded 250 ms budget), the first successful
    /// progress snapshot still promotes the job Queued -> Running, so a
    /// scan whose worker already started never displays as queued.
    #[test]
    fn first_progress_promotes_queued_job_when_mark_running_was_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);

        let held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");
        let dropped = store.mark_running(&job.job_id, 1000);
        assert_eq!(
            dropped.err(),
            Some(JobError::PersistFailed),
            "mark_running under a held lock must fail bounded"
        );
        drop(held_lock);
        assert_eq!(
            store.get(&job.job_id, None).expect("stored").status,
            JobStatus::Queued
        );

        let progress = JobProgress {
            completed_targets: 1,
            total_targets: 2,
            scanned_items: 5,
            scanned_bytes: 50,
            current_target_name: Some("User Temp".to_string()),
        };
        store
            .update_progress(&job.job_id, progress.clone(), 1001)
            .expect("first progress lands");
        let stored = store.get(&job.job_id, None).expect("stored job");
        assert_eq!(stored.status, JobStatus::Running);
        assert_eq!(stored.progress, progress);
    }

    /// The promotion is Queued-only: an already-Running job keeps its
    /// status on progress saves, and a terminal job's status is never
    /// moved by a late progress save.
    #[test]
    fn progress_save_only_promotes_queued_status() {
        let store = JobStore::new_in_memory();
        let job = create_running_job(&store);
        store
            .update_progress(&job.job_id, JobProgress::default(), 1001)
            .expect("progress on running job");
        assert_eq!(
            store.get(&job.job_id, None).expect("stored").status,
            JobStatus::Running
        );

        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: completed_outcome(),
                progress: JobProgress::default(),
                now_unix_secs: 1002,
            })
            .expect("finish job");
        store
            .update_progress(&job.job_id, JobProgress::default(), 1003)
            .expect("late progress on terminal job is a no-op success");
        assert_eq!(
            store.get(&job.job_id, None).expect("stored").status,
            JobStatus::Completed
        );
    }

    /// Scanner-thread progress must fail bounded, not after a fresh 10 s
    /// lock wait (b3): with the exclusive store lock held elsewhere,
    /// `update_progress` caps its wait at the same bounded 250 ms budget
    /// the internal reads use (`bounded_lock_deadline(None)`), so the
    /// cancel flag stays observable instead of being masked behind a
    /// stalled emit. After the holder releases, cancel is observable and
    /// progress lands again.
    #[test]
    fn update_progress_fails_bounded_when_store_lock_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");

        let started = Instant::now();
        let result = store.update_progress(&job.job_id, JobProgress::default(), 1001);
        let elapsed = started.elapsed();
        assert_eq!(
            result.err(),
            Some(JobError::PersistFailed),
            "contended progress emit must fail closed"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "progress emit must fail bounded well under the fresh 10 s window, took {elapsed:?}"
        );
        drop(held_lock);

        store
            .request_cancel(&job.job_id, Some("pairing-1"), 1002)
            .expect("persist cancel after release");
        assert!(
            store.is_cancel_requested(&job.job_id),
            "cancel flag must be observable once the emitter is not stalled"
        );
        // The retry must submit a snapshot DISTINCT from the stored one
        // and the persisted record must read back exactly that snapshot
        // from a fresh store — an unchanged-success no-op in
        // `update_progress` must redden this test, not pass it.
        let distinct_progress = JobProgress {
            completed_targets: 3,
            total_targets: 7,
            scanned_items: 99,
            scanned_bytes: 1234,
            current_target_name: Some("Distinct Target".to_string()),
        };
        store
            .update_progress(&job.job_id, distinct_progress.clone(), 1003)
            .expect("progress lands after the lock releases");
        drop(store);
        let reopened = JobStore::with_path(path.clone());
        let persisted = reopened
            .get(&job.job_id, Some("pairing-1"))
            .expect("persisted job");
        assert_eq!(persisted.progress, distinct_progress);
        assert!(persisted.cancel_requested);
    }

    /// Internal watcher/progress reads must NOT flush retained terminals:
    /// with a retained outcome and a failing store, repeated
    /// `is_cancel_requested` polls (the watcher's 50 ms cadence in
    /// miniature) consume no flush attempts and stay prompt, while the
    /// next CLIENT op (`get`) still flushes on recovery.
    #[test]
    fn internal_cancel_polls_do_not_flush_retained_terminals() {
        let store = JobStore::new_in_memory();
        let watcher_job = create_running_job(&store);
        let cancel_job = {
            let (job, _) = store
                .create_or_existing(CreateJobParams {
                    pairing_id: "pairing-2".to_string(),
                    principal_name: "Host".to_string(),
                    profile: profile_by_name("full").expect("full profile"),
                    fingerprint: "fingerprint-other".to_string(),
                    now_unix_secs: 1000,
                })
                .expect("create second job");
            store.mark_running(&job.job_id, 1000).expect("mark running");
            store
                .request_cancel(&job.job_id, Some("pairing-2"), 1001)
                .expect("persist cancel");
            job
        };
        // A persisted cancel is still observed promptly by the internal read.
        assert!(store.is_cancel_requested(&cancel_job.job_id));

        // Retain one terminal outcome, then make every flush attempt fail.
        store.inject_finish_failures(1);
        let failed = store.finish(FinishJobParams {
            job_id: &watcher_job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1002,
        });
        assert_eq!(failed, Err(JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);
        store.inject_finish_failures(100);

        let started = Instant::now();
        for _ in 0..20 {
            assert!(!store.is_cancel_requested(&watcher_job.job_id));
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "internal cancel polls must stay prompt, took {:?}",
            started.elapsed()
        );
        assert_eq!(
            store.injected_finish_failures.load(Ordering::SeqCst),
            100,
            "watcher polls must not consume flush attempts"
        );
        assert_eq!(store.pending_terminal_count(), 1, "outcome still retained");

        // Flush-on-op for client operations is unchanged: once the store
        // recovers, a normal `get` persists the retained terminal.
        store.inject_finish_failures(0);
        let recovered = store.get(&watcher_job.job_id, None).expect("client get");
        assert_eq!(recovered.status, JobStatus::Completed);
        assert_eq!(store.pending_terminal_count(), 0);
    }

    /// Internal watcher/progress reads (`get_without_flush`) must use the
    /// bounded 250 ms lock budget, not the store's fresh 10 s window: under
    /// a contended lock they fail closed promptly so a watcher join at
    /// terminal finish cannot stall. Client ops keep caller deadlines.
    #[test]
    fn internal_reads_return_promptly_under_lock_contention() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let _held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");

        let started = Instant::now();
        let err = store.get_without_flush(&job.job_id, None).err();
        let elapsed = started.elapsed();
        assert_eq!(err, Some(JobError::PersistFailed));
        assert!(
            elapsed < Duration::from_secs(1),
            "internal read must fail within its bounded budget, took {elapsed:?}"
        );

        // Client op with a caller deadline behaves as before: waits until
        // that deadline, then fails closed.
        let deadline = Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        let err = store
            .get_with_deadline(&job.job_id, None, Some(deadline))
            .err();
        let elapsed = started.elapsed();
        assert_eq!(err, Some(JobError::PersistFailed));
        assert!(
            elapsed < Duration::from_secs(2) && elapsed >= Duration::from_millis(100),
            "client deadline semantics changed: {elapsed:?}"
        );
        drop(_held_lock);

        let recovered = store
            .get_without_flush(&job.job_id, None)
            .expect("internal read after lock release");
        assert_eq!(recovered.job_id, job.job_id);
    }

    /// `list()` (GUI poll path) must not stall unbounded on a failing,
    /// contended store: its flush-at-start is bounded by an internal 1 s
    /// deadline and its read lock wait by the 250 ms bounded budget, so a
    /// retained terminal plus a held lock returns (fails closed) promptly
    /// instead of waiting out the store's 10 s window. Once the store
    /// recovers, the next list flushes the retained outcome.
    #[test]
    fn list_returns_promptly_with_retained_outcome_and_contended_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        store.inject_finish_failures(1);
        let failed = store.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        assert_eq!(failed, Err(JobError::PersistFailed));
        assert_eq!(store.pending_terminal_count(), 1);
        store.inject_finish_failures(100);

        let _held_lock =
            crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");
        let started = Instant::now();
        let result = store.list();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "list must return within its bounded window, took {elapsed:?}"
        );
        assert_eq!(result.err(), Some(JobError::PersistFailed));
        drop(_held_lock);

        store.inject_finish_failures(0);
        let listed = store.list().expect("list after recovery");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].job_id, job.job_id);
        assert_eq!(listed[0].status, JobStatus::Completed);
        assert_eq!(store.pending_terminal_count(), 0);
    }

    /// A job id that cannot resolve to an items path (only reachable via a
    /// handcrafted/corrupt metadata record — minted ids always resolve)
    /// must fail the terminal persist and retain the outcome, never commit
    /// `Completed` metadata whose items were silently skipped.
    #[test]
    fn invalid_items_path_at_finish_retains_without_committing_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let bad_id = "handcrafted-bad-id".to_string();
        store
            .with_locked_state(
                LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    let found = find_mut(state, &job.job_id).expect("job present");
                    found.job_id = bad_id.clone();
                    (Ok(()), true)
                },
            )
            .expect("corrupt job id in metadata");

        let result = store.finish(FinishJobParams {
            job_id: &bad_id,
            outcome: completed_outcome(),
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        assert_eq!(result, Err(JobError::PersistFailed));
        assert_eq!(
            store.pending_terminal_count(),
            1,
            "outcome retained for retry"
        );

        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read jobs file"))
                .expect("parse jobs file");
        let entries = doc["jobs"].as_array().expect("jobs array");
        let entry = entries
            .iter()
            .find(|entry| entry["job_id"] == bad_id)
            .expect("handcrafted job present");
        assert_eq!(
            entry["status"], "running",
            "metadata must not commit completed without persisted items"
        );
    }
}
