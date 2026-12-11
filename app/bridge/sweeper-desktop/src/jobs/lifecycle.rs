//! Job lifecycle operations over the shared store: create/read/list,
//! progress, cancel request, terminal finish, and the startup sweep.
//! Backend state and the locked persistence primitives live in `store`;
//! retained terminal outcomes live in `pending`; audit-event appends
//! live in `audit`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::pairing::random_hex;

use super::audit::record;
use super::model::{
    CancelJobRequest, CreateJobParams, FinishJobParams, JobError, JobOutcome, JobProgress,
    JobStatus, StoredJob, StoredReportItem,
};
use super::pending::{apply_pending_overlay, PendingTerminal};
use super::store::{find_mut, find_mut_owned, find_owned, JobStore, JobsState, LockedStateContext};

/// Bounded terminal-write attempts by a worker before it releases
/// ownership with the outcome retained in memory.
pub(crate) const FINISH_MAX_ATTEMPTS: u32 = 5;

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

impl JobStore {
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
                record(state, params.now_unix_secs, "scan_job_started", &job);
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
                    record(state, now, "scan_job_cancel_requested", &snapshot);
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
                record(state, now, event, &snapshot);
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
