//! Worker progress tracking and cancel requests over the shared store
//! (#193): queued->running transitions, progress snapshots, persisted
//! cancel flags. Creation/reads/startup live in `lifecycle`;
//! terminal-finish persistence lives in `terminal`.

use super::audit::record;
use super::lifecycle::bounded_lock_deadline;
use super::model::{CancelJobRequest, JobError, JobProgress, JobStatus, StoredJob};
use super::pending::apply_pending_overlay;
use super::store::{find_mut, find_mut_owned, JobStore, LockedStateContext};

impl JobStore {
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
                    // #195: denied handles are audited (still just NotFound).
                    let denied = pairing_id.is_some_and(|pairing| {
                        super::coordination::record_denial(
                            state,
                            super::coordination::DenialQuery {
                                job_id,
                                pairing_id: pairing,
                                now,
                            },
                        )
                    });
                    return (Err(JobError::NotFound), denied);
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
}
