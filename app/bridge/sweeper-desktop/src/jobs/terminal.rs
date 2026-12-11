//! Terminal-finish persistence over the shared store (#193): one
//! bounded locked persist attempt per outcome selection, retention of
//! failed writes for later reconciliation, and bounded worker retry.
//! Creation/reads/startup live in `lifecycle`; worker progress and
//! cancel requests live in `progress`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::audit::record;
use super::lifecycle::bounded_lock_deadline;
use super::model::{
    FinishJobParams, JobError, JobOutcome, JobProgress, JobStatus, StoredJob, StoredReportItem,
};
use super::pending::PendingTerminal;
use super::store::{find_owned, JobStore, JobsState, LockedStateContext};

/// Bounded terminal-write attempts by a worker before it releases
/// ownership with the outcome retained in memory.
pub(crate) const FINISH_MAX_ATTEMPTS: u32 = 5;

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

impl JobStore {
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
