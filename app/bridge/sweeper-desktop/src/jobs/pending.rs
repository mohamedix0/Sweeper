//! Retained terminal outcomes: when a terminal durable write fails, the
//! outcome is kept in memory here — polling/report reads overlay it and
//! dedupe ignores the dead handle until a flush reconciles it to disk.

use std::sync::Arc;
use std::time::Instant;

use super::model::{
    FinishJobParams, JobOutcome, JobProgress, JobStatus, StoredJob, StoredReportItem,
};
use super::store::JobStore;

/// A terminal outcome whose durable write has not yet succeeded. Retained
/// in memory by the store that attempted the write: status polling and
/// report reads consult it (so callers reach the terminal state), and
/// dedupe ignores the job (so an equivalent start spawns a fresh worker
/// instead of resurrecting the dead handle). A later successful flush —
/// worker retry, explicit [`JobStore::flush_pending_terminals`], or the
/// startup sweep — reconciles or clears it.
#[derive(Debug, Clone)]
pub(crate) struct PendingTerminal {
    pub(crate) outcome: JobOutcome,
    pub(crate) progress: JobProgress,
    pub(crate) now_unix_secs: u64,
}

impl JobStore {
    /// How many terminal outcomes are currently retained in memory awaiting
    /// a successful durable write.
    pub fn pending_terminal_count(&self) -> usize {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Snapshot one retained outcome as a shared reference: the expensive
    /// outcome (report items incl. local paths) is never deep-copied on
    /// reads — callers borrow through the `Arc` and clone only the window
    /// or fields they actually return.
    pub(crate) fn pending_terminal(&self, job_id: &str) -> Option<Arc<PendingTerminal>> {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .cloned()
    }

    pub(crate) fn retain_pending(&self, job_id: &str, pending: Arc<PendingTerminal>) {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(job_id.to_string(), pending);
    }

    /// Retain the spawn-failure outcome in memory WITHOUT any durable
    /// write attempt: the daemon start-request thread must return the
    /// persisted job handle within the caller's deadline even when the
    /// store is failing, so durable reconciliation is deferred to the
    /// existing flush-on-next-operation / recovery flush. Polling
    /// reaches the terminal `Failed` state through the retained overlay
    /// and dedupe never resurrects the dead handle meanwhile.
    pub(crate) fn retain_spawn_failure(&self, job_id: &str, now_unix_secs: u64) {
        self.retain_pending(
            job_id,
            Arc::new(PendingTerminal {
                outcome: JobOutcome::Failed("worker_unavailable"),
                progress: JobProgress::default(),
                now_unix_secs,
            }),
        );
    }

    pub(crate) fn clear_pending(&self, job_id: &str) {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(job_id);
    }

    /// Reconcile every retained terminal outcome with one fresh attempt
    /// each; returns how many were flushed to durable storage. Retained
    /// outcomes whose write still fails stay retained.
    pub fn flush_pending_terminals(&self) -> usize {
        self.flush_pending_terminals_bounded(None)
    }

    /// [`Self::flush_pending_terminals`] bounded by the caller's original
    /// operation deadline: job operations attempt this at their start so a
    /// recovered store persists retained terminals on the next normal
    /// operation (no manual/test-only flush needed). An already-expired
    /// deadline skips the attempt entirely; a live one caps every finish
    /// lock wait. With nothing retained this is a cheap no-op.
    pub(crate) fn flush_pending_terminals_bounded(&self, lock_deadline: Option<Instant>) -> usize {
        if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return 0;
        }
        let retained: Vec<(String, Arc<PendingTerminal>)> = self
            .pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(job_id, pending)| (job_id.clone(), Arc::clone(pending)))
            .collect();
        let mut flushed = 0;
        for (job_id, pending) in &retained {
            // The deadline caps file-lock waits and prevents a NEW
            // flush attempt from starting after expiry; it does not
            // bound a flush already in progress — an attempt that
            // acquired its lock just before the deadline still loads
            // and writes, and the retained-map snapshot above may
            // precede this check (remaining outcomes stay retained
            // for the next operation).
            if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                break;
            }
            if self
                .finish_with_deadline(
                    FinishJobParams {
                        job_id,
                        outcome: pending.outcome.clone(),
                        progress: pending.progress.clone(),
                        now_unix_secs: pending.now_unix_secs,
                    },
                    lock_deadline,
                )
                .is_ok()
            {
                flushed += 1;
            }
        }
        // Round 3: denial audits retained after a failed persist retry
        // on this same recovered-store flush.
        self.flush_retained_denials(lock_deadline);
        flushed
    }
}

/// Overlay a retained terminal outcome onto a persisted job record so
/// reads observe the terminal state before the durable write lands. A
/// retained outcome only exists AFTER a finish attempt determined the
/// outcome (the runner already returned), so it wins over a cancel flag
/// persisted afterwards — mirroring the flush-side rule in
/// `apply_outcome` (a cancel persisted before ANY finish attempt, with
/// nothing retained, still converts a completion via that path).
pub(crate) fn apply_pending_overlay(job: &mut StoredJob, pending: &PendingTerminal) {
    job.progress = pending.progress.clone();
    job.updated_at_unix_secs = pending.now_unix_secs;
    match &pending.outcome {
        JobOutcome::Completed { categories, items } => {
            job.total_size_bytes = categories.iter().map(|c| c.size_bytes).sum();
            job.total_skipped_count = categories.iter().map(|c| c.skipped_count).sum();
            job.total_item_count = items.len() as u64;
            job.categories = categories.clone();
            job.failure_reason = None;
            job.status = JobStatus::Completed;
        }
        JobOutcome::Cancelled => {
            job.status = JobStatus::Cancelled;
        }
        JobOutcome::Failed(reason) => {
            job.failure_reason = Some(reason.to_string());
            job.status = JobStatus::Failed;
        }
    }
}

/// The total item count a retained outcome contributes to a report
/// read, computed from the outcome in place (no item clone). A retained
/// outcome wins over a later-persisted cancel flag, exactly like the
/// flush path (see [`apply_pending_overlay`]).
pub(crate) fn pending_total_count(pending: &PendingTerminal) -> u64 {
    match &pending.outcome {
        JobOutcome::Completed { items, .. } => items.len() as u64,
        _ => 0,
    }
}

/// The page window a retained outcome contributes to a report read, as a
/// borrowed slice of the retained items (no clone): callers clone only
/// the returned window when materializing the owned page.
pub(crate) fn pending_items_window(
    pending: &PendingTerminal,
    offset: usize,
    limit: usize,
) -> &[StoredReportItem] {
    match &pending.outcome {
        JobOutcome::Completed { items, .. } => {
            let start = offset.min(items.len());
            let end = start.saturating_add(limit).min(items.len());
            &items[start..end]
        }
        _ => &[],
    }
}
