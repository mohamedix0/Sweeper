//! Visibility and access-denial auditing (#195): who may see a job
//! under its registered scope, and how denied handles are classified
//! and recorded without leaking existence.

use std::time::Instant;

use super::super::audit::{record_event, AuditEventInput, JobAuditEvent};
use super::super::model::{JobError, StoredJob};
use super::super::store::{JobStore, JobsState, LockedStateContext};

use super::scope::{scope_covers_job, PrincipalScope};

/// The registered scope for one pairing (empty/unrestricted when none was
/// ever registered — the legacy meaning).
pub(crate) fn grants_for(state: &JobsState, pairing_id: &str) -> PrincipalScope {
    state
        .principal_scopes
        .iter()
        .find(|scope| scope.pairing_id == pairing_id)
        .cloned()
        .unwrap_or_else(|| PrincipalScope {
            pairing_id: pairing_id.to_string(),
            granted_roots: Vec::new(),
            granted_projects: Vec::new(),
            revision: 0,
        })
}

/// Whether `pairing_id` may see this job: owner or coalesced co-owner,
/// and the pairing's granted scope covers the job. `None` is the local
/// GUI user, who may reach every job.
pub(crate) fn job_visible_to(state: &JobsState, job: &StoredJob, pairing_id: Option<&str>) -> bool {
    let Some(pairing) = pairing_id else {
        return true;
    };
    let is_party =
        job.pairing_id == pairing || job.shared_pairings.iter().any(|shared| shared == pairing);
    is_party && scope_covers_job(&grants_for(state, pairing), job)
}

/// Audit event name for one access denial against an existing job, or
/// `None` when the job does not exist or is visible (nothing to audit).
fn denial_event(state: &JobsState, job: &StoredJob, pairing_id: &str) -> Option<&'static str> {
    if job_visible_to(state, job, Some(pairing_id)) {
        return None;
    }
    let is_party = job.pairing_id == pairing_id
        || job
            .shared_pairings
            .iter()
            .any(|shared| shared == pairing_id);
    Some(if is_party {
        "scope_access_denied"
    } else {
        "cross_principal_access_denied"
    })
}

/// The handle and caller probed by [`record_denial`], plus the audit
/// timestamp for the recorded event.
pub(crate) struct DenialQuery<'a> {
    /// Job handle being probed.
    pub job_id: &'a str,
    /// Caller pairing denied access.
    pub pairing_id: &'a str,
    /// Audit timestamp (unix seconds).
    pub now: u64,
}

/// Record (inside the caller's transaction) one access-denial audit event
/// when the job exists but is not visible to the caller. Returns whether
/// an event was recorded (the caller marks the transaction dirty then).
pub(crate) fn record_denial(state: &mut JobsState, query: DenialQuery<'_>) -> bool {
    let DenialQuery {
        job_id,
        pairing_id,
        now,
    } = query;
    let Some(job) = state.jobs.iter().find(|job| job.job_id == job_id) else {
        return false;
    };
    let Some(event) = denial_event(state, job, pairing_id) else {
        return false;
    };
    record_event(
        state,
        AuditEventInput {
            now,
            event,
            job_id,
            pairing_id,
            item_id: None,
            outcome: Some("denied"),
        },
    );
    true
}

/// One access denial classified at the original visibility check
/// (#195 round 2): the event name is frozen inside the locked section
/// that produced the `NotFound`, so the audit write afterwards records
/// the ORIGINAL denial instead of re-checking visibility in a second
/// transaction (a grant refresh landing between the two locks must not
/// erase the denial, and must never change the `NotFound` answer).
#[derive(Debug, Clone)]
pub(crate) struct CapturedDenial {
    /// Job handle that was denied.
    pub job_id: String,
    /// Caller pairing that was denied.
    pub pairing_id: String,
    /// Audit event name (`scope_access_denied` /
    /// `cross_principal_access_denied`).
    pub event: &'static str,
    /// Audit timestamp (unix seconds, sampled at capture).
    pub now: u64,
    /// Audit-clear generation at capture time (#201): a replay whose
    /// stamp no longer matches the persisted generation was captured
    /// before an explicit clear (possibly in another process) and is
    /// dropped instead of resurrecting cleared history.
    pub clear_generation: u64,
}

/// Classify the denial for `pairing_id` against `job_id` inside the
/// caller's locked section: `Some` only when the job exists but is not
/// visible to the caller (unknown handles capture nothing, keeping
/// `NotFound` indistinguishable).
pub(crate) fn capture_denial(
    state: &JobsState,
    job_id: &str,
    pairing_id: &str,
) -> Option<CapturedDenial> {
    let job = state.jobs.iter().find(|job| job.job_id == job_id)?;
    let event = denial_event(state, job, pairing_id)?;
    Some(CapturedDenial {
        job_id: job_id.to_string(),
        pairing_id: pairing_id.to_string(),
        event,
        now: super::super::audit::wall_now_unix_secs(),
        clear_generation: state.audit_clear_generation,
    })
}

impl JobStore {
    /// Every audit event in the store (shared read; tests only today).
    #[cfg(test)]
    pub(crate) fn audit_trail(&self) -> Result<Vec<JobAuditEvent>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.audit.clone()), false),
        )?;
        Ok(result)
    }

    /// Persist one denial captured at the original visibility check
    /// (#195 round 2) in its own exclusive transaction, bounded by the
    /// caller's original deadline. The captured event is recorded
    /// verbatim — visibility is never re-checked here.
    pub(crate) fn record_denial_event(
        &self,
        denial: &CapturedDenial,
        lock_deadline: Option<Instant>,
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                if denial.clear_generation != state.audit_clear_generation {
                    // Captured before an explicit audit clear (in this
                    // or another process): dropping it is the clear's
                    // contract. Success with no write so flushes drain.
                    return (Ok(()), false);
                }
                record_event(
                    state,
                    AuditEventInput {
                        now: denial.now,
                        event: denial.event,
                        job_id: &denial.job_id,
                        pairing_id: &denial.pairing_id,
                        item_id: None,
                        outcome: Some("denied"),
                    },
                );
                (Ok(()), true)
            },
        )
    }

    /// Record a captured denial, surfacing a failed audit write
    /// internally only (stderr, fixed text): the caller-visible denial
    /// (`NotFound`) never changes because the audit could not persist.
    /// Round 3: a failed write RETAINS the event for retry on the next
    /// flush instead of dropping it permanently.
    pub(crate) fn audit_captured_denial(
        &self,
        denial: &CapturedDenial,
        lock_deadline: Option<Instant>,
    ) {
        if let Err(error) = self.record_denial_event(denial, lock_deadline) {
            eprintln!("denied-access audit persist failed: {error}");
            self.retain_denial(denial.clone());
        }
    }

    /// Retain one denial event for retry after storage recovers
    /// (#195 round 3). The queue is bounded: on overflow the oldest
    /// retained event is dropped (a persistently failing store must
    /// not grow memory without bound under repeated denials).
    pub(crate) fn retain_denial(&self, denial: CapturedDenial) {
        const MAX_RETAINED_DENIALS: usize = 1024;
        let mut retained = self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if retained.len() >= MAX_RETAINED_DENIALS {
            retained.remove(0);
        }
        retained.push(denial);
    }

    /// Retain the denial events a dropped (unpersisted) transaction
    /// appended after `audit_len_before` (#195 round 3): the generic
    /// `NotFound`-dominates-persist-failure path in the file-backed
    /// transaction funnels every in-transaction denial audit through
    /// here, so no denial surface can lose its event silently.
    pub(crate) fn retain_dropped_denial_events(&self, state: &JobsState, audit_len_before: usize) {
        let start = audit_len_before.min(state.audit.len());
        for event in &state.audit[start..] {
            if let Some(denial) = denial_from_audit_event(event, state.audit_clear_generation) {
                self.retain_denial(denial);
            }
        }
    }

    /// Retry every retained denial event in capture order, bounded by
    /// the caller's deadline; returns how many were persisted. The
    /// first failure (or deadline expiry) stops the flush and retains
    /// the remainder for the next attempt.
    pub(crate) fn flush_retained_denials(&self, lock_deadline: Option<Instant>) -> usize {
        if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return 0;
        }
        let queued: Vec<CapturedDenial> = std::mem::take(
            &mut *self
                .retained_denials
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        let mut flushed = 0;
        for (index, denial) in queued.iter().enumerate() {
            if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                self.retain_denial_batch(&queued[index..]);
                break;
            }
            match self.record_denial_event(denial, lock_deadline) {
                Ok(()) => flushed += 1,
                Err(_) => {
                    self.retain_denial_batch(&queued[index..]);
                    break;
                }
            }
        }
        flushed
    }

    /// Re-queue a denial batch (already-documented overflow applies).
    fn retain_denial_batch(&self, batch: &[CapturedDenial]) {
        for denial in batch {
            self.retain_denial(denial.clone());
        }
    }

    /// Retained denial count (tests).
    #[cfg(test)]
    pub(crate) fn retained_denial_count(&self) -> usize {
        self.retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Convert one persisted audit event back to a capturable denial, for
/// events a failed transaction appended but could not persist.
fn denial_from_audit_event(event: &JobAuditEvent, clear_generation: u64) -> Option<CapturedDenial> {
    let event_name: &'static str = match event.event.as_str() {
        "scope_access_denied" => "scope_access_denied",
        "cross_principal_access_denied" => "cross_principal_access_denied",
        _ => return None,
    };
    Some(CapturedDenial {
        job_id: event.job_id.clone(),
        pairing_id: event.pairing_id.clone(),
        event: event_name,
        now: event.ts_unix_secs,
        clear_generation,
    })
}
