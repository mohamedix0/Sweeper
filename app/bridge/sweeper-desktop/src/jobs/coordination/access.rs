//! Visibility and access-denial auditing (#195): who may see a job
//! under its registered scope, and how denied handles are classified
//! and recorded without leaking existence.

use std::time::Instant;

#[cfg(test)]
use super::super::audit::JobAuditEvent;
use super::super::audit::{record_event, AuditEventInput};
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
    pub(crate) fn audit_captured_denial(
        &self,
        denial: &CapturedDenial,
        lock_deadline: Option<Instant>,
    ) {
        if let Err(error) = self.record_denial_event(denial, lock_deadline) {
            eprintln!("denied-access audit persist failed: {error}");
        }
    }
}
