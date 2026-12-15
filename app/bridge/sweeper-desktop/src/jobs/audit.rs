//! Job audit events: the persisted audit record shape and the append
//! helpers shared by the job lifecycle (`store`/`lifecycle`) and the
//! decision/execution paths (`decisions`).

use serde::{Deserialize, Serialize};

use super::model::StoredJob;
use super::store::JobsState;

/// One persisted job-store audit record. Fields are fixed labels and
/// opaque handles only — never credentials, paths, or free-form detail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobAuditEvent {
    /// Event timestamp (unix seconds).
    pub ts_unix_secs: u64,
    /// Fixed event name.
    pub event: String,
    /// Job handle the event concerns (empty/`audit-history` for
    /// store-level maintenance events, #201).
    pub job_id: String,
    /// Pairing the event concerns (`local-user` for local actions).
    pub pairing_id: String,
    /// Item the event concerns (#194 decision/execution outcomes).
    #[serde(default)]
    pub item_id: Option<String>,
    /// Per-item outcome label when the event records one (`deleted`,
    /// `skipped:<reason>`, `failed:<reason>`).
    #[serde(default)]
    pub outcome: Option<String>,
}

/// Parameters for one decision/execution audit event (the non-state
/// arguments of [`record_event`]).
pub(crate) struct AuditEventInput<'a> {
    pub(crate) now: u64,
    pub(crate) event: &'a str,
    pub(crate) job_id: &'a str,
    pub(crate) pairing_id: &'a str,
    pub(crate) item_id: Option<&'a str>,
    pub(crate) outcome: Option<&'a str>,
}

pub(crate) fn record(state: &mut JobsState, now: u64, event: &str, job: &StoredJob) {
    state.audit.push(JobAuditEvent {
        ts_unix_secs: now,
        event: event.to_string(),
        job_id: job.job_id.clone(),
        pairing_id: job.pairing_id.clone(),
        item_id: None,
        outcome: None,
    });
}

/// Wall-clock unix seconds for denial audits on read surfaces that carry
/// no caller timestamp (#195).
pub(crate) fn wall_now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Append one audit event (decision/execution paths, #194).
pub(crate) fn record_event(state: &mut JobsState, input: AuditEventInput<'_>) {
    let AuditEventInput {
        now,
        event,
        job_id,
        pairing_id,
        item_id,
        outcome,
    } = input;
    state.audit.push(JobAuditEvent {
        ts_unix_secs: now,
        event: event.to_string(),
        job_id: job_id.to_string(),
        pairing_id: pairing_id.to_string(),
        item_id: item_id.map(str::to_string),
        outcome: outcome.map(str::to_string),
    });
}
