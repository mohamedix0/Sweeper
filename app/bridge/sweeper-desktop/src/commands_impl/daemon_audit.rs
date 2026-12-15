//! GUI local audit review and clear (#201): sanitized outcome/decision
//! entries from the shared job and pairing stores, plus the explicit
//! user clear action. Entries are projected through allow-list-shaped
//! sanitizers at this boundary: a handcrafted or corrupt store record
//! can never smuggle credentials, tokens, paths, or free-form parameter
//! text into the DTO. No command accepts a path.

use sweeper_contract::{AuditClearResultDto, AuditReviewEntryDto, ContractError, U64String};

use crate::clock::Clock;
use crate::jobs::JobAuditEvent;
use crate::pairing::PairingAuditEntry;
use crate::AppState;

use super::daemon_jobs::map_error as map_job_error;
use super::daemon_pairing::map_error as map_pairing_error;

/// Newest-first cap on the merged review list.
const MAX_REVIEW_ENTRIES: usize = 500;

/// Whether `raw` is a fixed lower-snake token (`scan_job_started`,
/// `skipped`, …): the only shape real event/outcome labels take.
fn is_lower_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.as_bytes()[0].is_ascii_lowercase()
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Event projection: allow-list-shaped names pass; anything else
/// (free-form text, secrets, symbols) collapses to `unknown_event`.
fn clean_event(raw: &str) -> String {
    if is_lower_token(raw) {
        raw.to_string()
    } else {
        "unknown_event".to_string()
    }
}

/// Outcome projection: `label` or `label:<code>` lower tokens pass;
/// anything else is withheld entirely rather than partially shown.
fn clean_outcome(raw: &str) -> Option<String> {
    match raw.split_once(':') {
        None if is_lower_token(raw) => Some(raw.to_string()),
        Some((head, tail)) if is_lower_token(head) && is_lower_token(tail) => Some(raw.to_string()),
        _ => None,
    }
}

/// Identity projection (job/pairing/item handles): short opaque tokens
/// of `[A-Za-z0-9_-]` pass; anything else is withheld.
fn clean_id(raw: &str) -> Option<String> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw.as_bytes()[0].is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then(|| raw.to_string())
}

fn job_entry_dto(event: &JobAuditEvent) -> AuditReviewEntryDto {
    AuditReviewEntryDto {
        source: "job".to_string(),
        ts_unix_secs: U64String(event.ts_unix_secs),
        event: clean_event(&event.event),
        job_id: clean_id(&event.job_id),
        pairing_id: clean_id(&event.pairing_id),
        item_id: event.item_id.as_deref().and_then(clean_id),
        outcome: event.outcome.as_deref().and_then(clean_outcome),
    }
}

fn pairing_entry_dto(entry: &PairingAuditEntry) -> AuditReviewEntryDto {
    AuditReviewEntryDto {
        source: "pairing".to_string(),
        ts_unix_secs: U64String(entry.ts_unix_secs),
        event: clean_event(&entry.event),
        job_id: None,
        pairing_id: clean_id(&entry.pairing_id),
        item_id: None,
        outcome: None,
    }
}

/// The user's retention window in seconds, from validated settings.
pub(crate) fn retention_secs<C: Clock>(state: &AppState<C>) -> u64 {
    let days = state
        .settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .core()
        .report_retention_days;
    crate::jobs::retention_secs(days)
}

/// Best-effort retention maintenance before a review read: expired
/// reports/audit entries purge first so the review never shows history
/// the policy says is gone. A purge failure never blocks the read.
fn purge_before_review<C: Clock>(state: &AppState<C>, now: u64) {
    let retention = retention_secs(state);
    let _ = state.jobs.purge_expired(now, retention);
    let _ = state.pairings.purge_audit_expired(now, retention);
}

/// `list_audit_history` implementation: newest first, sanitized, capped.
/// Job and pairing entries merge by timestamp.
pub fn list_audit_history<C: Clock>(
    state: &AppState<C>,
) -> Result<Vec<AuditReviewEntryDto>, ContractError> {
    let now = state.clock.now_unix_secs();
    purge_before_review(state, now);
    let mut entries: Vec<AuditReviewEntryDto> = state
        .jobs
        .audit_review_entries()
        .map_err(map_job_error)?
        .iter()
        .map(job_entry_dto)
        .collect();
    entries.extend(
        state
            .pairings
            .audit_entries()
            .map_err(map_pairing_error)?
            .iter()
            .map(pairing_entry_dto),
    );
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.ts_unix_secs));
    entries.truncate(MAX_REVIEW_ENTRIES);
    Ok(entries)
}

/// `clear_audit_history` implementation: the explicit local-user clear
/// action. Scoped to local audit history in both stores; jobs, plans,
/// pairings, and credentials are never touched. Each store keeps one
/// marker event recording the clear (see the store APIs).
pub fn clear_audit_history<C: Clock>(
    state: &AppState<C>,
) -> Result<AuditClearResultDto, ContractError> {
    let now = state.clock.now_unix_secs();
    let cleared_job_events = state.jobs.clear_audit_history(now).map_err(map_job_error)? as u64;
    let cleared_pairing_events = state
        .pairings
        .clear_audit_history(now)
        .map_err(map_pairing_error)? as u64;
    Ok(AuditClearResultDto {
        cleared_job_events: U64String(cleared_job_events),
        cleared_pairing_events: U64String(cleared_pairing_events),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::jobs::{CreateJobParams, JobStore};

    /// Seed one raw job audit event carrying canary secrets in every
    /// free-form field, then prove the DTO projection contains none of
    /// them while legitimate labels survive untouched.
    #[test]
    fn audit_projection_scrubs_canary_secrets() {
        let canary = "CANARY-SECRET Bearer abc123.token/with+symbols";
        let poisoned = JobAuditEvent {
            ts_unix_secs: 42,
            event: "pairing_created Bearer CANARY-SECRET".to_string(),
            job_id: "job-1".to_string(),
            pairing_id: "pairing-1".to_string(),
            item_id: Some(canary.to_string()),
            outcome: Some(format!("deleted {canary}")),
        };
        let dto = job_entry_dto(&poisoned);
        let wire = serde_json::to_string(&dto).expect("serialize dto");
        assert!(!wire.contains("CANARY"), "canary must not cross: {wire}");
        assert!(
            !wire.contains("Bearer"),
            "credential text must not cross: {wire}"
        );
        assert_eq!(dto.event, "unknown_event");
        assert_eq!(dto.outcome, None);
        assert_eq!(dto.item_id, None);
        assert_eq!(dto.job_id.as_deref(), Some("job-1"));

        let clean = JobAuditEvent {
            ts_unix_secs: 7,
            event: "execution_item_outcome".to_string(),
            job_id: "job-1".to_string(),
            pairing_id: "pairing-1".to_string(),
            item_id: Some("item-9".to_string()),
            outcome: Some("skipped:locked".to_string()),
        };
        let dto = job_entry_dto(&clean);
        assert_eq!(dto.event, "execution_item_outcome");
        assert_eq!(dto.outcome.as_deref(), Some("skipped:locked"));
        assert_eq!(dto.item_id.as_deref(), Some("item-9"));
    }

    /// Pairing entries project event + pairing only; a poisoned event
    /// name collapses the same way.
    #[test]
    fn pairing_projection_scrubs_canary_secrets() {
        let entry = PairingAuditEntry {
            ts_unix_secs: 3,
            event: "CANARY SECRET with spaces".to_string(),
            pairing_id: "pairing-1".to_string(),
        };
        let dto = pairing_entry_dto(&entry);
        let wire = serde_json::to_string(&dto).expect("serialize dto");
        assert!(!wire.contains("CANARY"), "canary must not cross: {wire}");
        assert_eq!(dto.event, "unknown_event");
        assert_eq!(dto.source, "pairing");
    }

    /// End-to-end command shape over an in-memory state: seeded job
    /// audit appears sanitized and newest-first; clear empties both
    /// stores down to their markers and reports honest counts.
    #[test]
    fn list_and_clear_audit_history_over_state() {
        let state = AppState::with_clock(FixedClock::new(5000));
        let (job, _) = state
            .jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: crate::jobs::profile_by_name("full").expect("profile"),
                fingerprint: "fp".to_string(),
                now_unix_secs: 4000,
            })
            .expect("create job");
        assert_eq!(job.status, crate::jobs::JobStatus::Queued);
        let listed = list_audit_history(&state).expect("list");
        assert!(
            listed
                .iter()
                .any(|e| e.event == "scan_job_started" && e.source == "job"),
            "started event listed: {listed:?}"
        );
        let cleared = clear_audit_history(&state).expect("clear");
        assert!(cleared.cleared_job_events.get() >= 1);
        let after = list_audit_history(&state).expect("list after clear");
        assert!(
            after.iter().all(|e| e.event == "audit_history_cleared"),
            "only clear markers remain: {after:?}"
        );
    }

    #[test]
    fn list_audit_history_maps_store_failure() {
        let mut state = AppState::with_clock(FixedClock::new(1));
        state.jobs = std::sync::Arc::new(JobStore::unconfigured());
        // Purge-before-read is best-effort, but the read itself must
        // surface the fixed persistence error, never an empty success.
        let err = list_audit_history(&state).err();
        assert_eq!(
            err,
            Some(ContractError::Internal {
                reason: "failed to persist scan jobs".into()
            })
        );
    }
}
