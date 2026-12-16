//! Retention purge and audit-history maintenance (#201): bounded,
//! auditable expiry of durable reports/plans and audit entries in the
//! shared job store. Pure store logic lives here; the GUI commands and
//! daemon startup wiring live in `commands_impl::daemon_audit` and the
//! daemon binary.

use std::collections::HashSet;

use super::audit::{record_event, AuditEventInput};
use super::decisions::{ExecutionState, LOCAL_USER_PAIRING_ID};
use super::decisions_pending::PendingStatus;
use super::model::JobError;
use super::store::{Backend, JobStore, JobsState, LockedStateContext};

/// Retention window in unix seconds for a day count (saturating).
pub fn retention_secs(days: u32) -> u64 {
    u64::from(days).saturating_mul(86_400)
}

/// Outcome of one retention purge pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionPurgeReport {
    /// Terminal jobs (with their decisions/executions/notifications)
    /// removed because they were older than the retention window.
    pub purged_jobs: usize,
    /// Audit entries removed (expired by timestamp, or belonging to a
    /// purged job).
    pub purged_audit_events: usize,
    /// Per-job items files retired from disk (file backend only).
    pub retired_items_files: usize,
}

/// Inputs for one locked purge section.
struct PurgeCtx<'a> {
    now: u64,
    cutoff: u64,
    retained: &'a HashSet<String>,
}

/// Job ids that must never be purged however old they are: a job with an
/// unresolved pending notification (pending items never expire into
/// deletion, ADR 0007/0011) or an in-progress execution claim.
fn blocked_job_ids(state: &JobsState) -> (HashSet<String>, HashSet<String>) {
    let pending: HashSet<String> = state
        .pending_notifications
        .iter()
        .filter(|n| n.status == PendingStatus::Pending)
        .map(|n| n.job_id.clone())
        .collect();
    let executing: HashSet<String> = state
        .executions
        .iter()
        .filter(|e| e.state == ExecutionState::InProgress)
        .map(|e| e.job_id.clone())
        .collect();
    (pending, executing)
}

/// Terminal jobs older than the cutoff that are neither blocked nor
/// retained in memory after a failed terminal write.
fn eligible_purge_ids(state: &JobsState, ctx: &PurgeCtx<'_>) -> Vec<String> {
    let (pending, executing) = blocked_job_ids(state);
    state
        .jobs
        .iter()
        .filter(|job| !job.status.is_active())
        .filter(|job| job.updated_at_unix_secs < ctx.cutoff)
        .map(|job| job.job_id.clone())
        .filter(|id| !pending.contains(id))
        .filter(|id| !executing.contains(id))
        .filter(|id| !ctx.retained.contains(id))
        .collect()
}

/// Remove every per-job record kind for the purged ids. Audit entries go
/// in the same pass: entries belonging to a purged job never outlive it,
/// and remaining entries expire by timestamp against the cutoff.
fn purge_in_state(
    state: &mut JobsState,
    ctx: &PurgeCtx<'_>,
) -> (Result<(RetentionPurgeReport, Vec<String>), JobError>, bool) {
    let purged_ids = eligible_purge_ids(state, ctx);
    let purged: HashSet<&str> = purged_ids.iter().map(String::as_str).collect();
    state
        .jobs
        .retain(|job| !purged.contains(job.job_id.as_str()));
    state
        .item_decisions
        .retain(|d| !purged.contains(d.job_id.as_str()));
    state
        .decision_submissions
        .retain(|d| !purged.contains(d.job_id.as_str()));
    state
        .executions
        .retain(|e| !purged.contains(e.job_id.as_str()));
    state
        .pending_notifications
        .retain(|n| !purged.contains(n.job_id.as_str()));
    state
        .plan_versions
        .retain(|v| !purged.contains(v.job_id.as_str()));
    for id in &purged_ids {
        state.items_by_job.remove(id);
    }
    let audit_before = state.audit.len();
    state.audit.retain(|event| {
        event.ts_unix_secs >= ctx.cutoff && !purged.contains(event.job_id.as_str())
    });
    let purged_audit_events = audit_before - state.audit.len();
    let report = RetentionPurgeReport {
        purged_jobs: purged_ids.len(),
        purged_audit_events,
        retired_items_files: 0,
    };
    let dirty = report.purged_jobs > 0 || purged_audit_events > 0;
    if dirty {
        record_event(
            state,
            AuditEventInput {
                now: ctx.now,
                event: "retention_purge",
                job_id: "retention",
                pairing_id: LOCAL_USER_PAIRING_ID,
                item_id: None,
                outcome: Some("purged"),
            },
        );
    }
    (Ok((report, purged_ids)), dirty)
}

impl JobStore {
    /// Purge terminal jobs older than the retention window and audit
    /// entries older than the window. Never touches active jobs, jobs
    /// with unresolved pending notifications, jobs with in-progress
    /// executions, or outcomes retained in memory after a failed write.
    /// Items files are retired only after the metadata transaction
    /// commits; orphaned items files (no metadata job) retire too.
    pub fn purge_expired(
        &self,
        now: u64,
        retention_secs: u64,
    ) -> Result<RetentionPurgeReport, JobError> {
        self.purge_expired_with_deadline(now, retention_secs, None)
    }

    /// [`Self::purge_expired`] with a caller lock deadline: the GUI read
    /// paths pass their shared short polling budget so a contended store
    /// makes this best-effort maintenance fail fast (the caller discards
    /// the error and reads the live list) instead of delaying the read
    /// by a fresh 10-second lock window. `None` keeps the store default
    /// (daemon startup). The deadline is additionally capped by the
    /// bounded-lock budget shared with the list read itself.
    pub fn purge_expired_with_deadline(
        &self,
        now: u64,
        retention_secs: u64,
        lock_deadline: Option<std::time::Instant>,
    ) -> Result<RetentionPurgeReport, JobError> {
        let retained: HashSet<String> = self
            .pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        let ctx = PurgeCtx {
            now,
            cutoff: now.saturating_sub(retention_secs),
            retained: &retained,
        };
        let bounded_deadline =
            lock_deadline.map(|d| super::lifecycle::bounded_lock_deadline(Some(d)));
        let (mut report, purged_ids) = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: bounded_deadline,
            },
            |state| purge_in_state(state, &ctx),
        )?;
        report.retired_items_files = self.retire_purged_items_files(&purged_ids, bounded_deadline);
        Ok(report)
    }

    /// Clear the whole local job audit history (explicit user action,
    /// #201). Returns how many entries were removed; one marker event
    /// recording the clear itself remains. Retained denial events that
    /// never persisted are dropped with the history they belonged to.
    pub fn clear_audit_history(&self, now: u64) -> Result<usize, JobError> {
        let cleared = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let cleared = state.audit.len();
                state.audit.clear();
                // Persisted generation bump: retained denials captured
                // before this clear — in this process's queue or any
                // other process's — are dropped at replay instead of
                // resurrecting the cleared history (#201).
                state.audit_clear_generation = state.audit_clear_generation.wrapping_add(1).max(1);
                record_event(
                    state,
                    AuditEventInput {
                        now,
                        event: "audit_history_cleared",
                        job_id: "audit-history",
                        pairing_id: LOCAL_USER_PAIRING_ID,
                        item_id: None,
                        outcome: Some("cleared"),
                    },
                );
                (Ok(cleared), true)
            },
        )?;
        self.retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(cleared)
    }

    /// Every job audit entry, oldest first (raw store shape; the GUI
    /// command layer sanitizes before projecting to DTOs).
    pub fn audit_review_entries(&self) -> Result<Vec<super::audit::JobAuditEvent>, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.audit.clone()), false),
        )
    }

    /// Retire items files for purged jobs plus orphaned items files with
    /// no metadata job (crash leftovers), file backend only. Best
    /// effort: a locked file reports through the returned count only by
    /// its absence; the metadata purge itself already committed.
    fn retire_purged_items_files(
        &self,
        purged_ids: &[String],
        lock_deadline: Option<std::time::Instant>,
    ) -> usize {
        let Backend::File(metadata_path) = &self.backend else {
            return 0;
        };
        let items_dir = Self::items_dir_for(metadata_path);
        let mut retired = 0;
        let retire_one = |job_id: &str| {
            let name = format!("{job_id}.ndjson");
            let existed = items_dir.join(&name).exists();
            if existed && sweeper_core::journal::retire_job_items_file(&items_dir, &name).is_ok() {
                return 1;
            }
            0
        };
        for id in purged_ids {
            retired += retire_one(id);
        }
        retired + self.retire_orphan_items_files(&items_dir, lock_deadline)
    }

    /// Retire `<32-hex>.ndjson` files whose job has no metadata record.
    ///
    /// The membership check AND the deletion run inside one exclusive
    /// metadata transaction — never on a stale snapshot. A completing
    /// job's items file and metadata commit under this same lock
    /// (`persist_items` runs inside the locked transaction), so while
    /// the sweep holds it, no job can appear: a job whose record exists
    /// at check time is protected, and a job still waiting for the lock
    /// has not written its items file yet. Files whose jobs are absent
    /// under the lock retire as before. A failed lock acquisition
    /// retires nothing (fail closed).
    fn retire_orphan_items_files(
        &self,
        items_dir: &std::path::Path,
        lock_deadline: Option<std::time::Instant>,
    ) -> usize {
        let items_dir = items_dir.to_path_buf();
        let swept = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                let live_ids: HashSet<String> =
                    state.jobs.iter().map(|j| j.job_id.clone()).collect();
                let mut retired = 0;
                if let Ok(entries) = std::fs::read_dir(&items_dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if !is_orphan_items_file_name(&name, &live_ids) {
                            continue;
                        }
                        if sweeper_core::journal::retire_job_items_file(&items_dir, &name).is_ok() {
                            retired += 1;
                        }
                    }
                }
                (Ok(retired), false)
            },
        );
        swept.unwrap_or(0)
    }
}

/// Whether `name` is a minted items-file name (`<32 lowercase hex>.ndjson`)
/// whose job has no live metadata record.
fn is_orphan_items_file_name(name: &str, live_ids: &HashSet<String>) -> bool {
    let Some(stem) = name.strip_suffix(".ndjson") else {
        return false;
    };
    if !is_job_items_stem(stem) {
        return false;
    }
    !live_ids.contains(stem)
}

fn is_job_items_stem(stem: &str) -> bool {
    if stem.len() != 32 {
        return false;
    }
    stem.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{
        config_fingerprint, profile_by_name, CreateJobParams, ExecutionRecord, ExecutionState,
        FinishJobParams, JobOutcome, JobProgress, JobStatus, PendingStatus, StoredItemDecision,
        StoredPendingNotification, StoredReportItem, LOCAL_USER_PAIRING_ID,
    };
    use sweeper_core::settings::SweeperSettings;

    const DAY: u64 = 86_400;

    fn completed_job(store: &JobStore, now: u64) -> String {
        let (job, _) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: now,
            })
            .expect("create");
        store.mark_running(&job.job_id, now).expect("running");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: JobOutcome::Completed {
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
                        worktree_repository_path: None,
                        worktree_branch: None,
                        worktree_head_oid: None,
                    }],
                },
                progress: JobProgress::default(),
                now_unix_secs: now,
            })
            .expect("finish");
        job.job_id
    }

    fn insert_pending(store: &JobStore, job_id: &str, status: PendingStatus) {
        store
            .with_locked_state_for_test(|state| {
                state.pending_notifications.push(StoredPendingNotification {
                    notification_id: "notif-1".to_string(),
                    job_id: job_id.to_string(),
                    item_id: "item-1".to_string(),
                    pairing_id: "pairing-1".to_string(),
                    principal_name: "Host".to_string(),
                    category: "user-temp".to_string(),
                    label: "Temp".to_string(),
                    risk: sweeper_core::Risk::Safe,
                    reason: "agent_approval_insufficient".to_string(),
                    status,
                    created_at_unix_secs: 1000,
                    worktree_repository_path: None,
                    worktree_path: None,
                    worktree_branch: None,
                    worktree_head_oid: None,
                    reason_codes: Vec::new(),
                });
            })
            .expect("insert pending");
    }

    #[test]
    fn purge_removes_expired_terminal_job_and_its_records() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, 1000);
        store
            .with_locked_state_for_test(|state| {
                state.item_decisions.push(StoredItemDecision {
                    job_id: job_id.clone(),
                    item_id: "item-1".to_string(),
                    pairing_id: "pairing-1".to_string(),
                    source: crate::jobs::DecisionSource::Agent,
                    decision: crate::jobs::DecisionKind::Approve,
                    idempotency_key: "k1".to_string(),
                    submitted_at_unix_secs: 1000,
                });
            })
            .expect("insert decision");
        let report = store
            .purge_expired(1000 + 31 * DAY, retention_secs(30))
            .expect("purge");
        assert_eq!(report.purged_jobs, 1);
        assert_eq!(store.get(&job_id, None).err(), Some(JobError::NotFound));
        let entries = store.audit_review_entries().expect("audit entries");
        assert!(
            entries.iter().all(|e| e.job_id != job_id),
            "purged job audit entries must be gone: {entries:?}"
        );
        assert!(
            entries.iter().any(|e| e.event == "retention_purge"),
            "purge itself is audited: {entries:?}"
        );
    }

    #[test]
    fn purge_keeps_recent_and_active_jobs() {
        let store = JobStore::new_in_memory();
        let recent = completed_job(&store, 1000);
        let (active, _) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("profile"),
                fingerprint: "fp-active".to_string(),
                now_unix_secs: 1000,
            })
            .expect("create active");
        let report = store
            .purge_expired(1000 + 10 * DAY, retention_secs(30))
            .expect("purge");
        assert_eq!(report.purged_jobs, 0);
        assert_eq!(
            store.get(&recent, None).expect("recent kept").status,
            JobStatus::Completed
        );
        assert_eq!(
            store.get(&active.job_id, None).expect("active kept").status,
            JobStatus::Queued
        );
    }

    #[test]
    fn purge_never_removes_job_with_unresolved_pending_notification() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, 1000);
        insert_pending(&store, &job_id, PendingStatus::Pending);
        let report = store
            .purge_expired(1000 + 365 * DAY, retention_secs(30))
            .expect("purge");
        assert_eq!(report.purged_jobs, 0, "pending items never expire");
        assert!(
            store.get(&job_id, None).is_ok(),
            "job kept for the pending item"
        );
        // A resolved notification no longer blocks the purge.
        store
            .with_locked_state_for_test(|state| {
                state.pending_notifications[0].status = PendingStatus::ApprovedLocally;
            })
            .expect("resolve pending");
        let report = store
            .purge_expired(1000 + 365 * DAY, retention_secs(30))
            .expect("purge after resolution");
        assert_eq!(report.purged_jobs, 1);
    }

    #[test]
    fn purge_never_removes_job_with_in_progress_execution() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, 1000);
        store
            .with_locked_state_for_test(|state| {
                state.executions.push(ExecutionRecord {
                    job_id: job_id.clone(),
                    pairing_id: "pairing-1".to_string(),
                    caller_pairing_id: "pairing-1".to_string(),
                    idempotency_key: "exec-1".to_string(),
                    plan_version: 1,
                    state: ExecutionState::InProgress,
                    results: Vec::new(),
                    created_at_unix_secs: 1000,
                    owner_pid: 1,
                    owner_creation_token: 1,
                    owner_kind: "daemon".to_string(),
                    removal_ran: false,
                    outcomes_checkpointed: false,
                    lease_expires_at_unix_secs: 0,
                    lease_owner_pairing_id: "pairing-1".to_string(),
                });
            })
            .expect("insert execution");
        let report = store
            .purge_expired(1000 + 365 * DAY, retention_secs(30))
            .expect("purge");
        assert_eq!(report.purged_jobs, 0);
        assert!(store.get(&job_id, None).is_ok());
    }

    #[test]
    fn purge_expires_old_audit_entries_of_kept_jobs() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, 1000);
        // Fresh activity refreshes the job itself, but the old scan_job
        // audit entries still expire by timestamp.
        store
            .with_locked_state_for_test(|state| {
                let job = state
                    .jobs
                    .iter_mut()
                    .find(|job| job.job_id == job_id)
                    .expect("job");
                job.updated_at_unix_secs = 1000 + 40 * DAY;
            })
            .expect("refresh job");
        let report = store
            .purge_expired(1000 + 40 * DAY, retention_secs(30))
            .expect("purge");
        assert_eq!(report.purged_jobs, 0);
        assert!(
            report.purged_audit_events >= 1,
            "old entries expire: {report:?}"
        );
        assert!(store.get(&job_id, None).is_ok(), "job itself is kept");
    }

    #[test]
    fn clear_audit_history_leaves_only_the_clear_marker() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, 1000);
        let cleared = store.clear_audit_history(2000).expect("clear");
        assert!(cleared >= 1, "seeded entries cleared: {cleared}");
        let entries = store.audit_review_entries().expect("entries");
        assert_eq!(entries.len(), 1, "only the marker remains: {entries:?}");
        assert_eq!(entries[0].event, "audit_history_cleared");
        assert_eq!(entries[0].pairing_id, LOCAL_USER_PAIRING_ID);
        assert!(
            store.get(&job_id, None).is_ok(),
            "clearing audit never touches jobs"
        );
    }

    /// Cross-instance clear contract: a denial retained by one store
    /// instance (the daemon) before another instance (the GUI) clears
    /// must not resurrect cleared history when the daemon flushes; a
    /// denial captured after the clear (current generation) replays.
    #[test]
    fn clear_generation_drops_pre_clear_retained_denials_across_instances() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let daemon = JobStore::with_path(path.clone());
        let gui = JobStore::with_path(path);
        let denial = |clear_generation: u64| crate::jobs::coordination::CapturedDenial {
            job_id: "0123456789abcdef0123456789abcdef".to_string(),
            pairing_id: "pairing-1".to_string(),
            event: "scope_access_denied",
            now: 900,
            clear_generation,
        };
        daemon.retain_denial(denial(0));
        gui.clear_audit_history(1000).expect("clear");
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_review_entries().expect("entries");
        assert_eq!(entries.len(), 1, "only the clear marker: {entries:?}");
        assert_eq!(entries[0].event, "audit_history_cleared");
        assert_eq!(daemon.retained_denial_count(), 0, "stale denial drained");

        daemon.retain_denial(denial(1));
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_review_entries().expect("entries after replay");
        assert_eq!(entries.len(), 2, "post-clear denial replays: {entries:?}");
        assert_eq!(entries[1].event, "scope_access_denied");
    }

    /// Orphan sweep (file backend): an items file with no metadata job
    /// retires under the lock while a live job's items file survives
    /// the same purge pass.
    #[test]
    fn purge_retires_orphan_items_file_but_keeps_live_job_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job_id = completed_job(&store, 1000);
        let items_dir = JobStore::items_dir_for(&path);
        let live_items = items_dir.join(format!("{job_id}.ndjson"));
        assert!(live_items.exists(), "completed job items persisted");
        let orphan = items_dir.join("0123456789abcdef0123456789abcdef.ndjson");
        std::fs::write(&orphan, "orphan\n").expect("write orphan");

        let report = store
            .purge_expired(1000 + 10 * DAY, retention_secs(30))
            .expect("purge");
        assert!(
            report.retired_items_files >= 1,
            "orphan retired: {report:?}"
        );
        assert!(!orphan.exists(), "orphan items file gone");
        assert!(live_items.exists(), "live job items file kept");
    }

    #[test]
    fn interrupted_jobs_are_marked_and_audited_on_startup() {
        let store = JobStore::new_in_memory();
        let (job, _) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("profile"),
                fingerprint: "fp-1".to_string(),
                now_unix_secs: 1000,
            })
            .expect("create");
        store.mark_running(&job.job_id, 1000).expect("running");
        store.mark_interrupted_on_startup(2000).expect("sweep");
        let swept = store.get(&job.job_id, None).expect("job");
        assert_eq!(swept.status, JobStatus::Interrupted);
        let entries = store.audit_review_entries().expect("entries");
        assert!(
            entries
                .iter()
                .any(|e| e.event == "scan_job_interrupted" && e.job_id == job.job_id),
            "interruption is audited: {entries:?}"
        );
    }
}
