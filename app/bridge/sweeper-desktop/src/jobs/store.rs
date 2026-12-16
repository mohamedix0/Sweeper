//! Durable job store core: backend state and the locked
//! load-modify-save transactions every store operation runs inside.
//! Creation/reads/startup sweep live in `lifecycle`, worker progress
//! and cancel requests in `progress`, terminal-finish persistence in
//! `terminal`, audit-event appends in `audit`, pending terminal
//! retention in `pending`, per-job items reads in `items`, and the
//! daemon singleton guard in `singleton`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::pairing::{acquire_file_lock, load_json_from_path, persist_json, persist_text};

use super::model::{JobError, StoredJob, StoredReportItem};
use super::pending::PendingTerminal;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct JobsState {
    #[serde(default)]
    pub(crate) jobs: Vec<StoredJob>,
    #[serde(default)]
    pub(crate) audit: Vec<super::audit::JobAuditEvent>,
    /// Audit-clear generation (#201): bumped by every explicit clear
    /// and persisted with the store, so retained denial events from
    /// ANY process that were captured before a clear can be dropped
    /// inside the replay transaction instead of resurrecting cleared
    /// history. Denials stamped with the current generation replay.
    #[serde(default)]
    pub(crate) audit_clear_generation: u64,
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
    /// Per-principal granted root/project scopes (#195). Absence means
    /// unrestricted by label (legacy); owner/co-owner binding still applies.
    #[serde(default)]
    pub(crate) principal_scopes: Vec<super::coordination::PrincipalScope>,
}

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
    /// Access-denial audit events retained after a failed persist
    /// (#195 round 3), in capture order, retried on the next flush
    /// after storage recovers — a dropped transaction must never lose
    /// a denial the caller already observed as `NotFound`.
    pub(crate) retained_denials: Mutex<Vec<super::coordination::CapturedDenial>>,
    /// Test seam: the next N `finish` attempts fail transiently
    /// (`PersistFailed`) before the real write is attempted. Always zero in
    /// production wiring.
    pub(crate) injected_finish_failures: AtomicU32,
    /// Test seam: the next N `complete_execution` attempts fail transiently
    /// (`PersistFailed`) before the real write is attempted. Always zero in
    /// production wiring.
    pub(crate) injected_complete_failures: AtomicU32,
    /// Test seam: the next N `abandon_execution` attempts fail transiently
    /// (`PersistFailed`) before the real write is attempted. Always zero in
    /// production wiring.
    pub(crate) injected_abandon_failures: AtomicU32,
    /// Test seam: the next N `record_execution_outcomes` attempts fail
    /// transiently (`PersistFailed`) before the real write. Always zero
    /// in production wiring.
    pub(crate) injected_outcome_failures: AtomicU32,
}

impl JobStore {
    fn fresh(backend: Backend) -> Self {
        Self {
            backend,
            pending_terminals: Mutex::new(HashMap::new()),
            retained_denials: Mutex::new(Vec::new()),
            injected_finish_failures: AtomicU32::new(0),
            injected_complete_failures: AtomicU32::new(0),
            injected_abandon_failures: AtomicU32::new(0),
            injected_outcome_failures: AtomicU32::new(0),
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

    /// Test seam: make the next `count` `complete_execution` attempts fail
    /// transiently so claim-recovery can be exercised against a
    /// failing-then-recovering store.
    pub fn inject_complete_failures(&self, count: u32) {
        self.injected_complete_failures
            .store(count, Ordering::SeqCst);
    }

    /// Decrement one injected-failure counter when it is positive,
    /// retrying under contention; `true` says this attempt must fail.
    fn consume_injected_failure(counter: &AtomicU32) -> bool {
        loop {
            let remaining = counter.load(Ordering::SeqCst);
            if remaining == 0 {
                return false;
            }
            if counter
                .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Test seam: make the next `count` `abandon_execution` attempts fail
    /// transiently so claim-release honesty can be exercised.
    pub fn inject_abandon_failures(&self, count: u32) {
        self.injected_abandon_failures
            .store(count, Ordering::SeqCst);
    }

    /// Test seam (round-13 #2/#7): rewrite every execution claim's
    /// recorded owner identity inside the store, simulating a crashed
    /// owner (`pid`/`token` 0) or a reused pid from a command-layer
    /// test that cannot address store internals directly.
    #[cfg(test)]
    pub(crate) fn tamper_claim_owner_for_test(&self, pid: u32, token: u64) {
        let _ = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                for record in &mut state.executions {
                    record.owner_pid = pid;
                    record.owner_creation_token = token;
                }
                (Ok(()), true)
            },
        );
    }

    /// Test-only locked-state mutation seam for retention tests (#201):
    /// runs `f` inside the same exclusive transaction shape as production
    /// so guards can be seeded (pending notifications, in-progress
    /// executions) without a second store surface.
    #[cfg(test)]
    pub(crate) fn with_locked_state_for_test(
        &self,
        f: impl FnOnce(&mut JobsState),
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                f(state);
                (Ok(()), true)
            },
        )
    }

    pub(crate) fn consume_injected_complete_failure(&self) -> bool {
        Self::consume_injected_failure(&self.injected_complete_failures)
    }

    pub(crate) fn consume_injected_abandon_failure(&self) -> bool {
        Self::consume_injected_failure(&self.injected_abandon_failures)
    }

    pub(crate) fn consume_injected_finish_failure(&self) -> bool {
        Self::consume_injected_failure(&self.injected_finish_failures)
    }

    /// Test seam: make the next `count` outcome-checkpoint attempts fail
    /// transiently so post-removal settlement recovery can be exercised.
    pub fn inject_outcome_failures(&self, count: u32) {
        self.injected_outcome_failures
            .store(count, Ordering::SeqCst);
    }

    pub(crate) fn consume_injected_outcome_failure(&self) -> bool {
        Self::consume_injected_failure(&self.injected_outcome_failures)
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
                // Honor an already-expired caller deadline exactly like
                // the file backend's lock timeout (round-10 #11): the
                // transaction fails closed with NO mutation instead of
                // silently starting a fresh wait window.
                if ctx
                    .lock_deadline
                    .is_some_and(|deadline| Instant::now() >= deadline)
                {
                    return Err(JobError::PersistFailed);
                }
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
        let audit_len_before = state.audit.len();
        let (result, dirty) = f(&mut state);
        if dirty {
            let persisted = Self::persist_items(path, &state)
                .and_then(|()| persist_json(path, &state).map_err(|_| JobError::PersistFailed));
            if let Err(error) = persisted {
                // #195 round 2: a `NotFound` denial is caller-visible
                // REGARDLESS of whether its audit write persisted — an
                // audit-save failure must never replace the denial
                // with `PersistFailed` (unknown and denied handles stay
                // indistinguishable). The failure is surfaced
                // internally only; the mutation is dropped with the
                // transaction, exactly as a failed persist drops it.
                // Round 3: denial events appended by this dropped
                // transaction are RETAINED for retry after storage
                // recovers, so the audit trail still gains the event
                // the caller observed (ADR 0008) instead of losing it.
                if matches!(&result, Err(JobError::NotFound)) {
                    self.retain_dropped_denial_events(&state, audit_len_before);
                    eprintln!("denied-access audit persist failed: {error}");
                    return result;
                }
                return Err(error);
            }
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
}

/// Whether `job` matches the lookup by handle and, when a principal is
/// named, by `super::coordination::job_visible_to` (owner or coalesced
/// co-owner whose granted scope covers the job, #195). `None` names the
/// local GUI user, who may reach every job.
fn job_matches(state: &JobsState, job: &StoredJob, job_id: &str, pairing_id: Option<&str>) -> bool {
    job.job_id == job_id && super::coordination::job_visible_to(state, job, pairing_id)
}

/// Index of the job matching the lookup, shared by the immutable and
/// mutable finders so both agree on visibility by construction.
fn find_job_index(state: &JobsState, job_id: &str, pairing_id: Option<&str>) -> Option<usize> {
    state
        .jobs
        .iter()
        .position(|job| job_matches(state, job, job_id, pairing_id))
}

pub(crate) fn find_owned<'a>(
    state: &'a JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a StoredJob> {
    state.jobs.get(find_job_index(state, job_id, pairing_id)?)
}

pub(crate) fn find_mut<'a>(state: &'a mut JobsState, job_id: &str) -> Option<&'a mut StoredJob> {
    find_mut_owned(state, job_id, None)
}

pub(crate) fn find_mut_owned<'a>(
    state: &'a mut JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a mut StoredJob> {
    let index = find_job_index(state, job_id, pairing_id)?;
    state.jobs.get_mut(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::{
        config_fingerprint, profile_by_name, CreateJobParams, FinishJobParams, JobError,
        JobOutcome, JobProgress, JobStatus,
    };
    use std::time::Duration;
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
                worktree_repository_path: None,
                worktree_branch: None,
                worktree_head_oid: None,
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

    /// Round 2 (#11): a cancel denial for an EXISTING job owned by
    /// another pairing stays `NotFound` even when the denial audit
    /// cannot persist (read-only metadata) — `PersistFailed` must
    /// never replace the caller-visible denial, keeping denied and
    /// unknown handles indistinguishable.
    #[cfg(windows)]
    #[test]
    fn denied_cancel_stays_not_found_when_audit_persist_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let original_permissions = persist_cancel_flag_readonly(&path, &job.job_id);

        let denied = store.request_cancel(&job.job_id, Some("pairing-other"), 1001);
        let unknown = store.request_cancel(
            "0123456789abcdef0123456789abcdef",
            Some("pairing-other"),
            1001,
        );
        std::fs::set_permissions(&path, original_permissions)
            .expect("restore jobs file permissions");
        assert_eq!(denied.err(), Some(JobError::NotFound));
        assert_eq!(unknown.err(), Some(JobError::NotFound));
    }

    /// Round 3 (#2645): a denial audit that cannot persist (read-only
    /// metadata) is RETAINED, not lost: the caller still sees
    /// `NotFound`, and once storage recovers the next flush persists
    /// the retained event exactly once. Unknown handles retain
    /// nothing.
    #[cfg(windows)]
    #[test]
    fn failed_denial_audit_is_retained_and_flushed_after_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job = create_running_job(&store);
        let original_permissions = persist_cancel_flag_readonly(&path, &job.job_id);

        let denied = store.request_cancel(&job.job_id, Some("pairing-other"), 1001);
        let unknown = store.request_cancel(
            "0123456789abcdef0123456789abcdef",
            Some("pairing-other"),
            1001,
        );
        std::fs::set_permissions(&path, original_permissions)
            .expect("restore jobs file permissions");
        assert_eq!(denied.err(), Some(JobError::NotFound));
        assert_eq!(unknown.err(), Some(JobError::NotFound));
        assert_eq!(
            store.retained_denial_count(),
            1,
            "only the existing-job denial is retained"
        );

        assert_eq!(store.flush_pending_terminals(), 0);
        assert_eq!(store.retained_denial_count(), 0, "retained denial flushed");
        let denials = store
            .audit_trail()
            .expect("audit trail")
            .iter()
            .filter(|event| {
                event.event == "cross_principal_access_denied"
                    && event.pairing_id == "pairing-other"
            })
            .count();
        assert_eq!(denials, 1, "retained denial audited exactly once");
    }
}
