//! Job creation, metadata reads, and the startup sweep over the shared
//! store (#193/#194): create-or-dedupe, get/list with retained-terminal
//! overlay, and daemon-startup recovery (interrupted jobs, abandoned
//! execution claims). Worker progress updates and cancel requests live
//! in `progress`; terminal-finish persistence lives in `terminal`.
//! Backend state and locked persistence primitives live in `store`;
//! retained terminal outcomes live in `pending`; audit appends in
//! `audit`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::pairing::random_hex;

use super::audit::record;
use super::model::{CreateJobParams, JobError, JobProgress, JobStatus, StoredJob};
use super::pending::{apply_pending_overlay, PendingTerminal};
use super::store::{find_owned, JobStore, JobsState, LockedStateContext};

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

/// The lock-wait deadline for one bounded store check: the caller's
/// original deadline capped at a fresh 250 ms budget, so deadline-less
/// callers keep the store's own window and deadline-carrying callers
/// never start a second one.
pub(crate) fn bounded_lock_deadline(lock_deadline: Option<Instant>) -> Instant {
    let own_deadline = Instant::now() + Duration::from_millis(250);
    lock_deadline.map_or(own_deadline, |deadline| deadline.min(own_deadline))
}

/// Move every still-active job to `Interrupted`; `true` when any changed.
/// Each interruption is audit-recorded (#201): the job is terminally
/// interrupted, never blindly resumed, and the marker event is what a
/// later audit review shows for the unfinished work.
fn interrupt_active_jobs(state: &mut JobsState, now: u64) -> bool {
    let targets: Vec<(String, String)> = state
        .jobs
        .iter()
        .filter(|job| job.status.is_active())
        .map(|job| (job.job_id.clone(), job.pairing_id.clone()))
        .collect();
    for job in &mut state.jobs {
        if job.status.is_active() {
            job.status = JobStatus::Interrupted;
            job.updated_at_unix_secs = now;
        }
    }
    for (job_id, pairing_id) in &targets {
        super::audit::record_event(
            state,
            super::audit::AuditEventInput {
                now,
                event: "scan_job_interrupted",
                job_id,
                pairing_id,
                item_id: None,
                outcome: Some("interrupted"),
            },
        );
    }
    !targets.is_empty()
}

/// Startup-sweep probe of a claim's owner instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerCheck {
    /// Same live instance as recorded (or, for legacy token-less records,
    /// a live pid): never reclaim.
    SameInstance,
    /// Live pid whose creation time differs: the owner died and its pid
    /// was reused. Reclaim.
    DifferentInstance,
    /// Confirmed dead owner. Reclaim.
    Dead,
    /// Liveness could not be proven either way. Never reclaim.
    Indeterminate,
}

/// Probe a claim's owner: instance-aware when a creation token was
/// recorded; legacy token-less records keep the pre-instance
/// crash-recovery semantics (dead pid reclaims, live pid is left, and an
/// indeterminate probe is left too).
pub(crate) fn owner_check(record: &super::decisions::ExecutionRecord) -> OwnerCheck {
    use sweeper_core::elevation::{
        CreationToken, ProcessId, ProcessInstanceLiveness, ProcessLiveness,
    };
    if record.owner_pid == 0 {
        // Legacy records predating owner tracking cannot prove liveness
        // and count as dead, preserving crash recovery for them.
        return OwnerCheck::Dead;
    }
    if record.owner_creation_token != 0 {
        return match sweeper_core::elevation::process_instance_liveness(
            ProcessId::new(record.owner_pid),
            CreationToken::new(record.owner_creation_token),
        ) {
            ProcessInstanceLiveness::SameInstance => OwnerCheck::SameInstance,
            ProcessInstanceLiveness::DifferentInstance => OwnerCheck::DifferentInstance,
            ProcessInstanceLiveness::Dead => OwnerCheck::Dead,
            ProcessInstanceLiveness::Indeterminate => OwnerCheck::Indeterminate,
        };
    }
    match sweeper_core::elevation::process_liveness(ProcessId::new(record.owner_pid)) {
        ProcessLiveness::Alive => OwnerCheck::SameInstance,
        ProcessLiveness::Dead => OwnerCheck::Dead,
        ProcessLiveness::Indeterminate => OwnerCheck::Indeterminate,
    }
}

/// Whether the sweep may reclaim a claim: only a confirmed-dead owner or
/// a confirmed pid reuse. Legacy `owner_pid == 0` records count as dead
/// (see [`owner_check`]); anything indeterminate is left in progress.
pub(crate) fn claim_abandonable(
    record: &super::decisions::ExecutionRecord,
    check: OwnerCheck,
) -> bool {
    if record.owner_pid == 0 {
        return true;
    }
    matches!(check, OwnerCheck::DifferentInstance | OwnerCheck::Dead)
}

/// Move still-claimed executions whose owner process is gone to
/// `Abandoned` (recorded outcomes preserved for replay); `true` when any
/// changed. A live owner's claim (e.g. a GUI execution in flight when the
/// daemon starts) is left running — never reclaimed underneath it. An
/// indeterminate probe likewise leaves the claim in progress (fixed
/// stderr note; no paths or pids cross this surface).
fn abandon_in_progress_executions(state: &mut JobsState) -> bool {
    let mut dirty = false;
    for record in &mut state.executions {
        if record.state != super::decisions::ExecutionState::InProgress {
            continue;
        }
        let check = owner_check(record);
        if check == OwnerCheck::Indeterminate {
            eprintln!("execution claim owner liveness indeterminate; leaving claim in progress");
        }
        if claim_abandonable(record, check) {
            record.state = super::decisions::ExecutionState::Abandoned;
            dirty = true;
        }
    }
    dirty
}

/// Snapshot the handles whose terminal outcomes are retained in memory
/// after a failed durable write (read inside the locked section).
fn retained_job_handles(store: &JobStore) -> std::collections::HashSet<String> {
    store
        .pending_terminals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect()
}

/// The profile's scope labels as owned strings.
fn profile_scope_labels(profile: &super::profile::ScanProfile) -> Vec<String> {
    profile
        .scope_labels
        .iter()
        .map(|label| label.to_string())
        .collect()
}

/// Admit the caller as co-owner of a coalesced job (or return it unchanged
/// for the owning principal): result and dirty flag match the caller's
/// transaction contract.
fn admit_co_owner(
    state: &mut JobsState,
    params: &CreateJobParams,
    mut existing: StoredJob,
) -> (Result<(StoredJob, bool), JobError>, bool) {
    if existing.pairing_id == params.pairing_id {
        return (Ok((existing, true)), false);
    }
    if !existing.shared_pairings.contains(&params.pairing_id) {
        existing.shared_pairings.push(params.pairing_id.clone());
    }
    existing.updated_at_unix_secs = params.now_unix_secs;
    super::audit::record_event(
        state,
        super::audit::AuditEventInput {
            now: params.now_unix_secs,
            event: "scan_job_coalesced",
            job_id: &existing.job_id.clone(),
            pairing_id: &params.pairing_id,
            item_id: None,
            outcome: Some("coalesced"),
        },
    );
    let index = state
        .jobs
        .iter()
        .position(|job| job.job_id == existing.job_id)
        .expect("coalesce candidate present");
    state.jobs[index] = existing.clone();
    (Ok((existing, true)), true)
}

/// The fresh queued job record for one create request.
fn fresh_stored_job(
    state: &JobsState,
    params: &CreateJobParams,
    job_id: &str,
    profile_name: String,
) -> StoredJob {
    StoredJob {
        job_id: job_id.to_string(),
        pairing_id: params.pairing_id.clone(),
        principal_name: params.principal_name.clone(),
        profile: profile_name,
        status: JobStatus::Queued,
        created_at_unix_secs: params.now_unix_secs,
        updated_at_unix_secs: params.now_unix_secs,
        progress: JobProgress::default(),
        cancel_requested: false,
        includes_c_scan: params.profile.includes_c_scan,
        scope_labels: profile_scope_labels(&params.profile),
        shared_pairings: Vec::new(),
        project_labels: super::coordination::grants_for(state, &params.pairing_id).granted_projects,
        config_fingerprint: params.fingerprint.clone(),
        failure_reason: None,
        categories: Vec::new(),
        total_item_count: 0,
        total_skipped_count: 0,
        total_size_bytes: 0,
    }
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
                // Round 3: re-check CURRENT profile coverage inside the
                // create transaction, before coalescing or insertion. A
                // grant change landing after the service-side check (and
                // its mirror registration) must not admit a scan the
                // caller can no longer see or cancel. Pairings with no
                // registered mirror keep the legacy unrestricted default.
                let caller_scope = super::coordination::grants_for(state, &params.pairing_id);
                if !super::coordination::scope_covers_profile(&caller_scope, &params.profile) {
                    return (Err(JobError::NotFound), false);
                }
                // Snapshot retained outcomes INSIDE the locked section so
                // dedupe decides against the same instant as the persisted
                // records (a retain landing after an outside snapshot
                // could otherwise resurrect the dead handle).
                let retained = retained_job_handles(self);
                // #195: coalescing is keyed by (scope labels, profile,
                // configuration fingerprint) across principals whose
                // granted scope covers the active job; the candidate is
                // deterministic (oldest, then smallest handle) and a
                // cross-principal hit admits the caller as co-owner.
                let scope_labels = profile_scope_labels(&params.profile);
                let candidate = self.coalesce_candidate(
                    state,
                    super::coordination::CoalesceQuery {
                        caller_pairing: &params.pairing_id,
                        profile_name: &profile_name,
                        scope_labels: &scope_labels,
                        fingerprint: &params.fingerprint,
                        retained: &retained,
                    },
                );
                if let Some(existing) = candidate {
                    return admit_co_owner(state, &params, existing);
                }
                let job = fresh_stored_job(state, &params, &job_id, profile_name);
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
        let locked = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                // Snapshot the retained outcome INSIDE the locked section
                // so the overlay matches the persisted record read here.
                let pending = self.pending_terminal(job_id);
                // #195 round 2: classify any denial HERE, in the same
                // locked section as the visibility check, so the audit
                // below records the original denial instead of
                // re-checking visibility in a second transaction.
                let denial = pairing_id.and_then(|pairing| {
                    super::coordination::capture_denial(state, job_id, pairing)
                });
                let found = find_owned(state, job_id, pairing_id).cloned();
                (Ok((found, pending, denial)), false)
            },
        );
        let (found, pending, denial) = locked?;
        let Some(mut job) = found else {
            // Existing-but-invisible (or unknown) handle: still just
            // `NotFound`; a captured denial is audited separately,
            // bounded by the original deadline, and an audit failure
            // never changes this answer.
            if let Some(denial) = &denial {
                self.audit_captured_denial(denial, lock_deadline);
            }
            return Err(JobError::NotFound);
        };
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

    /// Daemon-startup sweep: first reconcile any retained terminal
    /// outcomes from this process, then jobs left active by a previous
    /// daemon process are marked interrupted rather than blindly resumed.
    /// Retained outcomes that still cannot be written are cleared here —
    /// the sweep's Interrupted is their durable terminal state. Execution
    /// claims left `InProgress` by a previous process are likewise moved
    /// to `Abandoned` (the sweep deletes nothing): without this a crashed
    /// execution would brick its plan until manual intervention.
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
                let interrupted = interrupt_active_jobs(state, now);
                let abandoned = abandon_in_progress_executions(state);
                (Ok(()), interrupted || abandoned)
            },
        )
    }

    /// Claim-only dead-owner sweep for the GUI execute path
    /// (round-10 #12): abandon still-`InProgress` claims whose owner is
    /// confirmed dead or pid-reused (the same tri-state rules as the
    /// startup sweep), WITHOUT interrupting any scan job. Reopening
    /// the GUI therefore recovers its own dead claims while the daemon
    /// stays up; a live or indeterminate owner is never reclaimed, and
    /// recorded outcomes stay preserved on the abandoned record.
    pub fn reclaim_dead_owner_claims(&self) -> Result<(), JobError> {
        self.reclaim_dead_owner_claims_with_deadline(None)
    }

    /// [`Self::reclaim_dead_owner_claims`] with the caller's lock
    /// deadline carried into the store lock wait (round-15 #7): the GUI
    /// startup sweep passes a SHORT budget so a daemon-held lock can
    /// defer (never stall) startup; expiry fails closed with
    /// `PersistFailed` and the sweep simply retries on later paths.
    pub fn reclaim_dead_owner_claims_with_deadline(
        &self,
        lock_deadline: Option<Instant>,
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| (Ok(()), abandon_in_progress_executions(state)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::decisions::{ExecutionRecord, ExecutionState};
    use super::{claim_abandonable, OwnerCheck};

    fn record(owner_pid: u32) -> ExecutionRecord {
        ExecutionRecord {
            job_id: "job-1".to_string(),
            pairing_id: "pairing-1".to_string(),
            caller_pairing_id: "pairing-1".to_string(),
            idempotency_key: "exec-1".to_string(),
            plan_version: 1,
            state: ExecutionState::InProgress,
            results: Vec::new(),
            created_at_unix_secs: 1000,
            owner_pid,
            owner_creation_token: 42,
            owner_kind: "daemon".to_string(),
            removal_ran: false,
            outcomes_checkpointed: false,
            lease_expires_at_unix_secs: 0,
            lease_owner_pairing_id: "pairing-1".to_string(),
        }
    }

    #[test]
    fn sweep_reclaims_only_confirmed_dead_or_reused_owner() {
        let live = record(1234);
        assert!(!claim_abandonable(&live, OwnerCheck::SameInstance));
        assert!(claim_abandonable(&live, OwnerCheck::DifferentInstance));
        assert!(claim_abandonable(&live, OwnerCheck::Dead));
        // Indeterminate liveness must NEVER abandon a live-pid claim.
        assert!(!claim_abandonable(&live, OwnerCheck::Indeterminate));
    }

    /// Round-15 (#7): a deadline-carrying sweep against a held lock
    /// fails promptly at its short budget (startup deferral), and an
    /// uncontended sweep still succeeds.
    #[test]
    fn bounded_deadline_sweep_defers_promptly_under_lock_contention() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = super::super::JobStore::with_path(path.clone());
        let _held = crate::pairing::acquire_file_lock(&path, true, None).expect("hold store lock");
        let started = std::time::Instant::now();
        let result = store.reclaim_dead_owner_claims_with_deadline(Some(
            std::time::Instant::now() + std::time::Duration::from_millis(200),
        ));
        assert_eq!(result, Err(super::super::JobError::PersistFailed));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "startup sweep must not block on a long lock wait: {:?}",
            started.elapsed()
        );
        drop(_held);
        assert_eq!(
            store.reclaim_dead_owner_claims_with_deadline(Some(
                std::time::Instant::now() + std::time::Duration::from_millis(200)
            )),
            Ok(())
        );
    }

    #[test]
    fn sweep_legacy_zero_pid_records_count_as_dead() {
        let legacy = record(0);
        for check in [
            OwnerCheck::SameInstance,
            OwnerCheck::DifferentInstance,
            OwnerCheck::Dead,
            OwnerCheck::Indeterminate,
        ] {
            assert!(claim_abandonable(&legacy, check), "{check:?}");
        }
    }
}
