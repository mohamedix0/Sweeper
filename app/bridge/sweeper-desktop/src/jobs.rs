//! Durable profile-scan job state shared by the GUI and the local daemon
//! (#193). Job **metadata** lives in one JSON file (`daemon-jobs.json`,
//! beside `daemon-state.json`): principal binding, profile, progress, and
//! category summaries. Report **items** live in per-job files under a
//! sibling `daemon-jobs-items/` directory (`<job_id>.json`), so metadata
//! reads (list, status, cancel polling) never load or clone items and a
//! report page loads only its own job's items to slice one bounded page.
//! (Pre-release format change: the earlier single-file format embedded
//! items in the metadata file; those embedded items are ignored on load.)
//! Report items keep their local path **only** in this per-user store —
//! the minimized agent/GUI projections never carry it (see
//! [`minimized_item_json`]).
//!
//! Concurrency mirrors the pairing store: every operation reloads the file
//! under an interprocess lock (exclusive for mutations, shared for reads);
//! saves are atomic temp-file replaces; a corrupt file fails closed and is
//! never overwritten. Equivalent concurrent scans (same principal, profile,
//! and configuration fingerprint) coalesce onto the existing running job —
//! unless that job's terminal outcome is retained in memory after a failed
//! terminal write (see `pending_terminals`), in which case it is never
//! resurrected as a live handle.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sweeper_core::settings::SweeperSettings;

use crate::pairing::{acquire_file_lock, hash_hex, load_json_from_path, persist_json, random_hex};

/// Lifecycle state of a durable scan job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    /// Created; the worker thread has not started yet.
    Queued,
    /// The background scan is running.
    Running,
    /// Scan finished; the minimized report is available.
    Completed,
    /// Cancellation was honored at a safe boundary.
    Cancelled,
    /// The scan failed (sanitized reason only, never local detail).
    Failed,
    /// The daemon stopped while the job was active; never blindly resumed.
    Interrupted,
}

impl JobStatus {
    /// Whether the job is in a non-terminal state.
    pub fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }

    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }
}

/// A Sweeper-owned named cleanup profile (#193). Hosts name a profile; they
/// can never name paths. `Full` always includes the C: scan plus the
/// configured locations (the user's settings, including Custom Paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanProfile {
    /// Wire name a host passes (`full`, `developer-caches`).
    pub name: &'static str,
    /// Principal scope required to start this profile.
    pub required_scope: &'static str,
    /// Whether the profile always includes a C: scan.
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels reported for the profile.
    pub scope_labels: &'static [&'static str],
}

/// Every profile this ticket offers. Worktree/project profiles belong to
/// the later worktree-classification tickets and are rejected here.
pub const SCAN_PROFILES: [ScanProfile; 2] = [
    ScanProfile {
        name: "full",
        required_scope: "scan:full",
        includes_c_scan: true,
        scope_labels: &["C:", "configured-locations"],
    },
    ScanProfile {
        name: "developer-caches",
        required_scope: "scan:developer-caches",
        includes_c_scan: false,
        scope_labels: &["developer-caches"],
    },
];

/// Resolve a host-supplied profile name to its server-side definition.
pub fn profile_by_name(name: &str) -> Option<ScanProfile> {
    SCAN_PROFILES
        .iter()
        .find(|profile| profile.name == name)
        .copied()
}

/// Apply a profile to the user's settings, producing the effective scan
/// settings. A profile is a contract: `developer-caches` scans Tier 2
/// developer caches only (Tier 2 forced on regardless of the user's toggle,
/// no configured Custom Paths); `full` always includes a C: scan, so every
/// tier enable is forced on for this profile — optional GUI tier toggles
/// alone must never let `full` degrade to an empty scan while it advertises
/// `includes_c_scan`. Configured Custom Paths and every other setting
/// (minimum age, elevation targets) are preserved for `full`; downstream
/// Protected Path / allowlist rules still apply inside the scanner.
pub fn effective_settings(profile: ScanProfile, settings: &SweeperSettings) -> SweeperSettings {
    if profile.name == "developer-caches" {
        let mut effective = settings.clone();
        effective.enable_tier1 = false;
        effective.enable_tier2 = true;
        effective.enable_tier3 = false;
        effective.enable_elevation_targets = false;
        effective.custom_paths.clear();
        effective
    } else {
        let mut effective = settings.clone();
        effective.enable_tier1 = true;
        effective.enable_tier2 = true;
        effective.enable_tier3 = true;
        effective
    }
}

/// Configuration fingerprint for dedupe: a SHA-256 over the profile name and
/// the effective settings shape. Custom Paths enter only as hashes, so the
/// fingerprint itself never reveals a local path.
pub fn config_fingerprint(profile: &str, settings: &SweeperSettings) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile.as_bytes());
    hasher.update(
        format!(
            "|t1={}|t2={}|t3={}|elev={}|age={}|unknown={}|stale={}",
            settings.enable_tier1,
            settings.enable_tier2,
            settings.enable_tier3,
            settings.enable_elevation_targets,
            settings.min_age_hours,
            settings.allow_delete_unknown,
            settings.stale_project_days,
        )
        .as_bytes(),
    );
    for path in &settings.custom_paths {
        hasher.update(hash_hex(path).as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// One progress snapshot persisted with the job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobProgress {
    /// Targets completed so far.
    pub completed_targets: u32,
    /// Total targets in this scan.
    pub total_targets: u32,
    /// Items observed so far.
    pub scanned_items: u64,
    /// Bytes observed so far.
    pub scanned_bytes: u64,
    /// Current target label (a Target name, never a path).
    pub current_target_name: Option<String>,
}

/// Per-category totals shown in job/report summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySummary {
    /// Category identifier (the Target id).
    pub category: String,
    /// Non-sensitive label (the Target name).
    pub label: String,
    /// Risk classification label (`Safe`, `Caution`, `Unknown`, `Protected`).
    pub risk: String,
    /// Eligible bytes in this category.
    pub size_bytes: u64,
    /// Item count in this category.
    pub item_count: u64,
    /// Skipped entry count in this category.
    pub skipped_count: u64,
    /// Skip reason codes observed in this category.
    pub skip_reason_codes: Vec<String>,
}

/// One stored report item. `local_path` stays in the local store only; the
/// minimized projection exposes `item_id`, `category`, `label`, `risk`,
/// `size_bytes`, and `reason_codes` and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReportItem {
    /// Stable opaque item identifier (unique within the job).
    pub item_id: String,
    /// Category identifier (the Target id).
    pub category: String,
    /// Non-sensitive label (the Target name).
    pub label: String,
    /// Risk classification label.
    pub risk: String,
    /// Item size in bytes.
    pub size_bytes: u64,
    /// Machine-readable reason codes (e.g. `eligible`, `minimum_age`).
    pub reason_codes: Vec<String>,
    /// Whether the item satisfies Minimum Age eligibility.
    pub eligible: bool,
    /// Local path — local store only, never sent to an agent host.
    pub local_path: String,
}

/// One durable profile-scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredJob {
    /// High-entropy durable handle (principal-bound).
    pub job_id: String,
    /// Owning pairing id (the authenticated principal).
    pub pairing_id: String,
    /// Owning principal name at start time.
    pub principal_name: String,
    /// Profile name (`full` / `developer-caches`).
    pub profile: String,
    /// Current lifecycle status.
    pub status: JobStatus,
    /// Creation time (unix seconds).
    pub created_at_unix_secs: u64,
    /// Last update time (unix seconds).
    pub updated_at_unix_secs: u64,
    /// Latest persisted progress.
    pub progress: JobProgress,
    /// A cancellation was requested (by the owning host or the GUI user).
    pub cancel_requested: bool,
    /// Whether the profile always includes a C: scan.
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels for the profile.
    pub scope_labels: Vec<String>,
    /// Configuration fingerprint used for dedupe.
    pub config_fingerprint: String,
    /// Sanitized failure reason code when `status == Failed`.
    pub failure_reason: Option<String>,
    /// Per-category summaries.
    pub categories: Vec<CategorySummary>,
    /// Total report items. The items themselves are NOT here: they live in
    /// the per-job items file and are read through
    /// [`JobStore::report_page`], so metadata clones never carry them.
    pub total_item_count: u64,
    /// Total skipped entries across categories.
    pub total_skipped_count: u64,
    /// Total eligible bytes across categories.
    pub total_size_bytes: u64,
}

/// Terminal outcome recorded by the worker thread.
#[derive(Debug, Clone)]
pub enum JobOutcome {
    /// Scan completed with its minimized report content.
    Completed {
        /// Per-category summaries.
        categories: Vec<CategorySummary>,
        /// Report items (local store only).
        items: Vec<StoredReportItem>,
    },
    /// The scan was cancelled cooperatively.
    Cancelled,
    /// The scan failed; carries a fixed sanitized reason code.
    Failed(&'static str),
}

/// Parameters for creating (or coalescing onto) a scan job.
#[derive(Debug, Clone)]
pub struct CreateJobParams {
    /// Owning pairing id.
    pub pairing_id: String,
    /// Owning principal name.
    pub principal_name: String,
    /// Profile definition.
    pub profile: ScanProfile,
    /// Configuration fingerprint of the effective settings.
    pub fingerprint: String,
    /// Creation time (unix seconds).
    pub now_unix_secs: u64,
}

/// Parameters for recording a worker's terminal outcome.
#[derive(Debug)]
pub struct FinishJobParams<'a> {
    /// Durable handle of the job to finish.
    pub job_id: &'a str,
    /// Terminal outcome recorded by the worker.
    pub outcome: JobOutcome,
    /// Latest persisted progress at completion.
    pub progress: JobProgress,
    /// Completion time (unix seconds).
    pub now_unix_secs: u64,
}

/// Job-store errors. Messages are fixed categories only: no paths, secrets,
/// or OS detail ever cross this boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    /// No job with that id exists for the requesting principal.
    #[error("scan job not found")]
    NotFound,
    /// Persistence failed (sanitized).
    #[error("failed to persist scan job state")]
    PersistFailed,
    /// Secure randomness unavailable.
    #[error("secure randomness unavailable")]
    RandomUnavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JobAuditEvent {
    ts_unix_secs: u64,
    event: String,
    job_id: String,
    pairing_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct JobsState {
    #[serde(default)]
    jobs: Vec<StoredJob>,
    #[serde(default)]
    audit: Vec<JobAuditEvent>,
    /// Report items by job id. In-memory backends keep them here; for the
    /// file backend this map is scratch within one locked operation (a
    /// single preloaded job for reads, the finishing job's items for
    /// writes) and is never serialized into the metadata file — items are
    /// persisted to their per-job files instead.
    #[serde(default, skip)]
    items_by_job: HashMap<String, Vec<StoredReportItem>>,
}

/// A terminal outcome whose durable write has not yet succeeded. Retained
/// in memory by the store that attempted the write: status polling and
/// report reads consult it (so callers reach the terminal state), and
/// dedupe ignores the job (so an equivalent start spawns a fresh worker
/// instead of resurrecting the dead handle). A later successful flush —
/// worker retry, explicit [`JobStore::flush_pending_terminals`], or the
/// startup sweep — reconciles or clears it.
#[derive(Debug, Clone)]
struct PendingTerminal {
    outcome: JobOutcome,
    progress: JobProgress,
    now_unix_secs: u64,
}

/// One bounded report page: the job metadata plus only the requested slice
/// of its items and the job's total item count.
#[derive(Debug, Clone)]
pub struct ReportPage {
    /// The (possibly pending-overlayed) job metadata.
    pub job: StoredJob,
    /// The bounded page slice (at most the requested limit).
    pub items: Vec<StoredReportItem>,
    /// Total items in the job's report.
    pub total_item_count: u64,
}

/// Lifetime singleton guard for the daemon binary: while held, no other
/// daemon process may run against the same job store. Acquired BEFORE any
/// startup recovery sweep so a second launch fails fast without touching
/// the first daemon's stored jobs; released only when the daemon exits.
#[derive(Debug)]
pub struct DaemonSingletonGuard {
    _file: std::fs::File,
}

/// Bounded terminal-write attempts by a worker before it releases
/// ownership with the outcome retained in memory.
const FINISH_MAX_ATTEMPTS: u32 = 5;

#[derive(Debug)]
enum Backend {
    File(PathBuf),
    Memory(Mutex<JobsState>),
    Unconfigured,
}

/// Durable job store (file-backed in production, in-memory in tests).
#[derive(Debug)]
pub struct JobStore {
    backend: Backend,
    /// Terminal outcomes retained after a failed durable write, by job id.
    pending_terminals: Mutex<HashMap<String, PendingTerminal>>,
    /// Test seam: the next N `finish` attempts fail transiently
    /// (`PersistFailed`) before the real write is attempted. Always zero in
    /// production wiring.
    injected_finish_failures: AtomicU32,
}

impl JobStore {
    fn fresh(backend: Backend) -> Self {
        Self {
            backend,
            pending_terminals: Mutex::new(HashMap::new()),
            injected_finish_failures: AtomicU32::new(0),
        }
    }

    /// Create a store persisted at `path` (beside `daemon-state.json`).
    pub fn with_path(path: PathBuf) -> Self {
        Self::fresh(Backend::File(path))
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self::fresh(Backend::Memory(Mutex::new(JobsState::default())))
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

    fn consume_injected_finish_failure(&self) -> bool {
        loop {
            let remaining = self.injected_finish_failures.load(Ordering::SeqCst);
            if remaining == 0 {
                return false;
            }
            if self
                .injected_finish_failures
                .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// How many terminal outcomes are currently retained in memory awaiting
    /// a successful durable write.
    pub fn pending_terminal_count(&self) -> usize {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn pending_terminal(&self, job_id: &str) -> Option<PendingTerminal> {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(job_id)
            .cloned()
    }

    fn retain_pending(
        &self,
        job_id: &str,
        outcome: &JobOutcome,
        progress: &JobProgress,
        now_unix_secs: u64,
    ) {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                job_id.to_string(),
                PendingTerminal {
                    outcome: outcome.clone(),
                    progress: progress.clone(),
                    now_unix_secs,
                },
            );
    }

    fn clear_pending(&self, job_id: &str) {
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(job_id);
    }

    /// The per-job items directory belonging to a metadata file.
    fn items_dir_for(metadata_path: &Path) -> PathBuf {
        match metadata_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) => parent.join("daemon-jobs-items"),
            None => PathBuf::from("daemon-jobs-items"),
        }
    }

    /// The items file for one job, or `None` for an id that cannot be a
    /// job handle (empty or carrying any path separator / parent segment),
    /// so a caller-supplied id can never escape the items directory.
    fn items_path_for(metadata_path: &Path, job_id: &str) -> Option<PathBuf> {
        if job_id.is_empty()
            || job_id.contains('/')
            || job_id.contains('\\')
            || job_id.contains("..")
        {
            return None;
        }
        Some(Self::items_dir_for(metadata_path).join(format!("{job_id}.json")))
    }

    /// Acquire the lifetime singleton guard for this store (file-backed
    /// stores only; fails closed otherwise). The guard is keyed to a lock
    /// file beside the metadata file, independent of the daemon port, so
    /// two daemons on ephemeral port 0 still exclude each other.
    pub fn try_acquire_singleton(&self) -> Result<DaemonSingletonGuard, JobError> {
        match &self.backend {
            Backend::File(path) => {
                let lock_path = crate::pairing::suffixed_path(path, ".singleton.lock");
                let file = crate::pairing::try_acquire_singleton_lock(&lock_path)
                    .map_err(|_| JobError::PersistFailed)?;
                Ok(DaemonSingletonGuard { _file: file })
            }
            Backend::Memory(_) | Backend::Unconfigured => Err(JobError::PersistFailed),
        }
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

    fn with_locked_state<T>(
        &self,
        exclusive: bool,
        lock_deadline: Option<Instant>,
        preload_items_for: Option<&str>,
        f: impl FnOnce(&mut JobsState) -> (Result<T, JobError>, bool),
    ) -> Result<T, JobError> {
        match &self.backend {
            Backend::File(path) => {
                let _lock = acquire_file_lock(path, exclusive, lock_deadline)
                    .map_err(|_| JobError::PersistFailed)?;
                let mut state: JobsState =
                    load_json_from_path(path).map_err(|_| JobError::PersistFailed)?;
                // Bounded items read: preload ONLY the requested job's
                // per-job items file, never the whole archive.
                if let Some(job_id) = preload_items_for {
                    if let Some(items_path) = Self::items_path_for(path, job_id) {
                        let items: Vec<StoredReportItem> = load_json_from_path(&items_path)
                            .map_err(|_| JobError::PersistFailed)?;
                        state.items_by_job.insert(job_id.to_string(), items);
                    }
                }
                let (result, dirty) = f(&mut state);
                if dirty {
                    // Items land in their per-job files BEFORE the metadata
                    // that makes the job terminal, so a crash can never
                    // leave a completed job whose items were never written.
                    for (job_id, items) in &state.items_by_job {
                        if let Some(items_path) = Self::items_path_for(path, job_id) {
                            persist_json(&items_path, items)
                                .map_err(|_| JobError::PersistFailed)?;
                        }
                    }
                    persist_json(path, &state).map_err(|_| JobError::PersistFailed)?;
                }
                result
            }
            Backend::Memory(memory) => {
                let mut guard = memory.lock().unwrap_or_else(|e| e.into_inner());
                let (result, _) = f(&mut guard);
                result
            }
            Backend::Unconfigured => Err(JobError::PersistFailed),
        }
    }

    fn record(state: &mut JobsState, now: u64, event: &str, job: &StoredJob) {
        state.audit.push(JobAuditEvent {
            ts_unix_secs: now,
            event: event.to_string(),
            job_id: job.job_id.clone(),
            pairing_id: job.pairing_id.clone(),
        });
    }

    /// Create a job, or return the equivalent active job (same principal,
    /// profile, and configuration fingerprint) with `deduped == true`. A
    /// job whose terminal outcome is retained in memory after a failed
    /// write is NOT equivalent-active: dedupe skips it so a fresh job (and
    /// worker) is created instead of resurrecting the dead handle.
    pub fn create_or_existing(
        &self,
        params: CreateJobParams,
    ) -> Result<(StoredJob, bool), JobError> {
        let job_id = random_hex(16).map_err(|_| JobError::RandomUnavailable)?;
        let profile_name = params.profile.name.to_string();
        let retained: std::collections::HashSet<String> = self
            .pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        self.with_locked_state(true, None, None, |state| {
            if let Some(existing) = state.jobs.iter().find(|job| {
                job.pairing_id == params.pairing_id
                    && job.profile == profile_name
                    && job.config_fingerprint == params.fingerprint
                    && job.status.is_active()
                    && !retained.contains(&job.job_id)
            }) {
                return (Ok((existing.clone(), true)), false);
            }
            let job = StoredJob {
                job_id: job_id.clone(),
                pairing_id: params.pairing_id.clone(),
                principal_name: params.principal_name.clone(),
                profile: profile_name,
                status: JobStatus::Queued,
                created_at_unix_secs: params.now_unix_secs,
                updated_at_unix_secs: params.now_unix_secs,
                progress: JobProgress::default(),
                cancel_requested: false,
                includes_c_scan: params.profile.includes_c_scan,
                scope_labels: params
                    .profile
                    .scope_labels
                    .iter()
                    .map(|label| label.to_string())
                    .collect(),
                config_fingerprint: params.fingerprint.clone(),
                failure_reason: None,
                categories: Vec::new(),
                total_item_count: 0,
                total_skipped_count: 0,
                total_size_bytes: 0,
            };
            Self::record(state, params.now_unix_secs, "scan_job_started", &job);
            state.jobs.push(job.clone());
            (Ok((job, false)), true)
        })
    }

    /// Fetch one job's metadata (never its items). `pairing_id` restricts
    /// visibility to the owning principal (`None` is the local GUI user,
    /// who may see every job). A retained terminal outcome overlays the
    /// persisted record so polling reaches the terminal state even while
    /// the durable write is still failing.
    pub fn get(&self, job_id: &str, pairing_id: Option<&str>) -> Result<StoredJob, JobError> {
        let mut job = self.with_locked_state(false, None, None, |state| {
            (
                find_owned(state, job_id, pairing_id)
                    .cloned()
                    .ok_or(JobError::NotFound),
                false,
            )
        })?;
        if let Some(pending) = self.pending_terminal(&job.job_id) {
            apply_pending_overlay(&mut job, &pending);
        }
        Ok(job)
    }

    /// List every job's metadata, newest first (GUI surface). Items are
    /// never loaded or cloned here — only totals ride along.
    pub fn list(&self) -> Result<Vec<StoredJob>, JobError> {
        let pending: HashMap<String, PendingTerminal> = self
            .pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut jobs = self.with_locked_state(false, None, None, |state| {
            let mut jobs = state.jobs.clone();
            jobs.reverse();
            (Ok(jobs), false)
        })?;
        for job in &mut jobs {
            if let Some(pending) = pending.get(&job.job_id) {
                apply_pending_overlay(job, pending);
            }
        }
        Ok(jobs)
    }

    /// One bounded report page for a job: metadata plus only the requested
    /// slice `[offset, offset + limit)` of its per-job items (loaded from
    /// that job's items file alone, or from a retained terminal outcome).
    pub fn report_page(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<ReportPage, JobError> {
        let pending = self.pending_terminal(job_id);
        let (mut job, all_items) = self.with_locked_state(false, None, Some(job_id), |state| {
            let Some(found) = find_owned(state, job_id, pairing_id) else {
                return (Err(JobError::NotFound), false);
            };
            let job = found.clone();
            let items = match &pending {
                Some(pending) => pending_items(pending, &job),
                None => state
                    .items_by_job
                    .get(&job.job_id)
                    .cloned()
                    .unwrap_or_default(),
            };
            (Ok((job, items)), false)
        })?;
        if let Some(pending) = &pending {
            apply_pending_overlay(&mut job, pending);
        }
        let total_item_count = all_items.len() as u64;
        let items = all_items.into_iter().skip(offset).take(limit).collect();
        Ok(ReportPage {
            job,
            items,
            total_item_count,
        })
    }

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
    /// `NotFound`; an inapplicable job is an unchanged success.
    fn update_job(
        &self,
        job_id: &str,
        now: u64,
        update: impl FnOnce(&mut StoredJob) -> bool,
    ) -> Result<(), JobError> {
        self.with_locked_state(true, None, None, |state| match find_mut(state, job_id) {
            Some(job) => {
                let dirty = update(job);
                if dirty {
                    job.updated_at_unix_secs = now;
                }
                (Ok(()), dirty)
            }
            None => (Err(JobError::NotFound), false),
        })
    }

    /// Whether cancellation was requested for this job (worker poll). Any
    /// store failure reads as `false` so a transient error never aborts a
    /// scan on its own; the in-process cancel registry is the fast path.
    pub fn is_cancel_requested(&self, job_id: &str) -> bool {
        self.get(job_id, None)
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
        let pending = self.pending_terminal(job_id);
        self.with_locked_state(true, None, None, |state| {
            let Some(job) = find_mut_owned(state, job_id, pairing_id) else {
                return (Err(JobError::NotFound), false);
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
                Self::record(state, now, "scan_job_cancel_requested", &snapshot);
                return (Ok(snapshot), true);
            }
            (Ok(job.clone()), false)
        })
    }

    /// Record the worker's terminal outcome (one attempt). A completion
    /// that raced a cancellation request lands as `Cancelled` with no
    /// report items. The lock wait per attempt is short (250 ms) so a
    /// wedged peer cannot stall the worker: on `PersistFailed` the outcome
    /// is retained in memory (consulted by polling/report/dedupe) and the
    /// caller reconciles it via [`Self::finish_with_retry`] or
    /// [`Self::flush_pending_terminals`] once the store recovers.
    pub fn finish(&self, params: FinishJobParams<'_>) -> Result<(), JobError> {
        let FinishJobParams {
            job_id,
            outcome,
            progress,
            now_unix_secs: now,
        } = params;
        if self.consume_injected_finish_failure() {
            self.retain_pending(job_id, &outcome, &progress, now);
            return Err(JobError::PersistFailed);
        }
        let retained_outcome = outcome.clone();
        let retained_progress = progress.clone();
        let owned_job_id = job_id.to_string();
        let deadline = Instant::now() + Duration::from_millis(250);
        let result = self.with_locked_state(true, Some(deadline), None, |state| {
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
            job.updated_at_unix_secs = now;
            job.progress = progress;
            let event = apply_outcome(job, outcome, items_by_job);
            let snapshot = job.clone();
            Self::record(state, now, event, &snapshot);
            (Ok(()), true)
        });
        match result {
            Ok(()) => {
                self.clear_pending(&owned_job_id);
                Ok(())
            }
            Err(JobError::PersistFailed) => {
                self.retain_pending(&owned_job_id, &retained_outcome, &retained_progress, now);
                Err(JobError::PersistFailed)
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

    /// Reconcile every retained terminal outcome with one fresh attempt
    /// each; returns how many were flushed to durable storage. Retained
    /// outcomes whose write still fails stay retained.
    pub fn flush_pending_terminals(&self) -> usize {
        let retained: Vec<(String, PendingTerminal)> = self
            .pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(job_id, pending)| (job_id.clone(), pending.clone()))
            .collect();
        let mut flushed = 0;
        for (job_id, pending) in &retained {
            if self
                .finish(FinishJobParams {
                    job_id,
                    outcome: pending.outcome.clone(),
                    progress: pending.progress.clone(),
                    now_unix_secs: pending.now_unix_secs,
                })
                .is_ok()
            {
                flushed += 1;
            }
        }
        flushed
    }

    /// Daemon-startup sweep: first reconcile any retained terminal
    /// outcomes from this process, then jobs left active by a previous
    /// daemon process are marked interrupted rather than blindly resumed.
    /// Retained outcomes that still cannot be written are cleared here —
    /// the sweep's Interrupted is their durable terminal state.
    pub fn mark_interrupted_on_startup(&self, now: u64) -> Result<(), JobError> {
        let _ = self.flush_pending_terminals();
        self.pending_terminals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.with_locked_state(true, None, None, |state| {
            let mut dirty = false;
            for job in &mut state.jobs {
                if job.status.is_active() {
                    job.status = JobStatus::Interrupted;
                    job.updated_at_unix_secs = now;
                    dirty = true;
                }
            }
            (Ok(()), dirty)
        })
    }
}

/// Overlay a retained terminal outcome onto a persisted job record so
/// reads observe the terminal state before the durable write lands. Mirrors
/// [`apply_outcome`]'s semantics, including the cancellation race.
fn apply_pending_overlay(job: &mut StoredJob, pending: &PendingTerminal) {
    job.progress = pending.progress.clone();
    job.updated_at_unix_secs = pending.now_unix_secs;
    match &pending.outcome {
        JobOutcome::Completed { categories, items } if !job.cancel_requested => {
            job.total_size_bytes = categories.iter().map(|c| c.size_bytes).sum();
            job.total_skipped_count = categories.iter().map(|c| c.skipped_count).sum();
            job.total_item_count = items.len() as u64;
            job.categories = categories.clone();
            job.failure_reason = None;
            job.status = JobStatus::Completed;
        }
        JobOutcome::Completed { .. } | JobOutcome::Cancelled => {
            job.status = JobStatus::Cancelled;
        }
        JobOutcome::Failed(reason) => {
            job.failure_reason = Some(reason.to_string());
            job.status = JobStatus::Failed;
        }
    }
}

/// The items a retained outcome contributes to a report read: the completed
/// items, unless the completion raced a cancellation (then none, exactly
/// like the durable path).
fn pending_items(pending: &PendingTerminal, job: &StoredJob) -> Vec<StoredReportItem> {
    match &pending.outcome {
        JobOutcome::Completed { items, .. } if !job.cancel_requested => items.clone(),
        _ => Vec::new(),
    }
}

fn apply_outcome(
    job: &mut StoredJob,
    outcome: JobOutcome,
    items_by_job: &mut HashMap<String, Vec<StoredReportItem>>,
) -> &'static str {
    match outcome {
        JobOutcome::Completed { categories, items } if !job.cancel_requested => {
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

/// Whether `job` matches the mutable lookup by handle and, when a
/// principal is named, by owning pairing. `None` names the local GUI user,
/// who may reach every job.
fn job_matches(job: &StoredJob, job_id: &str, pairing_id: Option<&str>) -> bool {
    job.job_id == job_id && pairing_id.is_none_or(|owner| job.pairing_id == owner)
}

fn find_owned<'a>(
    state: &'a JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a StoredJob> {
    state
        .jobs
        .iter()
        .find(|job| job_matches(job, job_id, pairing_id))
}

fn find_mut<'a>(state: &'a mut JobsState, job_id: &str) -> Option<&'a mut StoredJob> {
    find_mut_owned(state, job_id, None)
}

fn find_mut_owned<'a>(
    state: &'a mut JobsState,
    job_id: &str,
    pairing_id: Option<&str>,
) -> Option<&'a mut StoredJob> {
    state
        .jobs
        .iter_mut()
        .find(|job| job_matches(job, job_id, pairing_id))
}

/// JSON projection of a job for MCP/GUI payloads: metadata, progress, and
/// category summaries — never report items' local paths, never secrets.
pub fn job_json(job: &StoredJob, deduped: bool) -> serde_json::Value {
    serde_json::json!({
        "job_id": job.job_id,
        "pairing_id": job.pairing_id,
        "principal_name": job.principal_name,
        "profile": job.profile,
        "status": job.status.label(),
        "includes_c_scan": job.includes_c_scan,
        "scope_labels": job.scope_labels,
        "created_at_unix_secs": job.created_at_unix_secs,
        "updated_at_unix_secs": job.updated_at_unix_secs,
        "completed_targets": job.progress.completed_targets,
        "total_targets": job.progress.total_targets,
        "scanned_items": job.progress.scanned_items.to_string(),
        "scanned_bytes": job.progress.scanned_bytes.to_string(),
        "current_target_name": job.progress.current_target_name,
        "cancel_requested": job.cancel_requested,
        "failure_reason": job.failure_reason,
        "total_item_count": job.total_item_count.to_string(),
        "total_skipped_count": job.total_skipped_count.to_string(),
        "total_size_bytes": job.total_size_bytes.to_string(),
        "deduped": deduped,
        "categories": job.categories.iter().map(category_json).collect::<Vec<_>>(),
    })
}

fn category_json(category: &CategorySummary) -> serde_json::Value {
    serde_json::json!({
        "category": category.category,
        "label": category.label,
        "risk": category.risk,
        "size_bytes": category.size_bytes.to_string(),
        "item_count": category.item_count.to_string(),
        "skipped_count": category.skipped_count.to_string(),
        "skip_reason_codes": category.skip_reason_codes,
    })
}

/// Minimized report-item projection: the only item shape that ever crosses
/// the MCP boundary (and the GUI DTO boundary).
pub fn minimized_item_json(item: &StoredReportItem) -> serde_json::Value {
    serde_json::json!({
        "item_id": item.item_id,
        "category": item.category,
        "label": item.label,
        "risk": item.risk,
        "size_bytes": item.size_bytes.to_string(),
        "reason_codes": item.reason_codes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singleton_guard_excludes_second_holder_until_released() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let other = JobStore::with_path(path);

        let guard = store
            .try_acquire_singleton()
            .expect("first holder acquires the singleton");
        assert_eq!(
            other.try_acquire_singleton().err(),
            Some(JobError::PersistFailed),
            "a second holder must fail fast while the guard lives"
        );

        drop(guard);
        let reacquired = other
            .try_acquire_singleton()
            .expect("singleton acquirable again after release");
        drop(reacquired);
    }

    #[test]
    fn singleton_guard_fails_closed_without_a_file_backing() {
        assert_eq!(
            JobStore::new_in_memory().try_acquire_singleton().err(),
            Some(JobError::PersistFailed)
        );
        assert_eq!(
            JobStore::unconfigured().try_acquire_singleton().err(),
            Some(JobError::PersistFailed)
        );
    }
}
