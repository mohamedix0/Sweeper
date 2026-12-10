//! Durable profile-scan job state shared by the GUI and the local daemon
//! (#193). One JSON file (`daemon-jobs.json`, beside `daemon-state.json`)
//! holds scan jobs started by paired agent hosts: principal binding,
//! profile, progress, category summaries, and the local report items.
//! Report items keep their local path **only** in this per-user store —
//! the minimized agent/GUI projections never carry it (see
//! [`minimized_item_json`]).
//!
//! Concurrency mirrors the pairing store: every operation reloads the file
//! under an interprocess lock (exclusive for mutations, shared for reads);
//! saves are atomic temp-file replaces; a corrupt file fails closed and is
//! never overwritten. Equivalent concurrent scans (same principal, profile,
//! and configuration fingerprint) coalesce onto the existing running job.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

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
/// settings. `full` is the settings as configured; `developer-caches`
/// scans Tier 2 developer caches only (no configured Custom Paths).
pub fn effective_settings(profile: ScanProfile, settings: &SweeperSettings) -> SweeperSettings {
    if profile.name == "developer-caches" {
        let mut effective = settings.clone();
        effective.enable_tier1 = false;
        effective.enable_tier3 = false;
        effective.enable_elevation_targets = false;
        effective.custom_paths.clear();
        effective
    } else {
        settings.clone()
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
    /// Stored report items (completed jobs only).
    pub items: Vec<StoredReportItem>,
    /// Total report items.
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
}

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
}

impl JobStore {
    /// Create a store persisted at `path` (beside `daemon-state.json`).
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            backend: Backend::File(path),
        }
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self {
            backend: Backend::Memory(Mutex::new(JobsState::default())),
        }
    }

    /// Create a store with no durable backing: operations fail closed.
    pub fn unconfigured() -> Self {
        Self {
            backend: Backend::Unconfigured,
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
        f: impl FnOnce(&mut JobsState) -> (Result<T, JobError>, bool),
    ) -> Result<T, JobError> {
        match &self.backend {
            Backend::File(path) => {
                let _lock = acquire_file_lock(path, exclusive, lock_deadline)
                    .map_err(|_| JobError::PersistFailed)?;
                let mut state: JobsState =
                    load_json_from_path(path).map_err(|_| JobError::PersistFailed)?;
                let (result, dirty) = f(&mut state);
                if dirty {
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
    /// profile, and configuration fingerprint) with `deduped == true`.
    pub fn create_or_existing(
        &self,
        params: CreateJobParams,
    ) -> Result<(StoredJob, bool), JobError> {
        let job_id = random_hex(16).map_err(|_| JobError::RandomUnavailable)?;
        let profile_name = params.profile.name.to_string();
        self.with_locked_state(true, None, |state| {
            if let Some(existing) = state.jobs.iter().find(|job| {
                job.pairing_id == params.pairing_id
                    && job.profile == profile_name
                    && job.config_fingerprint == params.fingerprint
                    && job.status.is_active()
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
                items: Vec::new(),
                total_item_count: 0,
                total_skipped_count: 0,
                total_size_bytes: 0,
            };
            Self::record(state, params.now_unix_secs, "scan_job_started", &job);
            state.jobs.push(job.clone());
            (Ok((job, false)), true)
        })
    }

    /// Fetch one job. `pairing_id` restricts visibility to the owning
    /// principal (`None` is the local GUI user, who may see every job).
    pub fn get(&self, job_id: &str, pairing_id: Option<&str>) -> Result<StoredJob, JobError> {
        self.with_locked_state(false, None, |state| {
            (
                find_owned(state, job_id, pairing_id)
                    .cloned()
                    .ok_or(JobError::NotFound),
                false,
            )
        })
    }

    /// List every job, newest first (GUI surface).
    pub fn list(&self) -> Result<Vec<StoredJob>, JobError> {
        self.with_locked_state(false, None, |state| {
            let mut jobs = state.jobs.clone();
            jobs.reverse();
            (Ok(jobs), false)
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
        self.with_locked_state(true, None, |state| match find_mut(state, job_id) {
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
        self.with_locked_state(true, None, |state| {
            let Some(job) = find_mut_owned(state, job_id, pairing_id) else {
                return (Err(JobError::NotFound), false);
            };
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

    /// Record the worker's terminal outcome. A completion that raced a
    /// cancellation request lands as `Cancelled` with no report items.
    pub fn finish(&self, params: FinishJobParams<'_>) -> Result<(), JobError> {
        let FinishJobParams {
            job_id,
            outcome,
            progress,
            now_unix_secs: now,
        } = params;
        self.with_locked_state(true, None, |state| {
            let Some(job) = find_mut(state, job_id) else {
                return (Err(JobError::NotFound), false);
            };
            if !job.status.is_active() {
                return (Ok(()), false);
            }
            job.updated_at_unix_secs = now;
            job.progress = progress;
            let event = apply_outcome(job, outcome);
            let snapshot = job.clone();
            Self::record(state, now, event, &snapshot);
            (Ok(()), true)
        })
    }

    /// Daemon-startup sweep: jobs left active by a previous daemon process
    /// are marked interrupted rather than blindly resumed.
    pub fn mark_interrupted_on_startup(&self, now: u64) -> Result<(), JobError> {
        self.with_locked_state(true, None, |state| {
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

fn apply_outcome(job: &mut StoredJob, outcome: JobOutcome) -> &'static str {
    match outcome {
        JobOutcome::Completed { categories, items } if !job.cancel_requested => {
            job.total_size_bytes = categories.iter().map(|c| c.size_bytes).sum();
            job.total_skipped_count = categories.iter().map(|c| c.skipped_count).sum();
            job.total_item_count = items.len() as u64;
            job.categories = categories;
            job.items = items;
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
