//! Durable scan-job data model: status, stored records, outcomes, and the
//! parameter/result shapes crossing the store boundary. No logic beyond
//! the status predicates/labels lives here.

use std::fmt;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sweeper_core::Risk;

use super::profile::ScanProfile;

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
    /// Typed risk classification (serde wire form is the variant name,
    /// e.g. `Safe` — unchanged from the former string label).
    pub risk: Risk,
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
    /// Typed risk classification (serde wire form is the variant name).
    pub risk: Risk,
    /// Item size in bytes.
    pub size_bytes: u64,
    /// Machine-readable reason codes (e.g. `eligible`, `minimum_age`).
    pub reason_codes: Vec<String>,
    /// Whether the item satisfies Minimum Age eligibility.
    pub eligible: bool,
    /// Local path — local store only, never sent to an agent host.
    pub local_path: String,
    /// Resolved target root containing this item (or the item itself for
    /// root-style items) — local store only. Empty for legacy/handcrafted
    /// records, which execution then skips fail-closed.
    #[serde(default)]
    pub target_root: String,
    /// Scan-time last-write time (unix seconds), when observed.
    #[serde(default)]
    pub mtime_unix_secs: Option<u64>,
    /// Scan-time filesystem identity (volume serial + file index) bound at
    /// scan completion; execution revalidates it on the opened handle.
    /// `None` skips execution fail-closed rather than deleting unverified.
    #[serde(default)]
    pub file_identity: Option<StoredFileIdentity>,
    /// Linked-worktree items (#197): the repository (main worktree)
    /// path the Safe Merged revalidation re-discovers from at
    /// execution time. Local store only, never sent to an agent host.
    /// `None` on every non-worktree item (and legacy records, which
    /// execution skips fail-closed for this category).
    #[serde(default)]
    pub worktree_repository_path: Option<String>,
    /// Linked-worktree items (#197): the branch observed at scan time
    /// (`None` for a detached HEAD), re-checked against fresh Git
    /// state at execution. Local store only.
    #[serde(default)]
    pub worktree_branch: Option<String>,
    /// Linked-worktree items (#216): the validated scan-time HEAD
    /// oid the approval binds to (attached and detached alike),
    /// re-checked against fresh Git state at candidate build and
    /// again at the deletion boundary; drift skips `head_changed`
    /// with zero deletions. Local store only — the minimized agent
    /// report projection never carries it. `None` on non-worktree
    /// items and on legacy records (sensitive legacy items then
    /// fail closed at revalidation; see ADR 0011).
    #[serde(default)]
    pub worktree_head_oid: Option<String>,
}

/// Report category of Safe Merged linked-worktree items (#197): the
/// stable category trust rules are keyed on, distinct from every
/// scan-target id so a worktree grant can never bind to a cache root.
pub const GIT_WORKTREE_CATEGORY: &str = "git-worktree";

/// Report category of sensitive linked-worktree items (#198, ADR
/// 0011): likely merged, detached, unmerged/unpushed, attached Safe
/// Merged in any pushed-evidence state (#214 interim posture), and
/// otherwise merge-uncertain clean worktrees. Trust rules key on
/// this category separately, so an allowance for the automatic
/// `git-worktree` category (or for any other category/principal)
/// never generalizes to sensitive confirmation items.
pub const GIT_WORKTREE_SENSITIVE_CATEGORY: &str = "git-worktree-sensitive";

/// Reason code marking sensitive-confirmation worktree items in
/// stored reports (#198): execution revalidation derives the exact
/// expected classification key from it plus the determining
/// classifier codes recorded at scan time.
pub const SENSITIVE_CONFIRMATION_CODE: &str = "sensitive_confirmation";

/// Whether a stored category names a worktree cleanup item (either
/// the automatic or the sensitive category).
pub fn is_worktree_category(category: &str) -> bool {
    category == GIT_WORKTREE_CATEGORY || category == GIT_WORKTREE_SENSITIVE_CATEGORY
}

/// Serializable scan-time filesystem identity stored beside a report item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredFileIdentity {
    /// Volume serial number.
    pub volume_serial: u32,
    /// 64-bit file index.
    pub file_index: u64,
}

impl From<StoredFileIdentity> for sweeper_core::remover::FileIdentity {
    fn from(stored: StoredFileIdentity) -> Self {
        Self {
            volume_serial: stored.volume_serial,
            file_index: stored.file_index,
        }
    }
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
    /// Whether the profile includes the system-drive anchor in its scan
    /// plan (not a guarantee the anchor ends up scanned).
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels for the profile.
    pub scope_labels: Vec<String>,
    /// Co-owning pairings admitted by cross-principal scan coalescing
    /// (#195; the creator in `pairing_id` is never listed here).
    #[serde(default)]
    pub shared_pairings: Vec<String>,
    /// Project labels snapshot from the creator's granted projects at
    /// creation (#195, for repository leases and scoped visibility).
    #[serde(default)]
    pub project_labels: Vec<String>,
    /// Configuration fingerprint used for dedupe.
    pub config_fingerprint: String,
    /// Sanitized failure reason code when `status == Failed`.
    pub failure_reason: Option<String>,
    /// Per-category summaries.
    pub categories: Vec<CategorySummary>,
    /// Total report items. The items themselves are NOT here: they live in
    /// the per-job items file and are read through
    /// [`JobStore::report_page_query`], so metadata clones never carry them.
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

/// Default report page size when a caller does not name one (single
/// source for the MCP and GUI pagination parsers).
pub const DEFAULT_REPORT_LIMIT: usize = 50;

/// Maximum report page size accepted by the store, MCP, and GUI parsers
/// (single source; enforced in the store layer regardless of caller).
pub const MAX_REPORT_LIMIT: usize = 200;

/// The `next_cursor` for a report page, fail-closed: a cursor is emitted
/// only when a FULL page (`returned == limit`, hence non-empty for any
/// valid limit) was returned AND more items remain (`offset + returned <
/// total`). A short or empty page against a metadata total claiming more
/// items (truncated/corrupt items store) yields `None` instead of
/// re-emitting the same offset forever. Single source for the GUI and
/// MCP derivations.
pub fn next_report_cursor(
    offset: usize,
    returned: usize,
    limit: usize,
    total: usize,
) -> Option<String> {
    if returned == 0 || returned < limit {
        return None;
    }
    let next_offset = offset.saturating_add(returned);
    (next_offset < total).then(|| next_offset.to_string())
}

/// Which surface claimed an execution: the local GUI (`gui`, local user)
/// or the daemon serving a paired host (`daemon`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimOwnerKind {
    /// Claimed by a local GUI execution.
    Gui,
    /// Claimed by a daemon (paired-host) execution.
    Daemon,
}

impl ClaimOwnerKind {
    /// Owner-aware recovery instruction appended to `AbandonFailed`:
    /// only restarting the CLAIMING application releases a held claim
    /// (the startup sweep reclaims a dead owner's claim), and the retry
    /// must use the ORIGINAL idempotency key so recorded outcomes replay
    /// instead of removal re-running. A fresh key cannot release a held
    /// claim and, after abandonment, would re-execute.
    pub fn recovery_hint(self) -> &'static str {
        match self {
            Self::Gui => "close and reopen the GUI, then retry with the original idempotency key",
            Self::Daemon => "restart the daemon, then retry with the original idempotency key",
        }
    }

    /// Guidance for a LIVE in-progress claim (round-13 #8 + round-15
    /// #6): the claim may be a healthy running execution, so callers
    /// WAIT and retry FIRST. If the claim remains stuck — e.g. the
    /// owning GUI died mid-execution and no sweep has run — the
    /// fallback names the owning application to restart (its startup
    /// sweep reclaims the dead owner). No idempotency-key demand here:
    /// several guarded operations (e.g. pending resolution) carry no
    /// key at all. Execution retries use [`Self::execution_wait_hint`].
    pub fn wait_hint(self) -> &'static str {
        match self {
            Self::Gui => {
                "wait for the running execution to finish, then retry; \
                 if the claim remains stuck, close and reopen the GUI"
            }
            Self::Daemon => {
                "wait for the running execution to finish, then retry; \
                 if the claim remains stuck, restart the daemon"
            }
        }
    }

    /// [`Self::wait_hint`] for an EXECUTION retry (round-15 #6): the
    /// retry must reuse the ORIGINAL idempotency key so preserved
    /// outcomes replay instead of removal re-running.
    pub fn execution_wait_hint(self) -> &'static str {
        match self {
            Self::Gui => {
                "wait for the running execution to finish, then retry with the original \
                 idempotency key; if the claim remains stuck, close and reopen the GUI \
                 and retry with the original idempotency key"
            }
            Self::Daemon => {
                "wait for the running execution to finish, then retry with the original \
                 idempotency key; if the claim remains stuck, restart the daemon \
                 and retry with the original idempotency key"
            }
        }
    }
}

impl fmt::Display for ClaimOwnerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.recovery_hint())
    }
}

/// Job-store errors. Messages are fixed categories only: no paths, secrets,
/// or OS detail ever cross this boundary.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JobError {
    /// No job with that id exists for the requesting principal.
    #[error("scan job not found")]
    NotFound,
    /// Caller-supplied input failed validation (fixed category only).
    #[error("invalid input")]
    InvalidInput,
    /// The submitted plan version is stale; nothing was executed. Carries
    /// the current version so callers can re-read and resubmit (#194).
    #[error("stale plan")]
    StalePlan {
        /// Current plan version.
        current_version: u64,
    },
    /// An idempotency key was reused with a different payload.
    #[error("idempotency conflict")]
    IdempotencyConflict,
    /// An execution is already in progress for this plan. The claim
    /// may be LIVE and healthy, so guidance is wait-and-retry
    /// (round-13 #8); the claiming surface rides along for callers
    /// that need to distinguish surfaces.
    #[error("execution in progress")]
    ExecutionInProgress {
        /// Surface that holds the live claim.
        owner_kind: ClaimOwnerKind,
    },
    /// Execution failed after claiming (runner panic, or completion
    /// failed with outcomes checkpoint-preserved); the claim was
    /// abandoned, but outcomes may have been recorded on it — retry
    /// with the ORIGINAL idempotency key so a preserved outcome
    /// replays instead of removal re-running (round-10 #13). With NO
    /// recorded checkpoint the failure is the terminal
    /// `OutcomesUnrecorded` instead (round-17).
    #[error("execution failed; retry with the original idempotency key")]
    ExecutionFailed,
    /// Removal ran but its outcomes were never durably recorded, so
    /// the original-key claim cannot be replayed and must never
    /// reactivate into a fresh removal (round-16 #2). TERMINAL for
    /// that key: retrying it returns this same error forever, so the
    /// guidance names the situation honestly (removal may have
    /// occurred; rescan before a new decision) and carries NO
    /// original-key retry hint.
    #[error(
        "execution outcomes were not recorded; removal may have occurred and cannot be replayed; rescan before making a new decision"
    )]
    OutcomesUnrecorded,
    /// Execution failed and abandoning its claim ALSO failed: the claim
    /// may still be held, so no release/fresh-key claim is made. The
    /// recovery names the claiming application (restart it via its
    /// startup sweep) and requires the original idempotency key.
    #[error("execution failed; the claim may still be held: {owner_kind}")]
    AbandonFailed {
        /// Surface that claimed the held execution.
        owner_kind: ClaimOwnerKind,
    },
    /// Decisions/execution require a completed job (plan).
    #[error("job not completed")]
    JobNotCompleted,
    /// Execution settings could not be read faithfully (the loader
    /// reported a failure or an invalid-field fallback): fresh execution
    /// refuses rather than silently running on default tier/min-age/
    /// custom-path policy. Recorded-result replay is exempt.
    #[error("settings could not be read; execution refused until settings can be read")]
    SettingsUnavailable,
    /// Persistence failed (sanitized).
    #[error("failed to persist scan job state")]
    PersistFailed,
    /// Secure randomness unavailable.
    #[error("secure randomness unavailable")]
    RandomUnavailable,
}

/// Query parameters for one bounded report page. `lock_deadline` carries
/// the caller's original absolute deadline (the MCP connection deadline
/// when the page is read over MCP) so the store lock wait is bounded by
/// it instead of a fresh window; `None` keeps the store's own budget.
#[derive(Debug, Clone, Copy)]
pub struct ReportPageQuery<'a> {
    /// Durable job handle to read.
    pub job_id: &'a str,
    /// Owning-principal restriction (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
    /// Zero-based item offset.
    pub offset: usize,
    /// Maximum items on the page (validated by the store: `1..=200`).
    pub limit: usize,
    /// Absolute lock-wait deadline, when the caller carries one.
    pub lock_deadline: Option<Instant>,
}

/// Parameters for requesting cancellation of one job. `lock_deadline`
/// carries the caller's original absolute deadline (the MCP connection
/// deadline when the cancel arrives over MCP) so the store lock wait is
/// bounded by it instead of a fresh window; `None` keeps the store's own
/// budget.
#[derive(Debug, Clone, Copy)]
pub struct CancelJobRequest<'a> {
    /// Durable job handle to cancel.
    pub job_id: &'a str,
    /// Owning-principal restriction (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
    /// Request time (unix seconds).
    pub now_unix_secs: u64,
    /// Absolute lock-wait deadline, when the caller carries one.
    pub lock_deadline: Option<Instant>,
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
