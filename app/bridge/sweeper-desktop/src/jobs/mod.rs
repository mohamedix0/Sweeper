//! Durable profile-scan job state shared by the GUI and the local daemon
//! (#193). Job **metadata** lives in one JSON file (`daemon-jobs.json`,
//! beside `daemon-state.json`): principal binding, profile, progress, and
//! category summaries. Report **items** live in per-job NDJSON files
//! under a sibling `daemon-jobs-items/` directory (`<job_id>.ndjson`, one
//! JSON item per line), so metadata reads (list, status, cancel polling)
//! never touch items and a report page streams only its own window of
//! lines from its own job's file (the total comes from the metadata
//! item count recorded at terminal persist).
//! (Pre-release format changes: the earlier single-file format embedded
//! items in the metadata file — those embedded items are ignored on
//! load — and per-job items were a single JSON array in `<job_id>.json`
//! before becoming NDJSON lines in `<job_id>.ndjson`.)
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
//!
//! Layout: `model` (data shapes), `profile` (profile contracts +
//! fingerprint), `store` (backend state + locked persistence),
//! `lifecycle` (creation/reads/startup sweep), `progress` (worker
//! progress + cancel requests), `terminal` (terminal-finish writes),
//! `lifecycle` (job lifecycle operations), `audit` (audit-event
//! appends), `pending` (retained terminal outcomes), `items` (per-job
//! items + paged reads), `singleton` (daemon exclusivity guard), and
//! `projection` (minimized wire shapes). The public surface below is
//! re-exported unchanged.

mod audit;
mod coordination;
mod decisions;
mod decisions_pending;
mod decisions_trust;
mod execution;
mod items;
mod lifecycle;
mod model;
mod pending;
mod profile;
mod progress;
mod projection;
mod retention;
mod singleton;
mod store;
mod terminal;
mod worktree_run;

pub use audit::JobAuditEvent;
pub use coordination::{
    item_in_scope, scan_coalesce_key, scope_covers_job, scope_covers_profile, ConflictsLookupQuery,
    ItemConflict, LeaseInfo, LeaseLookupQuery, LeaseScope, PrincipalScope, SetPrincipalScopeParams,
    EXECUTION_LEASE_TTL_SECS,
};
pub(crate) use decisions::dedupe_trust_rules;
pub use decisions::{
    agent_approval_sufficient, effective_decision, AbandonExecutionParams, ClaimExecutionParams,
    CompleteExecutionParams, DecisionContext, DecisionContextQuery, DecisionError, DecisionKind,
    DecisionSource, DecisionSubmissionResult, EffectiveDecision, EnsurePendingParams,
    ExecutionClaim, ExecutionRecord, ExecutionState, ItemDecisionInput, ItemDecisionOutcome,
    ItemExecutionResult, ItemOutcomeStatus, MarkRemovalStartedParams, PendingStatus,
    PlanVersionRecord, RecordExecutionOutcomesParams, ResolvePendingParams, StoredItemDecision,
    StoredPendingNotification, SubmitDecisionsParams, TrustApprovalQuery, TrustRule,
    LOCAL_USER_PAIRING_ID,
};
pub use execution::{
    execute_plan, production_clean_runner, production_clean_runner_with_journal, BeforeRunHook,
    CleanRunner, ExecutePlanParams, PlanExecution,
};
pub(crate) use model::next_report_cursor;
pub use model::{
    is_worktree_category, CancelJobRequest, CategorySummary, ClaimOwnerKind, CreateJobParams,
    FinishJobParams, JobError, JobOutcome, JobProgress, JobStatus, ReportPage, ReportPageQuery,
    StoredFileIdentity, StoredJob, StoredReportItem, DEFAULT_REPORT_LIMIT, GIT_WORKTREE_CATEGORY,
    GIT_WORKTREE_SENSITIVE_CATEGORY, MAX_REPORT_LIMIT, SENSITIVE_CONFIRMATION_CODE,
};
pub use profile::{
    config_fingerprint, configured_system_drive_anchor_path, effective_settings,
    effective_settings_with_system_anchor, profile_by_name, resolve_system_drive_anchor_path,
    ScanProfile, SCAN_PROFILES, WORKTREES_ONLY_PROFILE,
};
pub use projection::{
    decision_submission_json, item_execution_json, job_json, minimized_item_json,
    plan_execution_json, plan_version_json, trust_rule_json,
};
pub use retention::{retention_secs, RetentionPurgeReport};
pub use singleton::DaemonSingletonGuard;
pub use store::JobStore;
#[cfg(test)]
pub(crate) use worktree_run::{build_worktree_candidate, run_worktree_candidates};
