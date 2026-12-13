//! Decision submission, trust policy, pending notifications, and plan
//! versioning over the shared job store (#194).
//!
//! Plans are the durable #193 jobs: a completed job's report is the plan.
//! The plan version starts at 1 when a job completes and bumps on every
//! recorded decision submission, local pending resolution, and completed
//! execution. Decision and execution submissions carry client idempotency
//! keys; replays return the recorded result before any stale-version check
//! so a retry after a version bump still succeeds without duplicating
//! effects. Sensitive approvals that the user-only trust policy does not
//! deem sufficient become pending notifications; nothing ever deletes a
//! pending item by timeout — only an explicit local GUI resolution does.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sweeper_core::Risk;

use super::audit::{record_event, AuditEventInput};
use super::decisions_pending::{push_pending_for_insufficient_approval, PendingApprovalCheck};
use super::model::{ClaimOwnerKind, JobError, StoredJob, StoredReportItem};
use super::store::{find_owned, JobStore, JobsState, LockedStateContext};

pub use super::decisions_pending::{
    EnsurePendingParams, PendingStatus, ResolvePendingParams, StoredPendingNotification,
};
pub(crate) use super::decisions_trust::dedupe_trust_rules;
pub use super::decisions_trust::{agent_approval_sufficient, TrustApprovalQuery, TrustRule};

mod claims;

use claims::{
    execution_record_matches_claim, insert_fresh_claim, live_claim_owner, owner_kind_of,
    prior_execution_claim, record_lease_denied,
};

/// Pseudo pairing id recording decisions made by the local GUI user.
pub const LOCAL_USER_PAIRING_ID: &str = "local-user";

/// Errors from decision/trust/execution operations are the shared
/// [`JobError`] categories (fixed messages only, never local detail).
pub type DecisionError = JobError;

/// One agent or local per-item decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// Approve removal of this item.
    Approve,
    /// Reject removal (wins over any approval).
    Reject,
    /// Defer (wins over agent approval, loses to reject/local approval).
    Defer,
}

impl DecisionKind {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Defer => "defer",
        }
    }
}

/// Who recorded a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    /// A paired agent host (authenticated principal).
    Agent,
    /// The local GUI user (notification-center resolution).
    LocalUser,
}

/// One submitted per-item decision (agent input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDecisionInput {
    /// Target report item id.
    pub item_id: String,
    /// The decision for this item.
    pub decision: DecisionKind,
}

/// One stored per-item decision record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredItemDecision {
    /// Job (plan) the decision belongs to.
    pub job_id: String,
    /// Item the decision concerns.
    pub item_id: String,
    /// Pairing that recorded it (`local-user` for GUI resolutions).
    pub pairing_id: String,
    /// Agent or local-user origin.
    pub source: DecisionSource,
    /// The decision itself.
    pub decision: DecisionKind,
    /// Idempotency key of the submission that recorded it.
    pub idempotency_key: String,
    /// Submission time (unix seconds).
    pub submitted_at_unix_secs: u64,
}

/// Effective decision for one item after fail-closed precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveDecision {
    /// No decision recorded.
    None,
    /// Agent approval only.
    Approve,
    /// Local-user approval (notification center) — sufficient locally.
    ApproveLocal,
    /// Any reject / local hold wins.
    Reject,
    /// Agent defer (no local approval).
    Defer,
}

impl EffectiveDecision {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Approve => "approve",
            Self::ApproveLocal => "approve_local",
            Self::Reject => "reject",
            Self::Defer => "defer",
        }
    }
}

/// Fail-closed precedence over one item's records: reject (or a local hold,
/// recorded as a local reject) wins over approval; a local approval wins
/// over an agent defer; defer wins over agent approval.
pub fn effective_decision(records: &[StoredItemDecision]) -> EffectiveDecision {
    let mut saw_approve = false;
    let mut saw_defer = false;
    let mut saw_local_approve = false;
    for record in records {
        match (record.source, record.decision) {
            (_, DecisionKind::Reject) => return EffectiveDecision::Reject,
            (DecisionSource::LocalUser, DecisionKind::Approve) => saw_local_approve = true,
            (_, DecisionKind::Defer) => saw_defer = true,
            (DecisionSource::Agent, DecisionKind::Approve) => saw_approve = true,
        }
    }
    if saw_local_approve {
        EffectiveDecision::ApproveLocal
    } else if saw_defer {
        EffectiveDecision::Defer
    } else if saw_approve {
        EffectiveDecision::Approve
    } else {
        EffectiveDecision::None
    }
}

/// Stable label for a typed risk.
pub fn risk_label(risk: Risk) -> &'static str {
    match risk {
        Risk::Safe => "Safe",
        Risk::Caution => "Caution",
        Risk::Unknown => "Unknown",
        Risk::Protected => "Protected",
    }
}

/// Per-item outcome status of a plan execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemOutcomeStatus {
    /// Removed by the handle-based remover.
    Deleted,
    /// Not removed; see the item's reason code.
    Skipped,
    /// Execution attempted and failed; see the reason code.
    Failed,
}

impl ItemOutcomeStatus {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }
}

/// Per-item execution result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemExecutionResult {
    /// Item this outcome concerns.
    pub item_id: String,
    /// Deleted / Skipped / Failed with reason.
    pub status: ItemOutcomeStatus,
    /// Fixed reason code when not deleted.
    pub reason: Option<String>,
}

/// Lifecycle of one execution claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    /// Claimed; removal may be in flight in the claiming process.
    InProgress,
    /// Results recorded; replays return them without re-running.
    Completed,
    /// Terminal: the claim was released without recorded results (handled
    /// error, runner panic, exhausted completion retries, or the startup
    /// sweep reclaiming a crashed process's claim). A fresh-key (or
    /// same-key, same-version) execution may claim again.
    Abandoned,
}

/// One execution idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecord {
    /// Job (plan) executed.
    pub job_id: String,
    /// Owning pairing (the plan's principal).
    pub pairing_id: String,
    /// Executing principal whose claim this record is (#195 round 3):
    /// execution idempotency is scoped to the CALLER, so an owner and a
    /// co-owner may independently execute the same plan under the same
    /// client key — the owner's later request never replays the
    /// co-owner's narrower-scope results. The GUI caller records the
    /// plan owner here (its legacy identity). Empty on legacy records:
    /// they resolve to `pairing_id` (the owner), preserving replay for
    /// records written before caller tracking existed.
    #[serde(default)]
    pub caller_pairing_id: String,
    /// Client idempotency key.
    pub idempotency_key: String,
    /// Plan version the execution claimed.
    pub plan_version: u64,
    /// In-progress or completed.
    pub state: ExecutionState,
    /// Recorded per-item results (empty while in progress).
    pub results: Vec<ItemExecutionResult>,
    /// Claim time (unix seconds).
    pub created_at_unix_secs: u64,
    /// Process id that claimed this execution (`0` on legacy records predating
    /// owner tracking, where liveness cannot be proven). The startup sweep
    /// abandons an `InProgress` claim only when this pid is dead, so a live
    /// GUI execution is never reclaimed underneath its remover.
    #[serde(default)]
    pub owner_pid: u32,
    /// Creation-time token (FILETIME as u64) of the claiming process
    /// instance, recorded alongside `owner_pid` (`0` on legacy records
    /// predating instance tracking). The sweep reclaims a claim only for
    /// a confirmed-dead owner or a confirmed pid reuse (live pid whose
    /// creation time differs); an indeterminate probe never reclaims.
    #[serde(default)]
    pub owner_creation_token: u64,
    /// Host kind that claimed: `gui` (local GUI execution) or `daemon`
    /// (paired-host execution); empty on legacy records.
    #[serde(default)]
    pub owner_kind: String,
    /// Durably marked BEFORE the remover runs (round-15 #4): once true,
    /// this claim must never settle into a re-runnable state. An
    /// abandoned record with `removal_ran` and no recorded results fails
    /// closed on same-key retry instead of re-running removal.
    #[serde(default)]
    pub removal_ran: bool,
    /// Durably recorded outcome checkpoint (round-16 #3): true once
    /// `record_execution_outcomes` (or completion) has stored the
    /// results — INCLUDING an empty vec for a zero-item plan. Presence
    /// of the checkpoint, not result count, is the recorded-result
    /// signal: an abandoned record with this set replays its (possibly
    /// empty) outcomes; only `removal_ran` WITHOUT it is the
    /// unreplayable terminal state.
    #[serde(default)]
    pub outcomes_checkpointed: bool,
    /// Generalized execution-lease expiry (#195, unix seconds): the claim
    /// is live while `now < lease_expires_at_unix_secs`. `0` on legacy
    /// records predating lease expiry (never expires by time; the
    /// dead-owner sweep still governs those).
    #[serde(default)]
    pub lease_expires_at_unix_secs: u64,
    /// Pairing identity of the lease owner (#195; the plan's owning
    /// pairing). Empty on legacy records.
    #[serde(default)]
    pub lease_owner_pairing_id: String,
}

/// One recorded decision submission (idempotency record + result).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionSubmissionRecord {
    /// Job (plan) decided on.
    pub job_id: String,
    /// Submitting principal (pairing id).
    pub pairing_id: String,
    /// Client idempotency key.
    pub idempotency_key: String,
    /// Plan version submitted against.
    pub plan_version: u64,
    /// Resulting plan version after this submission (the recorded replay
    /// result). `0` only on pre-upgrade records, where it derives as
    /// `plan_version + 1`.
    #[serde(default)]
    pub resulting_plan_version: u64,
    /// Decisions as submitted.
    pub decisions: Vec<ItemDecisionInput>,
    /// Recorded per-item outcomes (effective decisions at the time).
    pub outcomes: Vec<ItemDecisionOutcome>,
    /// Submission time (unix seconds).
    pub submitted_at_unix_secs: u64,
}

/// Per-item outcome of a decision submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDecisionOutcome {
    /// Item decided on.
    pub item_id: String,
    /// Decision as submitted.
    pub decision: DecisionKind,
    /// Effective decision label after precedence (`approve`, `reject`, ...).
    pub effective: String,
}

/// Result of a decision submission (or its recorded replay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionSubmissionResult {
    /// Job (plan) decided on.
    pub job_id: String,
    /// Current plan version after this submission.
    pub plan_version: u64,
    /// Idempotency key used.
    pub idempotency_key: String,
    /// Whether this is a recorded replay.
    pub replayed: bool,
    /// Per-item outcomes.
    pub outcomes: Vec<ItemDecisionOutcome>,
}

/// Current plan-version record for one job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanVersionRecord {
    /// Job (plan) handle.
    pub job_id: String,
    /// Current version.
    pub version: u64,
}

/// Parameters for one decision submission.
#[derive(Debug, Clone)]
pub struct SubmitDecisionsParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Submitting principal (pairing id).
    pub pairing_id: &'a str,
    /// Submitting principal name.
    pub principal_name: &'a str,
    /// Plan version the caller observed (stale checks against current).
    pub expected_plan_version: u64,
    /// Client idempotency key (required, non-empty).
    pub idempotency_key: &'a str,
    /// Per-item decisions.
    pub decisions: Vec<ItemDecisionInput>,
    /// Submission time (unix seconds).
    pub now_unix_secs: u64,
    /// Caller's absolute lock deadline, when carried.
    pub lock_deadline: Option<Instant>,
}

/// Parameters for claiming one execution.
#[derive(Debug, Clone, Copy)]
pub struct ClaimExecutionParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Ownership restriction (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
    /// Plan version the caller observed.
    pub expected_plan_version: u64,
    /// Client idempotency key (required, non-empty).
    pub idempotency_key: &'a str,
    /// Claim time (unix seconds).
    pub now_unix_secs: u64,
    /// Caller's absolute lock deadline, when carried.
    pub lock_deadline: Option<Instant>,
    /// Whether the caller's settings read was unfaithful (loader
    /// warning): fresh claims REFUSE inside the claim transaction
    /// before any record is written (round-10 #5); recorded replays
    /// are exempt and handled before this gate.
    pub settings_read_failed: bool,
}

/// Outcome of an execution claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionClaim {
    /// A recorded execution to replay (no removal re-runs).
    Replay {
        /// Plan version the recorded execution claimed.
        plan_version: u64,
        /// Recorded per-item results.
        results: Vec<ItemExecutionResult>,
        /// Executing caller identity of the recorded execution.
        pairing_id: String,
        /// Whether completion bookkeeping (plan-version bump + audit)
        /// already landed. `false` only for the preserved-outcomes
        /// `Abandoned` replay, which must finalize before success.
        finalized: bool,
    },
    /// Claim recorded; the caller may run removal for this execution.
    Claimed {
        /// Plan version claimed.
        plan_version: u64,
        /// Executing caller identity the claim is keyed by (#195
        /// round 3; GUI claims carry the plan owner).
        pairing_id: String,
    },
}

/// Parameters for completing (recording results of) a claimed execution.
#[derive(Debug, Clone)]
pub struct CompleteExecutionParams {
    /// Job (plan) handle.
    pub job_id: String,
    /// Owning pairing (the plan's principal).
    pub pairing_id: String,
    /// Idempotency key of the claim.
    pub idempotency_key: String,
    /// Recorded per-item results.
    pub results: Vec<ItemExecutionResult>,
    /// Completion time (unix seconds).
    pub now_unix_secs: u64,
    /// Absolute lock-wait deadline for the completion write. Two
    /// callers, two budgets (round-13 #5): preserved-replay
    /// finalization waits on the ORIGINAL request deadline, never a
    /// fresh window (round-10 #11); fresh-execution settlement —
    /// which runs only AFTER removal — carries its own bounded
    /// settlement deadline measured at settlement start.
    pub lock_deadline: Option<Instant>,
}

/// Parameters for durably recording one claimed execution's per-item
/// outcomes BEFORE the claim transitions to `Completed`: removal has
/// already happened by then, so outcomes must survive even if recording
/// completion (or abandoning afterwards) fails.
#[derive(Debug, Clone)]
pub struct RecordExecutionOutcomesParams {
    /// Job (plan) handle.
    pub job_id: String,
    /// Owning pairing (the plan's principal).
    pub pairing_id: String,
    /// Idempotency key of the claim.
    pub idempotency_key: String,
    /// Per-item results to preserve on the claim record.
    pub results: Vec<ItemExecutionResult>,
    /// Absolute lock-wait deadline for the checkpoint write. After
    /// removal has run this is the SETTLEMENT budget deadline
    /// (round-13 #5), never the (possibly expired) request deadline
    /// and never unbounded.
    pub lock_deadline: Option<Instant>,
}

/// Parameters for durably marking a claim as removal-started BEFORE
/// the remover runs (round-15 #4).
#[derive(Debug, Clone, Copy)]
pub struct MarkRemovalStartedParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Executing caller identity the claim is keyed by (#195 round 3;
    /// GUI callers pass the plan owner, their claim identity).
    pub pairing_id: &'a str,
    /// Idempotency key of the claim.
    pub idempotency_key: &'a str,
    /// Absolute lock-wait deadline for the marker write.
    pub lock_deadline: Option<Instant>,
    /// Caller-authorized item IDs from the execution snapshot (#195
    /// round 3): revalidated against current grants INSIDE this
    /// transaction, so a grant change between the snapshot check and
    /// the marker write cannot smuggle now-unauthorized items to the
    /// remover.
    pub authorized_item_ids: &'a [String],
    /// Caller whose item scope authorizes `authorized_item_ids`
    /// (`None` is the unrestricted local GUI caller).
    pub scope_pairing_id: Option<&'a str>,
}

/// Parameters for abandoning one in-progress execution claim.
#[derive(Debug, Clone, Copy)]
pub struct AbandonExecutionParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Owning pairing (the plan's principal).
    pub pairing_id: &'a str,
    /// Idempotency key of the claim.
    pub idempotency_key: &'a str,
    /// Absolute lock-wait deadline for the abandon write; `None`
    /// keeps the store's own budget (pre-settlement release paths).
    /// Post-removal settlement passes its bounded settlement deadline
    /// so every settlement step shares one budget (round-13 #5).
    pub lock_deadline: Option<Instant>,
}

/// Which job a decision-context snapshot is taken for, and its owner.
#[derive(Debug, Clone, Copy)]
pub struct DecisionContextQuery<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Ownership restriction (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
}

/// Snapshot for execution evaluation: job, items, decisions, trust rules.
#[derive(Debug, Clone)]
pub struct DecisionContext {
    /// Job (plan) metadata.
    pub job: StoredJob,
    /// Every report item of the plan.
    pub items: Vec<StoredReportItem>,
    /// Every stored per-item decision for the plan.
    pub decisions: Vec<StoredItemDecision>,
    /// Every trust-policy rule.
    pub trust_rules: Vec<TrustRule>,
    /// Pending notifications for the plan (all statuses). An item with an
    /// unresolved `Pending` notification stays pending at execution even
    /// if a later trust rule would allow it: pending is sticky until an
    /// explicit local resolution.
    pub pending_notifications: Vec<StoredPendingNotification>,
}

pub(crate) fn current_version_in_state(state: &JobsState, job: &StoredJob) -> u64 {
    if let Some(record) = state
        .plan_versions
        .iter()
        .find(|record| record.job_id == job.job_id)
    {
        return record.version;
    }
    if job.status == super::model::JobStatus::Completed {
        1
    } else {
        0
    }
}

/// Item IDs the caller may currently reach: every item for the GUI
/// (`None`) or an unrestricted scope, otherwise only in-scope items
/// under the caller's CURRENT grants (#195 round 3). Shared by the
/// execution snapshot filters and the removal-start revalidation so
/// both authorize against exactly the same set.
fn authorized_item_ids(
    state: &JobsState,
    pairing_id: Option<&str>,
    items: &[StoredReportItem],
) -> Vec<String> {
    let visible = match pairing_id {
        Some(pairing) => {
            let scope = super::coordination::grants_for(state, pairing);
            if scope.is_unrestricted() {
                return items.iter().map(|item| item.item_id.clone()).collect();
            }
            items
                .iter()
                .filter(|item| super::coordination::item_in_scope(&scope, item))
                .collect::<Vec<_>>()
        }
        None => items.iter().collect::<Vec<_>>(),
    };
    visible.iter().map(|item| item.item_id.clone()).collect()
}

pub(crate) fn bump_version_in_state(state: &mut JobsState, job: &StoredJob) -> u64 {
    let current = current_version_in_state(state, job);
    let next = if current == 0 { 1 } else { current + 1 };
    match state
        .plan_versions
        .iter_mut()
        .find(|record| record.job_id == job.job_id)
    {
        Some(record) => record.version = next,
        None => state.plan_versions.push(PlanVersionRecord {
            job_id: job.job_id.clone(),
            version: next,
        }),
    }
    next
}

/// The owning pairing, recorded results, and completion time of one
/// completion-bookkeeping pass.
struct CompletionBookkeeping<'a> {
    pairing_id: &'a str,
    results: &'a [ItemExecutionResult],
    now: u64,
}

/// Completion bookkeeping shared by `complete_execution` and preserved
/// replay finalization: bump the plan version and audit every item
/// outcome plus `plan_executed`, exactly once per completed execution.
fn apply_completion_bookkeeping(
    state: &mut JobsState,
    job: &StoredJob,
    bookkeeping: CompletionBookkeeping<'_>,
) {
    let CompletionBookkeeping {
        pairing_id,
        results,
        now,
    } = bookkeeping;
    bump_version_in_state(state, job);
    for outcome in results {
        let label = match &outcome.reason {
            Some(reason) => format!("{}:{reason}", outcome.status.label()),
            None => outcome.status.label().to_string(),
        };
        record_event(
            state,
            AuditEventInput {
                now,
                event: "execution_item_outcome",
                job_id: &job.job_id,
                pairing_id,
                item_id: Some(&outcome.item_id),
                outcome: Some(&label),
            },
        );
    }
    record_event(
        state,
        AuditEventInput {
            now,
            event: "plan_executed",
            job_id: &job.job_id,
            pairing_id,
            item_id: None,
            outcome: None,
        },
    );
}

/// Identity of the preserved-outcomes execution to finalize, plus the
/// finalization time.
struct FinalizePreservedRequest<'a> {
    job_id: &'a str,
    pairing_id: &'a str,
    idempotency_key: &'a str,
    now: u64,
}

/// Whether a record is a live (in-progress) claim on one job.
fn is_live_claim(record: &ExecutionRecord, job_id: &str) -> bool {
    record.job_id == job_id && record.state == ExecutionState::InProgress
}

/// Whether a record is a live claim on one job under a DIFFERENT
/// idempotency key than the caller's.
fn is_live_other_claim(record: &ExecutionRecord, job_id: &str, idempotency_key: &str) -> bool {
    is_live_claim(record, job_id) && record.idempotency_key != idempotency_key
}

/// The claiming surface holding a live claim on `job_id` under another
/// key than `idempotency_key`, when one is (round-10 #10).
fn live_other_claim_owner(
    state: &JobsState,
    job_id: &str,
    idempotency_key: &str,
) -> Option<ClaimOwnerKind> {
    state
        .executions
        .iter()
        .find(|record| is_live_other_claim(record, job_id, idempotency_key))
        .map(owner_kind_of)
}

/// Whether an abandoned record carries replayable preserved outcomes:
/// a recorded checkpoint (round-16 #3, possibly empty), or legacy
/// non-empty results recorded before the checkpoint flag existed.
fn preserved_outcomes_replayable(record: &ExecutionRecord) -> bool {
    if record.outcomes_checkpointed {
        return true;
    }
    !record.results.is_empty()
}

/// Gate one found execution record for finalization: `Ok(None)` when it
/// is already `Completed` (a no-op success), `Ok(Some(_))` with its
/// preserved outcomes when it is `Abandoned` with a recorded checkpoint
/// (a recorded EMPTY checkpoint finalizes as completed-empty), and
/// `NotFound` for every other state.
fn preserved_outcomes_gate(
    existing: &ExecutionRecord,
) -> Result<Option<Vec<ItemExecutionResult>>, JobError> {
    if existing.state == ExecutionState::Completed {
        return Ok(None);
    }
    if existing.state != ExecutionState::Abandoned {
        return Err(JobError::NotFound);
    }
    if !preserved_outcomes_replayable(existing) {
        return Err(JobError::NotFound);
    }
    Ok(Some(existing.results.clone()))
}

/// Mark the stored record for one job/owner/key `Completed` (the record
/// was found by the caller moments earlier under the same lock).
fn mark_execution_completed(
    state: &mut JobsState,
    job_id: &str,
    pairing_id: &str,
    idempotency_key: &str,
) {
    if let Some(record) = state
        .executions
        .iter_mut()
        .find(|record| execution_record_matches_claim(record, job_id, pairing_id, idempotency_key))
    {
        record.state = ExecutionState::Completed;
        record.outcomes_checkpointed = true;
    }
}

/// Locked body of [`JobStore::finalize_preserved_execution`]: an
/// `Abandoned` record with preserved outcomes transitions to `Completed`
/// with full bookkeeping; a `Completed` record is a no-op success.
fn finalize_preserved_locked(
    state: &mut JobsState,
    request: FinalizePreservedRequest<'_>,
) -> (Result<(), JobError>, bool) {
    let FinalizePreservedRequest {
        job_id,
        pairing_id,
        idempotency_key,
        now,
    } = request;
    let Some(existing) = state
        .executions
        .iter()
        .find(|record| execution_record_matches_claim(record, job_id, pairing_id, idempotency_key))
    else {
        return (Err(JobError::NotFound), false);
    };
    let preserved = match preserved_outcomes_gate(existing) {
        Ok(Some(preserved)) => preserved,
        Ok(None) => return (Ok(()), false),
        Err(error) => return (Err(error), false),
    };
    // Round-10 #10: never finalize while ANOTHER key holds a live claim
    // on this plan — finalizing would bump the version underneath the
    // live execution. Leave the preserved outcomes for a later retry
    // (already-completed records returned above stay read-only).
    if let Some(owner_kind) = live_other_claim_owner(state, job_id, idempotency_key) {
        return (Err(JobError::ExecutionInProgress { owner_kind }), false);
    }
    let Some(job) = find_owned(state, job_id, None).cloned() else {
        return (Err(JobError::NotFound), false);
    };
    mark_execution_completed(state, job_id, pairing_id, idempotency_key);
    apply_completion_bookkeeping(
        state,
        &job,
        CompletionBookkeeping {
            pairing_id,
            results: &preserved,
            now,
        },
    );
    (Ok(()), true)
}

/// Job + item identity for per-item decision lookups.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ItemKey<'a> {
    pub(crate) job_id: &'a str,
    pub(crate) item_id: &'a str,
}

fn effective_for_item(state: &JobsState, key: ItemKey<'_>) -> EffectiveDecision {
    let records: Vec<StoredItemDecision> = state
        .item_decisions
        .iter()
        .filter(|record| record.job_id == key.job_id && record.item_id == key.item_id)
        .cloned()
        .collect();
    effective_decision(&records)
}

pub(crate) fn has_local_approval(state: &JobsState, key: ItemKey<'_>) -> bool {
    state.item_decisions.iter().any(|record| {
        record.job_id == key.job_id
            && record.item_id == key.item_id
            && record.source == DecisionSource::LocalUser
            && record.decision == DecisionKind::Approve
    })
}

const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;

fn validate_idempotency_key(key: &str) -> Result<(), JobError> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS {
        return Err(JobError::InvalidInput);
    }
    Ok(())
}

/// Replay check for a decision submission, BEFORE any staleness check:
/// a recorded submission with the same key returns its recorded result;
/// the same key with a different payload conflicts.
///
/// Round 3: the recorded outcomes pass through the caller's CURRENT
/// item grants before returning — a grant change that keeps the job
/// visible but excludes a decided item must not leak that item's
/// outcome through an exact-key replay (a fresh decision on it would
/// be denied). The recorded version is returned unchanged; the stored
/// submission itself is never resubmitted or rewritten.
fn replayed_submission(
    store: &JobStore,
    state: &JobsState,
    params: &SubmitDecisionsParams<'_>,
    _job: &StoredJob,
) -> Result<Option<DecisionSubmissionResult>, JobError> {
    let Some(existing) = state.decision_submissions.iter().find(|record| {
        record.job_id == params.job_id
            && record.pairing_id == params.pairing_id
            && record.idempotency_key == params.idempotency_key
    }) else {
        return Ok(None);
    };
    if existing.decisions != params.decisions {
        return Err(JobError::IdempotencyConflict);
    }
    // Replay returns the RECORDED resulting version, never whatever the
    // plan has since moved on to.
    let recorded_version = if existing.resulting_plan_version == 0 {
        existing.plan_version + 1
    } else {
        existing.resulting_plan_version
    };
    let outcomes = replay_outcomes_in_scope(store, state, params, &existing.outcomes)?;
    Ok(Some(DecisionSubmissionResult {
        job_id: params.job_id.to_string(),
        plan_version: recorded_version,
        idempotency_key: params.idempotency_key.to_string(),
        replayed: true,
        outcomes,
    }))
}

/// Recorded decision-replay outcomes filtered to the caller's
/// CURRENT item grants (#195 round 3): unrestricted callers receive
/// every recorded outcome; restricted callers only outcomes whose
/// item is in scope now (an unreadable report fails closed — the
/// replay must not guess visibility).
fn replay_outcomes_in_scope(
    store: &JobStore,
    state: &JobsState,
    params: &SubmitDecisionsParams<'_>,
    outcomes: &[ItemDecisionOutcome],
) -> Result<Vec<ItemDecisionOutcome>, JobError> {
    let scope = super::coordination::grants_for(state, params.pairing_id);
    if scope.is_unrestricted() {
        return Ok(outcomes.to_vec());
    }
    let items = store.load_all_items_from_state(state, params.job_id)?;
    let visible: std::collections::HashSet<&str> = items
        .iter()
        .filter(|item| super::coordination::item_in_scope(&scope, item))
        .map(|item| item.item_id.as_str())
        .collect();
    Ok(outcomes
        .iter()
        .filter(|outcome| visible.contains(outcome.item_id.as_str()))
        .cloned()
        .collect())
}

/// Require the job to be completed at the caller's expected plan
/// version; returns the current version. Shared by decision submission
/// and execution claiming (identical fail-closed checks).
fn require_completed_current_version(
    state: &JobsState,
    job: &StoredJob,
    expected_plan_version: u64,
) -> Result<u64, JobError> {
    if job.status != super::model::JobStatus::Completed {
        return Err(JobError::JobNotCompleted);
    }
    let current = current_version_in_state(state, job);
    if expected_plan_version != current {
        return Err(JobError::StalePlan {
            current_version: current,
        });
    }
    Ok(current)
}

/// Every submitted decision must name a known plan item exactly once.
fn validate_decision_items(
    items: &[StoredReportItem],
    decisions: &[ItemDecisionInput],
) -> Result<(), JobError> {
    let mut seen: Vec<&str> = Vec::with_capacity(decisions.len());
    for decision in decisions {
        if seen.contains(&decision.item_id.as_str())
            || !items.iter().any(|item| item.item_id == decision.item_id)
        {
            return Err(JobError::InvalidInput);
        }
        seen.push(&decision.item_id);
    }
    Ok(())
}

/// Append the agent decision records for one submission.
fn record_agent_decisions(state: &mut JobsState, params: &SubmitDecisionsParams<'_>) {
    for decision in &params.decisions {
        state.item_decisions.push(StoredItemDecision {
            job_id: params.job_id.to_string(),
            item_id: decision.item_id.clone(),
            pairing_id: params.pairing_id.to_string(),
            source: DecisionSource::Agent,
            decision: decision.decision,
            idempotency_key: params.idempotency_key.to_string(),
            submitted_at_unix_secs: params.now_unix_secs,
        });
    }
}

/// Per-item outcomes for one submission, in submission order: the
/// effective decision per item, its pending-notification check, and
/// its audit event.
fn submission_outcomes(
    state: &mut JobsState,
    params: &SubmitDecisionsParams<'_>,
    job: &StoredJob,
    items: &[StoredReportItem],
) -> Result<Vec<ItemDecisionOutcome>, JobError> {
    let mut outcomes = Vec::with_capacity(params.decisions.len());
    for decision in &params.decisions {
        let effective = effective_for_item(
            state,
            ItemKey {
                job_id: params.job_id,
                item_id: &decision.item_id,
            },
        );
        outcomes.push(ItemDecisionOutcome {
            item_id: decision.item_id.clone(),
            decision: decision.decision,
            effective: effective.label().to_string(),
        });
        push_pending_for_insufficient_approval(
            state,
            params,
            PendingApprovalCheck {
                job,
                items,
                decision,
                effective,
            },
        )?;
        record_event(
            state,
            AuditEventInput {
                now: params.now_unix_secs,
                event: "decision_submitted",
                job_id: params.job_id,
                pairing_id: params.pairing_id,
                item_id: Some(&decision.item_id),
                outcome: Some(effective.label()),
            },
        );
    }
    Ok(outcomes)
}

/// Lengths of the append-only slices `apply_submission` appends to
/// (#195 round 2): a failed outcome preparation (e.g.
/// `RandomUnavailable` while creating a pending notification) rolls
/// the submission writes back to these lengths, so no decision is
/// persisted without its version bump / replay record. Lease
/// reclamation and prepare-stage audit writes taken BEFORE the
/// checkpoint are untouched and still persist.
struct SubmissionCheckpoint {
    decisions: usize,
    pending: usize,
    audit: usize,
}

fn submission_checkpoint(state: &JobsState) -> SubmissionCheckpoint {
    SubmissionCheckpoint {
        decisions: state.item_decisions.len(),
        pending: state.pending_notifications.len(),
        audit: state.audit.len(),
    }
}

fn rollback_submission(state: &mut JobsState, checkpoint: SubmissionCheckpoint) {
    state.item_decisions.truncate(checkpoint.decisions);
    state.pending_notifications.truncate(checkpoint.pending);
    state.audit.truncate(checkpoint.audit);
}

/// Validate, record, and evaluate one submission's decisions.
fn apply_submission(
    state: &mut JobsState,
    params: &SubmitDecisionsParams<'_>,
    job: &StoredJob,
    items: &[StoredReportItem],
) -> Result<Vec<ItemDecisionOutcome>, JobError> {
    validate_decision_items(items, &params.decisions)?;
    record_agent_decisions(state, params);
    submission_outcomes(state, params, job, items)
}

/// Whether ANY execution in the store is currently claimed in progress.
/// While one is, decision/trust/pending mutations are blocked so the
/// claims snapshot can never be invalidated mid-run underneath it
/// (execution additionally re-checks its context before invoking the
/// remover, as defense in depth for writers that slip past this gate).
pub(crate) fn ensure_no_execution_in_progress(state: &JobsState) -> Result<(), JobError> {
    if let Some(record) = state
        .executions
        .iter()
        .find(|record| record.state == ExecutionState::InProgress)
    {
        return Err(JobError::ExecutionInProgress {
            owner_kind: owner_kind_of(record),
        });
    }
    Ok(())
}

/// Bump the plan version, record the submission idempotency entry, and
/// build its fresh result (the tail of a successful submission).
fn finish_submission(
    state: &mut JobsState,
    params: &SubmitDecisionsParams<'_>,
    job: &StoredJob,
    outcomes: Vec<ItemDecisionOutcome>,
) -> DecisionSubmissionResult {
    let new_version = bump_version_in_state(state, job);
    state.decision_submissions.push(DecisionSubmissionRecord {
        job_id: params.job_id.to_string(),
        pairing_id: params.pairing_id.to_string(),
        idempotency_key: params.idempotency_key.to_string(),
        plan_version: params.expected_plan_version,
        resulting_plan_version: new_version,
        decisions: params.decisions.clone(),
        outcomes: outcomes.clone(),
        submitted_at_unix_secs: params.now_unix_secs,
    });
    DecisionSubmissionResult {
        job_id: params.job_id.to_string(),
        plan_version: new_version,
        idempotency_key: params.idempotency_key.to_string(),
        replayed: false,
        outcomes,
    }
}

/// Deny (and audit) a decision submission whose caller scope excludes
/// any decided item (#195). Unrestricted callers pass trivially; item
/// existence was already validated by the caller.
fn deny_out_of_scope_decisions(
    state: &mut JobsState,
    params: &SubmitDecisionsParams<'_>,
    items: &[StoredReportItem],
) -> Result<(), JobError> {
    let caller_scope = super::coordination::grants_for(state, params.pairing_id);
    if caller_scope.is_unrestricted() {
        return Ok(());
    }
    for decision in &params.decisions {
        let Some(item) = items.iter().find(|item| item.item_id == decision.item_id) else {
            continue;
        };
        if !super::coordination::item_in_scope(&caller_scope, item) {
            record_event(
                state,
                AuditEventInput {
                    now: params.now_unix_secs,
                    event: "decision_denied_out_of_scope",
                    job_id: params.job_id,
                    pairing_id: params.pairing_id,
                    item_id: Some(&decision.item_id),
                    outcome: Some("denied"),
                },
            );
            return Err(JobError::InvalidInput);
        }
    }
    Ok(())
}

/// The claim request, candidate plan, and contender evaluated for a
/// generalized-lease block on a fresh claim (#195).
struct LeaseBlockQuery<'a, 'b> {
    params: &'a ClaimExecutionParams<'b>,
    job: &'a StoredJob,
    owner: &'a str,
    contender: &'a str,
}

impl JobStore {
    /// Current plan version of a job (1 for a completed job with no recorded
    /// decisions yet, 0 while incomplete). Unknown jobs are `NotFound`.
    pub fn plan_version(&self, job_id: &str) -> Result<u64, JobError> {
        self.plan_version_with_deadline(job_id, None)
    }

    /// [`Self::plan_version`] bounded by the caller's original deadline.
    pub fn plan_version_with_deadline(
        &self,
        job_id: &str,
        lock_deadline: Option<std::time::Instant>,
    ) -> Result<u64, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                let Some(job) = find_owned(state, job_id, None) else {
                    return (Err(JobError::NotFound), false);
                };
                (Ok(current_version_in_state(state, job)), false)
            },
        )
    }

    /// Submit per-item decisions for the owning principal's plan. Requires
    /// the current plan version and an idempotency key; a replay of a
    /// recorded submission returns its recorded result without duplicating
    /// effects. Sensitive approvals create pending notifications (never
    /// deleted by timeout).
    pub fn submit_decisions(
        &self,
        params: SubmitDecisionsParams<'_>,
    ) -> Result<DecisionSubmissionResult, JobError> {
        validate_idempotency_key(params.idempotency_key)?;
        if params.decisions.is_empty() {
            return Err(JobError::InvalidInput);
        }
        let _ = self.flush_pending_terminals_bounded(params.lock_deadline);
        let key = params.idempotency_key.trim().to_string();
        let mut params = params;
        params.idempotency_key = &key;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: params.lock_deadline,
            },
            |state| self.submit_decisions_locked(state, &params),
        )
    }

    fn submit_decisions_locked(
        &self,
        state: &mut JobsState,
        params: &SubmitDecisionsParams<'_>,
    ) -> (Result<DecisionSubmissionResult, JobError>, bool) {
        let Some(job) = find_owned(state, params.job_id, Some(params.pairing_id)).cloned() else {
            // #195: cross-principal / out-of-scope handles read as
            // NotFound and are audited before returning.
            let denied = super::coordination::record_denial(
                state,
                super::coordination::DenialQuery {
                    job_id: params.job_id,
                    pairing_id: params.pairing_id,
                    now: params.now_unix_secs,
                },
            );
            return (Err(JobError::NotFound), denied);
        };
        // Idempotency replay is checked BEFORE staleness: a retry of a
        // recorded submission succeeds even though the version moved on.
        match replayed_submission(self, state, params, &job) {
            Ok(Some(replayed)) => return (Ok(replayed), false),
            Ok(None) => {}
            Err(error) => return (Err(error), false),
        }
        // Fresh-submission gates (lease reclaim, mid-run block, version,
        // item validation, caller scope) run in `prepare_submission`.
        let (items, reclaimed) = match self.prepare_submission(state, params, &job) {
            Ok(prepared) => prepared,
            Err((error, dirty)) => return (Err(error), dirty),
        };
        // #195 round 2: stage the submission writes — a failure during
        // outcome preparation rolls decisions/pending/audit back to
        // the checkpoint, so only the reclaim (and prepare-stage
        // audit) can persist on failure; success commits decisions,
        // the version bump, and the replay record together below.
        let checkpoint = submission_checkpoint(state);
        let outcomes = match apply_submission(state, params, &job, &items) {
            Ok(outcomes) => outcomes,
            Err(error) => {
                rollback_submission(state, checkpoint);
                return (Err(error), reclaimed);
            }
        };
        let result = finish_submission(state, params, &job, outcomes);
        (Ok(result), true)
    }

    /// Validate a fresh submission and load its items: reclaim expired
    /// leases, block mid-run mutation, require the current completed
    /// version, validate the decided items, and enforce the caller
    /// scope. On error, the dirty flag matches the locked contract
    /// (lease reclaim, or the scope-denial audit, already mutated state).
    fn prepare_submission(
        &self,
        state: &mut JobsState,
        params: &SubmitDecisionsParams<'_>,
        job: &StoredJob,
    ) -> Result<(Vec<StoredReportItem>, bool), (JobError, bool)> {
        // #195: an expired execution lease no longer blocks mutation.
        let reclaimed = super::coordination::reclaim_expired_leases(
            state,
            super::coordination::LeaseContest {
                now: params.now_unix_secs,
                contender_pairing: params.pairing_id,
            },
        );
        // Mid-run mutation block: a fresh submission must not land while
        // an execution is in flight (replays above mutate nothing).
        if let Err(error) = ensure_no_execution_in_progress(state) {
            return Err((error, reclaimed));
        }
        if let Err(error) =
            require_completed_current_version(state, job, params.expected_plan_version)
        {
            return Err((error, reclaimed));
        }
        let items = self
            .load_all_items_from_state(state, params.job_id)
            .map_err(|error| (error, reclaimed))?;
        if let Err(error) = validate_decision_items(&items, &params.decisions) {
            return Err((error, reclaimed));
        }
        // #195: a co-owner may decide only items inside its granted scope.
        if let Err(error) = deny_out_of_scope_decisions(state, params, &items) {
            return Err((error, true));
        }
        Ok((items, reclaimed))
    }

    /// Claim one execution of a plan (idempotent): a recorded completed
    /// execution replays before any stale check; a second live claim for
    /// the same plan fails closed as `ExecutionInProgress`.
    pub fn claim_execution(
        &self,
        params: ClaimExecutionParams<'_>,
    ) -> Result<ExecutionClaim, JobError> {
        validate_idempotency_key(params.idempotency_key)?;
        let key = params.idempotency_key.trim().to_string();
        let mut params = params;
        params.idempotency_key = &key;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: params.lock_deadline,
            },
            |state| self.claim_execution_locked(state, &params),
        )
    }

    /// The generalized-lease denial error for a fresh claim (#195):
    /// loads the candidate plan's items and reports the deterministic
    /// blocking lease, if any (plan-scope overlaps are handled by the
    /// caller's live-claim check and never reach here as a block).
    fn lease_block(
        &self,
        state: &mut JobsState,
        query: LeaseBlockQuery<'_, '_>,
    ) -> Result<Option<JobError>, JobError> {
        let LeaseBlockQuery {
            params,
            job,
            owner,
            contender,
        } = query;
        let candidate_items = self.load_all_items_from_state(state, params.job_id)?;
        let blocking = self.blocking_lease(
            state,
            super::coordination::LeaseQuery {
                candidate: job,
                candidate_items: Some(&candidate_items),
                now: params.now_unix_secs,
                contender_pairing: contender,
                strict: true,
            },
        )?;
        let Some((lease, owner_kind)) = blocking else {
            return Ok(None);
        };
        if lease.scope == super::coordination::LeaseScope::Plan {
            return Ok(None);
        }
        record_lease_denied(state, params, owner, lease.scope);
        Ok(Some(JobError::ExecutionInProgress { owner_kind }))
    }

    fn claim_execution_locked(
        &self,
        state: &mut JobsState,
        params: &ClaimExecutionParams<'_>,
    ) -> (Result<ExecutionClaim, JobError>, bool) {
        let Some(job) = find_owned(state, params.job_id, params.pairing_id).cloned() else {
            // #195: cross-principal / out-of-scope plan handles are denied
            // and audited; the GUI caller (no pairing) is never audited.
            let denied = params.pairing_id.is_some_and(|pairing| {
                super::coordination::record_denial(
                    state,
                    super::coordination::DenialQuery {
                        job_id: params.job_id,
                        pairing_id: pairing,
                        now: params.now_unix_secs,
                    },
                )
            });
            return (Err(JobError::NotFound), denied);
        };
        let owner = job.pairing_id.clone();
        // Round 3: replay/claim identity is the executing CALLER (GUI
        // callers keep the owner identity); the owner still governs
        // trust-policy evaluation below.
        let caller = params.pairing_id.unwrap_or(&owner);
        // Recorded replays (completed / preserved-outcomes) are decided
        // first and stay exempt from the settings gate below.
        if let Some(prior) = prior_execution_claim(state, params, caller) {
            return (prior, false);
        }
        // #195: reclaim expired leases before any live-lease check.
        let contender = params.pairing_id.unwrap_or(&owner);
        let reclaimed = super::coordination::reclaim_expired_leases(
            state,
            super::coordination::LeaseContest {
                now: params.now_unix_secs,
                contender_pairing: contender,
            },
        );
        // Round-13 (#4): the version check precedes the settings gate
        // for a FRESH request, so a stale caller learns the current
        // version (and can re-read/resubmit) even while settings are
        // unfaithful. Both checks still precede any fresh claim write.
        if let Err(error) =
            require_completed_current_version(state, &job, params.expected_plan_version)
        {
            return (Err(error), reclaimed);
        }
        // Round-10 #5: refuse unfaithful settings BEFORE writing any
        // fresh claim record — a refusal must never leave a claim
        // behind for the caller to release.
        if params.settings_read_failed {
            return (Err(JobError::SettingsUnavailable), reclaimed);
        }
        if let Some(owner_kind) = live_claim_owner(state, params.job_id) {
            record_lease_denied(state, params, &owner, super::coordination::LeaseScope::Plan);
            return (Err(JobError::ExecutionInProgress { owner_kind }), true);
        }
        // #195: generalized lease — another plan's live lease over the
        // same item, repository (project), or worktree (target root)
        // blocks this claim deterministically.
        match self.lease_block(
            state,
            LeaseBlockQuery {
                params,
                job: &job,
                owner: &owner,
                contender,
            },
        ) {
            Ok(Some(error)) => return (Err(error), true),
            Ok(None) => {}
            Err(error) => return (Err(error), reclaimed),
        }
        let claim = insert_fresh_claim(state, params, &owner);
        (Ok(claim), true)
    }

    /// Durably mark a claim as removal-started, BEFORE the remover runs
    /// (round-15 #4). If this write fails the caller must not run removal
    /// at all — the claim stays safely re-runnable. Once durable, later
    /// settlement failures can never settle into a re-runnable state.
    ///
    /// Round 3: the caller-authorized item set is revalidated against
    /// CURRENT grants inside this same exclusive transaction (the
    /// mirror write takes the same lock, so no newer revision can
    /// invalidate the check between it and the marker write). A drift
    /// fails closed as `StalePlan` with the marker unset.
    pub fn mark_execution_removal_started(
        &self,
        params: MarkRemovalStartedParams<'_>,
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: params.lock_deadline,
            },
            |state| {
                let matches = |record: &ExecutionRecord| {
                    execution_record_matches_claim(
                        record,
                        params.job_id,
                        params.pairing_id,
                        params.idempotency_key,
                    ) && record.state == ExecutionState::InProgress
                };
                if !state.executions.iter().any(matches) {
                    return (Err(JobError::NotFound), false);
                }
                if let Err(error) = self.revalidate_authorized_items(state, &params) {
                    return (Err(error), false);
                }
                let record = state
                    .executions
                    .iter_mut()
                    .find(|record| matches(record))
                    .expect("checked above under the same lock");
                record.removal_ran = true;
                (Ok(()), true)
            },
        )
    }

    /// Revalidate the snapshot's authorized item IDs against current
    /// caller grants inside the removal-start transaction (#195
    /// round 3): the job must still be visible to the caller and the
    /// authorized ID set must be unchanged.
    fn revalidate_authorized_items(
        &self,
        state: &JobsState,
        params: &MarkRemovalStartedParams<'_>,
    ) -> Result<(), JobError> {
        let Some(job) = find_owned(state, params.job_id, params.scope_pairing_id) else {
            return Err(JobError::NotFound);
        };
        let items = self.load_all_items_from_state(state, params.job_id)?;
        let current_ids = authorized_item_ids(state, params.scope_pairing_id, &items);
        if current_ids.as_slice() != params.authorized_item_ids {
            return Err(JobError::StalePlan {
                current_version: current_version_in_state(state, job),
            });
        }
        Ok(())
    }

    /// Durably record a claimed execution's outcomes on its (still
    /// `InProgress`) record, before any completion transition. A later
    /// abandon preserves them and a same-key claim replays them, so a
    /// removal that already happened is never lost or re-run.
    pub fn record_execution_outcomes(
        &self,
        params: RecordExecutionOutcomesParams,
    ) -> Result<(), JobError> {
        if self.consume_injected_outcome_failure() {
            return Err(JobError::PersistFailed);
        }
        let RecordExecutionOutcomesParams {
            job_id,
            pairing_id,
            idempotency_key,
            results,
            lock_deadline,
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                let Some(record) = state.executions.iter_mut().find(|record| {
                    execution_record_matches_claim(record, &job_id, &pairing_id, &idempotency_key)
                        && record.state == ExecutionState::InProgress
                }) else {
                    return (Err(JobError::NotFound), false);
                };
                record.results = results;
                record.removal_ran = true;
                record.outcomes_checkpointed = true;
                (Ok(()), true)
            },
        )?;
        Ok(())
    }

    /// Record the results of a claimed execution and bump the plan version.
    pub fn complete_execution(&self, params: CompleteExecutionParams) -> Result<(), JobError> {
        if self.consume_injected_complete_failure() {
            return Err(JobError::PersistFailed);
        }
        let CompleteExecutionParams {
            job_id,
            pairing_id,
            idempotency_key,
            results,
            now_unix_secs: now,
            lock_deadline,
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                let Some(record) = state.executions.iter_mut().find(|record| {
                    execution_record_matches_claim(record, &job_id, &pairing_id, &idempotency_key)
                        && record.state == ExecutionState::InProgress
                }) else {
                    return (Err(JobError::NotFound), false);
                };
                record.results = results.clone();
                record.removal_ran = true;
                record.outcomes_checkpointed = true;
                record.state = ExecutionState::Completed;
                let Some(job) = find_owned(state, &job_id, None).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                apply_completion_bookkeeping(
                    state,
                    &job,
                    CompletionBookkeeping {
                        pairing_id: &pairing_id,
                        results: &results,
                        now,
                    },
                );
                (Ok(()), true)
            },
        )?;
        Ok(())
    }

    /// Finalize an abandoned execution that preserved its outcomes
    /// (removal ran, completion failed): atomically transition it to
    /// `Completed` with the same bookkeeping `complete_execution`
    /// performs, WITHOUT re-running removal. Already-`Completed`
    /// records are an idempotent no-op (no repeated bookkeeping).
    /// A failed finalize (injected or persist failure) changes nothing:
    /// the record stays `Abandoned` with its outcomes for the next retry.
    pub fn finalize_preserved_execution(
        &self,
        params: CompleteExecutionParams,
    ) -> Result<(), JobError> {
        if self.consume_injected_complete_failure() {
            return Err(JobError::PersistFailed);
        }
        let CompleteExecutionParams {
            job_id,
            pairing_id,
            idempotency_key,
            now_unix_secs: now,
            lock_deadline,
            ..
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                finalize_preserved_locked(
                    state,
                    FinalizePreservedRequest {
                        job_id: &job_id,
                        pairing_id: &pairing_id,
                        idempotency_key: &idempotency_key,
                        now,
                    },
                )
            },
        )?;
        Ok(())
    }

    /// Move an in-progress claim to the terminal `Abandoned` state whose
    /// execution failed before recording results, so a later retry (fresh
    /// key, or the same key at the current version) is not blocked forever
    /// and the abandoned attempt stays auditable in the record.
    pub fn abandon_execution(&self, params: AbandonExecutionParams<'_>) -> Result<(), JobError> {
        if self.consume_injected_abandon_failure() {
            return Err(JobError::PersistFailed);
        }
        let AbandonExecutionParams {
            job_id,
            pairing_id,
            idempotency_key,
            lock_deadline,
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                let mut changed = false;
                for record in &mut state.executions {
                    if execution_record_matches_claim(record, job_id, pairing_id, idempotency_key)
                        && record.state == ExecutionState::InProgress
                    {
                        // Recorded outcomes (when removal already ran) are
                        // preserved for replay/readback, never cleared here.
                        record.state = ExecutionState::Abandoned;
                        changed = true;
                    }
                }
                (Ok(()), changed)
            },
        )?;
        Ok(())
    }

    /// Whether recorded execution results must be filtered to this
    /// caller's item scope before replay (#195 round 3): the job must
    /// be visible to the caller (else `NotFound`, as the filtered
    /// replay path answers), and filtering is needed exactly when the
    /// caller's current grants restrict items. Unrestricted callers
    /// replay recorded results directly, without loading the report —
    /// an unreadable items file then cannot fail a replay whose
    /// outcomes are already durably recorded.
    pub(crate) fn replay_needs_item_filter(
        &self,
        job_id: &str,
        pairing_id: &str,
    ) -> Result<bool, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                if find_owned(state, job_id, Some(pairing_id)).is_none() {
                    return (Err(JobError::NotFound), false);
                }
                let scope = super::coordination::grants_for(state, pairing_id);
                (Ok(!scope.is_unrestricted()), false)
            },
        )
    }

    /// Snapshot everything execution evaluation needs for one plan.
    pub fn decision_context(
        &self,
        query: DecisionContextQuery<'_>,
    ) -> Result<DecisionContext, JobError> {
        let DecisionContextQuery { job_id, pairing_id } = query;
        let _ = self.flush_pending_terminals_bounded(None);
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                let Some(job) = find_owned(state, job_id, pairing_id).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                let items = match self.load_all_items_from_state(state, job_id) {
                    Ok(items) => items,
                    Err(error) => return (Err(error), false),
                };
                // #195 round 2: execution item scope is the CALLER's,
                // not the plan owner's. A restricted co-owner (or a
                // restricted owner) sees — and therefore can execute —
                // only in-scope items here; status/report co-owner
                // access is unchanged. The GUI (`None`) is unrestricted.
                let items = match pairing_id {
                    Some(pairing) => {
                        let scope = super::coordination::grants_for(state, pairing);
                        if scope.is_unrestricted() {
                            items
                        } else {
                            items
                                .into_iter()
                                .filter(|item| super::coordination::item_in_scope(&scope, item))
                                .collect()
                        }
                    }
                    None => items,
                };
                let context = DecisionContext {
                    job,
                    items,
                    decisions: state
                        .item_decisions
                        .iter()
                        .filter(|record| record.job_id == job_id)
                        .cloned()
                        .collect(),
                    trust_rules: state.trust_rules.clone(),
                    pending_notifications: state
                        .pending_notifications
                        .iter()
                        .filter(|pending| pending.job_id == job_id)
                        .cloned()
                        .collect(),
                };
                (Ok(context), false)
            },
        )?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::{StoredFileIdentity, StoredReportItem};
    use super::super::profile::profile_by_name;
    use super::super::store::JobStore;
    use super::{
        agent_approval_sufficient, effective_decision, DecisionError, DecisionSource,
        StoredItemDecision, SubmitDecisionsParams,
    };
    use super::{
        DecisionKind, ItemDecisionInput, ResolvePendingParams, TrustApprovalQuery, TrustRule,
    };
    use crate::jobs::{
        config_fingerprint, CreateJobParams, FinishJobParams, JobOutcome, JobProgress,
    };
    use sweeper_core::settings::SweeperSettings;
    use sweeper_core::Risk;

    fn identity() -> Option<StoredFileIdentity> {
        Some(StoredFileIdentity {
            volume_serial: 7,
            file_index: 42,
        })
    }

    struct ItemSpec<'a> {
        id: &'a str,
        category: &'a str,
        risk: Risk,
        path: &'a str,
        root: &'a str,
    }

    fn item(spec: ItemSpec<'_>) -> StoredReportItem {
        StoredReportItem {
            item_id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: "Label".to_string(),
            risk: spec.risk,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: spec.path.to_string(),
            target_root: spec.root.to_string(),
            mtime_unix_secs: Some(1_700_000_000),
            file_identity: identity(),
        }
    }

    fn completed_job(store: &JobStore, pairing_id: &str, items: Vec<StoredReportItem>) -> String {
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: pairing_id.to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: JobOutcome::Completed {
                    categories: Vec::new(),
                    items,
                },
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
        job.job_id
    }

    struct SubmitSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        pairing_id: &'a str,
        version: u64,
        key: &'a str,
        decisions: Vec<ItemDecisionInput>,
    }

    fn submit(spec: SubmitSpec<'_>) -> Result<super::DecisionSubmissionResult, DecisionError> {
        spec.store.submit_decisions(SubmitDecisionsParams {
            job_id: spec.job_id,
            pairing_id: spec.pairing_id,
            principal_name: "Host",
            expected_plan_version: spec.version,
            idempotency_key: spec.key,
            decisions: spec.decisions,
            now_unix_secs: 2000,
            lock_deadline: None,
        })
    }

    fn approve(id: &str) -> ItemDecisionInput {
        ItemDecisionInput {
            item_id: id.to_string(),
            decision: DecisionKind::Approve,
        }
    }

    fn reject_input(id: &str) -> ItemDecisionInput {
        ItemDecisionInput {
            item_id: id.to_string(),
            decision: DecisionKind::Reject,
        }
    }

    fn safe_job(store: &JobStore) -> String {
        completed_job(
            store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: "a.tmp",
                root: "root",
            })],
        )
    }

    /// The outcome assertions shared by a first submission that approved
    /// the single item (kept out of the test body so its own assertion
    /// block stays small).
    fn assert_single_approve_outcome(result: &super::DecisionSubmissionResult) {
        assert_eq!(result.outcomes.len(), 1);
        assert_eq!(result.outcomes[0].effective, "approve");
    }

    /// The Unknown-gate assertion pair for one trust-sufficiency query.
    fn assert_unknown_gated_by_setting(query: &impl Fn(Risk, bool) -> bool) {
        assert!(
            !query(Risk::Unknown, false),
            "Unknown gated without setting"
        );
        assert!(query(Risk::Unknown, true), "Unknown allowed with setting");
    }

    /// The reopened-store trust-rule assertions (one allow rule survived).
    fn assert_reopened_trust_rule(rules: &[TrustRule]) {
        assert_eq!(rules.len(), 1);
        assert!(rules[0].agent_approval_sufficient);
    }

    /// The reject/defer dominance labels over one approved record.
    fn assert_reject_and_defer_labels(
        approve: &StoredItemDecision,
        reject: &StoredItemDecision,
        defer: &StoredItemDecision,
    ) {
        assert_eq!(
            effective_decision(&[approve.clone(), reject.clone()]).label(),
            "reject"
        );
        assert_eq!(
            effective_decision(&[approve.clone(), defer.clone()]).label(),
            "defer"
        );
    }

    /// The completed job every trust-matching test evaluates against.
    fn trust_test_job() -> crate::jobs::StoredJob {
        crate::jobs::StoredJob {
            job_id: "job".to_string(),
            pairing_id: "pairing-1".to_string(),
            principal_name: "Host".to_string(),
            profile: "full".to_string(),
            status: crate::jobs::JobStatus::Completed,
            created_at_unix_secs: 1,
            updated_at_unix_secs: 1,
            progress: Default::default(),
            cancel_requested: false,
            includes_c_scan: true,
            scope_labels: vec!["configured-locations".to_string()],
            shared_pairings: Vec::new(),
            project_labels: Vec::new(),
            config_fingerprint: "fp".to_string(),
            failure_reason: None,
            categories: Vec::new(),
            total_item_count: 1,
            total_skipped_count: 0,
            total_size_bytes: 0,
        }
    }

    /// The wildcard allow rule for pairing-1 used across trust tests.
    fn wildcard_allow_rule() -> TrustRule {
        TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: "*".to_string(),
            risk: "*".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }
    }

    #[test]
    fn decision_replay_returns_recorded_version_not_current() {
        let store = JobStore::new_in_memory();
        let job_id = safe_job(&store);
        let first = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "key-1",
            decisions: vec![approve("item-1")],
        })
        .expect("first");
        assert_eq!(first.plan_version, 2);
        // A later submission bumps the current version to 3.
        let second = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 2,
            key: "key-2",
            decisions: vec![reject_input("item-1")],
        })
        .expect("second");
        assert_eq!(second.plan_version, 3);
        // Replay of the first submission returns its RECORDED version (2),
        // not the current version (3).
        let replay = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "key-1",
            decisions: vec![approve("item-1")],
        })
        .expect("replay");
        assert!(replay.replayed);
        assert_eq!(replay.plan_version, 2, "replay returns recorded version");
        assert_eq!(store.plan_version(&job_id).expect("version"), 3);
    }

    #[test]
    fn resolve_pending_opposite_decision_conflicts_same_decision_idempotent() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "gradle-cache",
                risk: Risk::Caution,
                path: "a.tmp",
                root: "root",
            })],
        );
        submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "k1",
            decisions: vec![approve("item-1")],
        })
        .expect("submit");
        let pending = store.list_pending_notifications().expect("pending");
        let nid = pending[0].notification_id.clone();
        let resolved = store
            .resolve_pending_notification(ResolvePendingParams {
                notification_id: &nid,
                approve: true,
                now_unix_secs: 3000,
            })
            .expect("approve resolve");
        assert_eq!(resolved.status.label(), "approved_locally");
        // Same decision again: idempotent Ok, unchanged.
        let again = store
            .resolve_pending_notification(ResolvePendingParams {
                notification_id: &nid,
                approve: true,
                now_unix_secs: 3001,
            })
            .expect("same resolve");
        assert_eq!(again.status.label(), "approved_locally");
        // Opposite decision: conflict, record unchanged.
        let opposite = store.resolve_pending_notification(ResolvePendingParams {
            notification_id: &nid,
            approve: false,
            now_unix_secs: 3002,
        });
        assert_eq!(
            opposite.err(),
            Some(DecisionError::IdempotencyConflict),
            "opposite resolve must conflict"
        );
        let listed = store.list_pending_notifications().expect("listed");
        assert_eq!(listed[0].status.label(), "approved_locally");
    }

    /// A completed job with an approved item and a claimed (in-progress)
    /// execution: the arrange phase for the mutation-blocking test.
    struct ExecutionInProgressFixture {
        store: JobStore,
        job_id: String,
        notification_id: String,
        version: u64,
    }

    fn execution_in_progress_fixture() -> ExecutionInProgressFixture {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "gradle-cache",
                risk: Risk::Caution,
                path: "a.tmp",
                root: "root",
            })],
        );
        submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "k1",
            decisions: vec![approve("item-1")],
        })
        .expect("submit");
        let pending = store.list_pending_notifications().expect("pending");
        let notification_id = pending[0].notification_id.clone();
        let version = store.plan_version(&job_id).expect("version");
        store
            .claim_execution(super::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: "exec-1",
                now_unix_secs: 2500,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("claim");
        ExecutionInProgressFixture {
            store,
            job_id,
            notification_id,
            version,
        }
    }

    #[test]
    fn mutations_blocked_while_execution_in_progress() {
        let ExecutionInProgressFixture {
            store,
            job_id,
            notification_id: nid,
            version,
        } = execution_in_progress_fixture();

        let submit_err = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version,
            key: "k2",
            decisions: vec![reject_input("item-1")],
        });
        assert_eq!(
            submit_err.err(),
            Some(DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }),
            "submit during execution must be blocked"
        );

        let replace_err = store.replace_trust_rules(
            vec![TrustRule {
                pairing_id: "pairing-1".to_string(),
                category: "*".to_string(),
                risk: "*".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            2600,
        );
        assert_eq!(
            replace_err.err(),
            Some(DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }),
            "trust replace during execution must be blocked"
        );

        let resolve_err = store.resolve_pending_notification(ResolvePendingParams {
            notification_id: &nid,
            approve: true,
            now_unix_secs: 2600,
        });
        assert_eq!(
            resolve_err.err(),
            Some(DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }),
            "resolve during execution must be blocked"
        );
    }

    /// Round-13 (#4): a FRESH unused-key request with a stale version
    /// learns the current version BEFORE the settings gate refuses —
    /// replay first, then version, then settings, all before any fresh
    /// claim write. A current-version request under unfaithful settings
    /// still refuses as `SettingsUnavailable` with no claim left behind.
    #[test]
    fn stale_version_precedes_settings_gate_for_fresh_claim() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: "a.tmp",
                root: "root",
            })],
        );
        let current = store.plan_version(&job_id).expect("version");
        let claim = |key: &str, version: u64, failed: bool| {
            store.claim_execution(super::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: key,
                now_unix_secs: 2500,
                lock_deadline: None,
                settings_read_failed: failed,
            })
        };
        // Stale + unfaithful settings: the stale error (with the current
        // version) wins over the settings refusal.
        assert_eq!(
            claim("exec-stale", current + 5, true).err(),
            Some(DecisionError::StalePlan {
                current_version: current
            }),
            "stale fresh request must name the current version before settings refusal"
        );
        // Current version + unfaithful settings: settings refusal, and
        // no claim record is left behind (round-10 #5 preserved).
        assert_eq!(
            claim("exec-current", current, true).err(),
            Some(DecisionError::SettingsUnavailable),
            "current-version request must refuse on unfaithful settings"
        );
        let fresh = claim("exec-current", current, false).expect("readable settings claim");
        assert!(
            matches!(fresh, super::ExecutionClaim::Claimed { .. }),
            "refusals must leave no claim behind: {fresh:?}"
        );
    }

    #[test]
    fn concurrent_duplicate_submit_records_once() {
        let store = std::sync::Arc::new(JobStore::new_in_memory());
        let job_id = safe_job(&store);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let barrier = std::sync::Arc::clone(&barrier);
            let job_id = job_id.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                store.submit_decisions(SubmitDecisionsParams {
                    job_id: &job_id,
                    pairing_id: "pairing-1",
                    principal_name: "Host",
                    expected_plan_version: 1,
                    idempotency_key: "race-key",
                    decisions: vec![approve("item-1")],
                    now_unix_secs: 2000,
                    lock_deadline: None,
                })
            }));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect();
        let ok: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
        assert_eq!(
            ok.len(),
            2,
            "duplicate submit replays, never errors: {results:?}"
        );
        let fresh = ok
            .iter()
            .filter(|r| !r.as_ref().expect("ok").replayed)
            .count();
        assert_eq!(fresh, 1, "exactly one fresh recording: {results:?}");
        assert_eq!(store.plan_version(&job_id).expect("version"), 2);
    }

    #[test]
    fn submission_requires_current_version_and_replay_is_idempotent() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: "a.tmp",
                root: "root",
            })],
        );
        assert_eq!(store.plan_version(&job_id).expect("version"), 1);
        let send = |version: u64, key: &str, decisions: Vec<ItemDecisionInput>| {
            submit(SubmitSpec {
                store: &store,
                job_id: &job_id,
                pairing_id: "pairing-1",
                version,
                key,
                decisions,
            })
        };

        let first = send(1, "key-1", vec![approve("item-1")]).expect("first submit");
        assert!(!first.replayed);
        assert_eq!(first.plan_version, 2);
        assert_single_approve_outcome(&first);

        // Replay with the same key returns the recorded result even though
        // the plan version has since moved on, and duplicates no effects.
        let replay = send(1, "key-1", vec![approve("item-1")]).expect("replay");
        assert!(replay.replayed);
        assert_eq!(replay.plan_version, 2);
        assert_eq!(store.plan_version(&job_id).expect("version"), 2);

        // Same key, different payload: conflict, no silent overwrite.
        let conflict = send(
            2,
            "key-1",
            vec![ItemDecisionInput {
                item_id: "item-1".to_string(),
                decision: DecisionKind::Reject,
            }],
        );
        assert_eq!(conflict.err(), Some(DecisionError::IdempotencyConflict));

        // Old version with a fresh key: stale, actionable.
        let stale = send(1, "key-2", vec![approve("item-1")]);
        assert_eq!(
            stale.err(),
            Some(DecisionError::StalePlan { current_version: 2 })
        );
    }

    #[test]
    fn submission_rejects_foreign_principal_empty_key_and_unknown_item() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: "a.tmp",
                root: "root",
            })],
        );
        let foreign = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-2",
            version: 1,
            key: "k",
            decisions: vec![approve("item-1")],
        });
        assert_eq!(foreign.err(), Some(DecisionError::NotFound));

        let empty_key = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "",
            decisions: vec![approve("item-1")],
        });
        assert_eq!(empty_key.err(), Some(DecisionError::InvalidInput));

        let unknown = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "k",
            decisions: vec![approve("nope")],
        });
        assert_eq!(unknown.err(), Some(DecisionError::InvalidInput));
        // Nothing was recorded by the failed submissions.
        assert_eq!(store.plan_version(&job_id).expect("version"), 1);
    }

    #[test]
    fn sensitive_approval_creates_pending_that_local_resolution_controls() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item(ItemSpec {
                id: "item-1",
                category: "gradle-cache",
                risk: Risk::Caution,
                path: "a.tmp",
                root: "root",
            })],
        );
        submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "k1",
            decisions: vec![approve("item-1")],
        })
        .expect("submit caution approve");

        let pending = store.list_pending_notifications().expect("pending list");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].item_id, "item-1");
        assert_eq!(pending[0].status.label(), "pending");

        let resolved = store
            .resolve_pending_notification(ResolvePendingParams {
                notification_id: &pending[0].notification_id,
                approve: true,
                now_unix_secs: 3000,
            })
            .expect("local approve");
        assert_eq!(resolved.status.label(), "approved_locally");
        // Idempotent: resolving again returns the same record, no bump done twice.
        let version = store.plan_version(&job_id).expect("version");
        let again = store
            .resolve_pending_notification(ResolvePendingParams {
                notification_id: &pending[0].notification_id,
                approve: true,
                now_unix_secs: 3001,
            })
            .expect("resolve again");
        assert_eq!(again.status.label(), "approved_locally");
        assert_eq!(store.plan_version(&job_id).expect("version"), version);
    }

    #[test]
    fn trust_rules_persist_across_store_reopen_and_default_to_deny() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let job_id = {
            let store = JobStore::with_path(path.clone());
            let job_id = completed_job(
                &store,
                "pairing-1",
                vec![item(ItemSpec {
                    id: "item-1",
                    category: "gradle-cache",
                    risk: Risk::Caution,
                    path: "a.tmp",
                    root: "root",
                })],
            );
            // No rule yet: default deny -> pending on approval.
            submit(SubmitSpec {
                store: &store,
                job_id: &job_id,
                pairing_id: "pairing-1",
                version: 1,
                key: "k1",
                decisions: vec![approve("item-1")],
            })
            .expect("submit");
            assert_eq!(
                store.list_pending_notifications().expect("pending").len(),
                1
            );
            store
                .replace_trust_rules(
                    vec![TrustRule {
                        pairing_id: "pairing-1".to_string(),
                        category: "gradle-cache".to_string(),
                        risk: "Caution".to_string(),
                        scope: "full".to_string(),
                        agent_approval_sufficient: true,
                    }],
                    2000,
                )
                .expect("replace rules");
            job_id
        };
        let reopened = JobStore::with_path(path);
        let rules = reopened.trust_rules().expect("rules after reopen");
        assert_reopened_trust_rule(&rules);
        assert_eq!(reopened.plan_version(&job_id).expect("version"), 2);
        assert_eq!(
            reopened
                .list_pending_notifications()
                .expect("pending")
                .len(),
            1
        );
    }

    fn decision(pairing: &str, kind: DecisionKind, source: DecisionSource) -> StoredItemDecision {
        StoredItemDecision {
            job_id: "job".to_string(),
            item_id: "item-1".to_string(),
            pairing_id: pairing.to_string(),
            source,
            decision: kind,
            idempotency_key: "k".to_string(),
            submitted_at_unix_secs: 1,
        }
    }

    #[test]
    fn effective_decision_reject_wins_over_approve_and_defer() {
        let approve = decision("p1", DecisionKind::Approve, DecisionSource::Agent);
        let reject = decision("p2", DecisionKind::Reject, DecisionSource::Agent);
        let defer = decision("p1", DecisionKind::Defer, DecisionSource::Agent);
        let local = decision(
            "local-user",
            DecisionKind::Approve,
            DecisionSource::LocalUser,
        );
        assert_reject_and_defer_labels(&approve, &reject, &defer);
        assert_eq!(effective_decision(&[approve]).label(), "approve");
        assert_eq!(effective_decision(&[defer, local]).label(), "approve_local");
        assert_eq!(effective_decision(&[]).label(), "none");
    }

    #[test]
    fn trust_matching_specific_deny_beats_wildcard_allow() {
        let job = trust_test_job();
        let caution = item(ItemSpec {
            id: "i",
            category: "gradle-cache",
            risk: Risk::Caution,
            path: "a",
            root: "root",
        });
        let wildcard_allow = wildcard_allow_rule();
        let sufficient = |rules: &[TrustRule]| {
            agent_approval_sufficient(TrustApprovalQuery {
                rules,
                pairing_id: "pairing-1",
                item: &caution,
                job: &job,
                allow_delete_unknown: false,
            })
        };
        assert!(sufficient(std::slice::from_ref(&wildcard_allow)));
        let exact_deny = TrustRule {
            category: "gradle-cache".to_string(),
            risk: "Caution".to_string(),
            scope: "full".to_string(),
            agent_approval_sufficient: false,
            ..wildcard_allow.clone()
        };
        assert!(!sufficient(&[wildcard_allow.clone(), exact_deny]));
        // Foreign principal never matches.
        assert!(!sufficient(&[TrustRule {
            pairing_id: "pairing-2".to_string(),
            category: "*".to_string(),
            risk: "*".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }]));
        // Tie at equal specificity (allow + deny): deny wins.
        let tie_allow = TrustRule {
            category: "gradle-cache".to_string(),
            risk: "Caution".to_string(),
            scope: "full".to_string(),
            agent_approval_sufficient: true,
            ..wildcard_allow.clone()
        };
        let tie_deny = TrustRule {
            agent_approval_sufficient: false,
            ..tie_allow.clone()
        };
        assert!(
            !sufficient(&[tie_allow, tie_deny]),
            "equally specific allow+deny must tie to deny"
        );
    }

    /// Round-10 #9: two DISTINCT allow rules tying at the highest
    /// specificity (category-exact/wildcard-risk vs wildcard-category/
    /// risk-exact, same scope+principal) are ambiguous and must tie to
    /// DENY; a single highest allow still allows, and a strictly more
    /// specific deny still wins over both.
    #[test]
    fn trust_tie_between_distinct_allow_rules_denies() {
        let job = trust_test_job();
        let caution = item(ItemSpec {
            id: "i",
            category: "gradle-cache",
            risk: Risk::Caution,
            path: "a",
            root: "root",
        });
        let sufficient = |rules: &[TrustRule]| {
            agent_approval_sufficient(TrustApprovalQuery {
                rules,
                pairing_id: "pairing-1",
                item: &caution,
                job: &job,
                allow_delete_unknown: false,
            })
        };
        let category_allow = TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: "gradle-cache".to_string(),
            risk: "*".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        };
        let risk_allow = TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: "*".to_string(),
            risk: "Caution".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        };
        assert!(
            sufficient(std::slice::from_ref(&category_allow)),
            "a single highest-scoring allow must allow"
        );
        assert!(
            !sufficient(&[category_allow.clone(), risk_allow.clone()]),
            "distinct tied allows must deny (tie-deny)"
        );
        // The same rule duplicated is not a distinct-rule tie.
        assert!(
            sufficient(&[category_allow.clone(), category_allow.clone()]),
            "duplicated identical allow must still allow"
        );
        // A strictly more specific deny still wins over the tied allows.
        let specific_deny = TrustRule {
            category: "gradle-cache".to_string(),
            risk: "Caution".to_string(),
            scope: "full".to_string(),
            agent_approval_sufficient: false,
            ..category_allow.clone()
        };
        assert!(
            !sufficient(&[category_allow, risk_allow, specific_deny]),
            "specific deny must win over tied allows"
        );
    }

    #[test]
    fn unknown_requires_allow_setting_protected_never_sufficient() {
        let job = trust_test_job();
        let allow_all = [wildcard_allow_rule()];
        let query = |risk: Risk, allow_delete_unknown: bool| {
            let item = item(ItemSpec {
                id: "i",
                category: "anything",
                risk,
                path: "a",
                root: "root",
            });
            agent_approval_sufficient(TrustApprovalQuery {
                rules: &allow_all,
                pairing_id: "pairing-1",
                item: &item,
                job: &job,
                allow_delete_unknown,
            })
        };
        assert_unknown_gated_by_setting(&query);
        assert!(!query(Risk::Protected, false), "Protected never sufficient");
        assert!(!query(Risk::Protected, true), "Protected never sufficient");
        assert!(query(Risk::Safe, false), "Safe unaffected");
    }

    /// Round 2 (#7): a batch whose outcome preparation fails
    /// (`RandomUnavailable` creating the second item's pending
    /// notification) rolls back the whole submission — the first
    /// item's reject must NOT persist at the old version without a
    /// version bump or replay record, and the same key retries clean.
    #[test]
    fn failed_outcome_preparation_rolls_back_submission_writes() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                item(ItemSpec {
                    id: "item-1",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: "a.tmp",
                    root: "root",
                }),
                item(ItemSpec {
                    id: "item-2",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: "b.tmp",
                    root: "root",
                }),
            ],
        );
        let decisions = || vec![reject_input("item-1"), approve("item-2")];
        crate::pairing::inject_random_hex_failures(1);
        let failed = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "submit-rollback",
            decisions: decisions(),
        });
        assert_eq!(failed.err(), Some(DecisionError::RandomUnavailable));
        assert_eq!(
            store.plan_version(&job_id).expect("version"),
            1,
            "failed submission must not bump the version"
        );
        let context = store
            .decision_context(super::DecisionContextQuery {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
            })
            .expect("context");
        assert!(
            context.decisions.is_empty(),
            "no decision may persist from the failed batch"
        );
        assert!(
            context.pending_notifications.is_empty(),
            "no pending notification may persist from the failed batch"
        );
        // The same key retries cleanly once randomness is back — no
        // partial replay record was left behind.
        let retried = submit(SubmitSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: "pairing-1",
            version: 1,
            key: "submit-rollback",
            decisions: decisions(),
        })
        .expect("same-key retry after rollback");
        assert_eq!(retried.plan_version, 2);
        assert!(!retried.replayed);
    }
}
