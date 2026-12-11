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

use crate::pairing::random_hex;

use super::model::{JobError, StoredJob, StoredReportItem};
use super::store::{find_owned, JobStore, JobsState, LockedStateContext};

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

/// One user-only trust-policy rule: whether this principal's approval is
/// sufficient for a (category, risk, scope) class of items. Written only
/// through GUI commands; MCP exposes no write operation for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRule {
    /// Principal (pairing id) the rule applies to.
    pub pairing_id: String,
    /// Target category id, or `*`.
    pub category: String,
    /// Risk label (`Safe`/`Caution`/`Unknown`/`Protected`), or `*`.
    pub risk: String,
    /// Scope label (job profile name or a job scope label), or `*`.
    pub scope: String,
    /// Whether the agent's approval alone is sufficient for this class.
    pub agent_approval_sufficient: bool,
}

fn trust_rule_matches(
    rule: &TrustRule,
    pairing_id: &str,
    item: &StoredReportItem,
    job: &StoredJob,
) -> Option<u32> {
    if rule.pairing_id != pairing_id {
        return None;
    }
    let mut score = 0u32;
    if rule.category == "*" {
        // wildcard: no specificity
    } else if rule.category == item.category {
        score += 2;
    } else {
        return None;
    }
    if rule.risk == "*" {
        // wildcard
    } else if rule.risk == risk_label(item.risk) {
        score += 2;
    } else {
        return None;
    }
    if rule.scope == "*" {
        // wildcard
    } else if rule.scope == job.profile || job.scope_labels.iter().any(|s| s == &rule.scope) {
        score += 1;
    } else {
        return None;
    }
    Some(score)
}

/// Whether the trust policy deems this principal's approval sufficient for
/// this item of this job. Default deny: no matching allow rule means the
/// item is sensitive and waits for local confirmation. `Protected` and
/// `Unknown` are never agent-sufficient. Among matching rules the most
/// specific wins; a tie resolves to deny.
pub fn agent_approval_sufficient(
    rules: &[TrustRule],
    pairing_id: &str,
    item: &StoredReportItem,
    job: &StoredJob,
) -> bool {
    if matches!(item.risk, Risk::Protected | Risk::Unknown) {
        return false;
    }
    let mut best: Option<u32> = None;
    let mut best_allows = false;
    let mut best_denies = false;
    for rule in rules {
        let Some(score) = trust_rule_matches(rule, pairing_id, item, job) else {
            continue;
        };
        match best {
            None => {
                best = Some(score);
                best_allows = rule.agent_approval_sufficient;
                best_denies = !rule.agent_approval_sufficient;
            }
            Some(current) if score > current => {
                best = Some(score);
                best_allows = rule.agent_approval_sufficient;
                best_denies = !rule.agent_approval_sufficient;
            }
            Some(current) if score == current => {
                best_allows |= rule.agent_approval_sufficient;
                best_denies |= !rule.agent_approval_sufficient;
            }
            _ => {}
        }
    }
    best.is_some() && best_allows && !best_denies
}

/// Lifecycle of one pending local-confirmation notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingStatus {
    /// Awaiting the local user. Never deleted by timeout.
    Pending,
    /// The local user approved in the notification center.
    ApprovedLocally,
    /// The local user rejected (a local hold; wins over approvals).
    RejectedLocally,
}

impl PendingStatus {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedLocally => "approved_locally",
            Self::RejectedLocally => "rejected_locally",
        }
    }
}

/// One sensitive item awaiting (or resolved by) local confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPendingNotification {
    /// Notification handle (GUI resolution addresses this, never a path).
    pub notification_id: String,
    /// Job (plan) the item belongs to.
    pub job_id: String,
    /// Item awaiting confirmation.
    pub item_id: String,
    /// Owning principal (pairing id).
    pub pairing_id: String,
    /// Owning principal name at submission time.
    pub principal_name: String,
    /// Item category (Target id).
    pub category: String,
    /// Non-sensitive item label.
    pub label: String,
    /// Item risk classification.
    pub risk: Risk,
    /// Fixed reason code (`agent_approval_insufficient`).
    pub reason: String,
    /// Current lifecycle status.
    pub status: PendingStatus,
    /// Creation time (unix seconds).
    pub created_at_unix_secs: u64,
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
}

/// One execution idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecord {
    /// Job (plan) executed.
    pub job_id: String,
    /// Owning pairing (the plan's principal).
    pub pairing_id: String,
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
}

/// Outcome of an execution claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionClaim {
    /// A recorded completed execution to replay.
    Replay {
        /// Plan version the recorded execution claimed.
        plan_version: u64,
        /// Recorded per-item results.
        results: Vec<ItemExecutionResult>,
    },
    /// Claim recorded; the caller may run removal for this execution.
    Claimed {
        /// Plan version claimed.
        plan_version: u64,
        /// Owning pairing (the plan's principal).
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
}

fn current_version_in_state(state: &JobsState, job: &StoredJob) -> u64 {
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

fn bump_version_in_state(state: &mut JobsState, job: &StoredJob) -> u64 {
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

fn effective_for_item(state: &JobsState, job_id: &str, item_id: &str) -> EffectiveDecision {
    let records: Vec<StoredItemDecision> = state
        .item_decisions
        .iter()
        .filter(|record| record.job_id == job_id && record.item_id == item_id)
        .cloned()
        .collect();
    effective_decision(&records)
}

fn has_local_approval(state: &JobsState, job_id: &str, item_id: &str) -> bool {
    state.item_decisions.iter().any(|record| {
        record.job_id == job_id
            && record.item_id == item_id
            && record.source == DecisionSource::LocalUser
            && record.decision == DecisionKind::Approve
    })
}

fn push_pending_if_needed(
    state: &mut JobsState,
    job: &StoredJob,
    item: &StoredReportItem,
    now: u64,
) -> Result<(), JobError> {
    if item.risk == Risk::Protected || has_local_approval(state, &job.job_id, &item.item_id) {
        return Ok(());
    }
    let exists = state.pending_notifications.iter().any(|pending| {
        pending.job_id == job.job_id
            && pending.item_id == item.item_id
            && pending.status == PendingStatus::Pending
    });
    if exists {
        return Ok(());
    }
    let notification_id = random_hex(16).map_err(|_| JobError::RandomUnavailable)?;
    state.pending_notifications.push(StoredPendingNotification {
        notification_id,
        job_id: job.job_id.clone(),
        item_id: item.item_id.clone(),
        pairing_id: job.pairing_id.clone(),
        principal_name: job.principal_name.clone(),
        category: item.category.clone(),
        label: item.label.clone(),
        risk: item.risk,
        reason: "agent_approval_insufficient".to_string(),
        status: PendingStatus::Pending,
        created_at_unix_secs: now,
    });
    Ok(())
}

const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;

fn validate_idempotency_key(key: &str) -> Result<(), JobError> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS {
        return Err(JobError::InvalidInput);
    }
    Ok(())
}

impl JobStore {
    /// Current plan version of a job (1 for a completed job with no recorded
    /// decisions yet, 0 while incomplete). Unknown jobs are `NotFound`.
    pub fn plan_version(&self, job_id: &str) -> Result<u64, JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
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
            |state| {
                let result = self.submit_decisions_locked(state, &params);
                let dirty = result.is_ok();
                (result, dirty)
            },
        )
    }

    fn submit_decisions_locked(
        &self,
        state: &mut JobsState,
        params: &SubmitDecisionsParams<'_>,
    ) -> Result<DecisionSubmissionResult, JobError> {
        let Some(job) = find_owned(state, params.job_id, Some(params.pairing_id)).cloned() else {
            return Err(JobError::NotFound);
        };
        // Idempotency replay is checked BEFORE staleness: a retry of a
        // recorded submission succeeds even though the version moved on.
        if let Some(existing) = state.decision_submissions.iter().find(|record| {
            record.job_id == params.job_id
                && record.pairing_id == params.pairing_id
                && record.idempotency_key == params.idempotency_key
        }) {
            if existing.decisions != params.decisions {
                return Err(JobError::IdempotencyConflict);
            }
            return Ok(DecisionSubmissionResult {
                job_id: params.job_id.to_string(),
                plan_version: current_version_in_state(state, &job),
                idempotency_key: params.idempotency_key.to_string(),
                replayed: true,
                outcomes: existing.outcomes.clone(),
            });
        }
        if job.status != super::model::JobStatus::Completed {
            return Err(JobError::JobNotCompleted);
        }
        let current = current_version_in_state(state, &job);
        if params.expected_plan_version != current {
            return Err(JobError::StalePlan {
                current_version: current,
            });
        }
        let items = self.load_all_items_from_state(state, params.job_id)?;
        let mut seen: Vec<&str> = Vec::with_capacity(params.decisions.len());
        for decision in &params.decisions {
            if seen.contains(&decision.item_id.as_str())
                || !items.iter().any(|item| item.item_id == decision.item_id)
            {
                return Err(JobError::InvalidInput);
            }
            seen.push(&decision.item_id);
        }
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
        let mut outcomes = Vec::with_capacity(params.decisions.len());
        for decision in &params.decisions {
            let effective = effective_for_item(state, params.job_id, &decision.item_id);
            outcomes.push(ItemDecisionOutcome {
                item_id: decision.item_id.clone(),
                decision: decision.decision,
                effective: effective.label().to_string(),
            });
            if decision.decision == DecisionKind::Approve && effective == EffectiveDecision::Approve
            {
                if let Some(item) = items.iter().find(|i| i.item_id == decision.item_id) {
                    if !agent_approval_sufficient(&state.trust_rules, params.pairing_id, item, &job)
                    {
                        push_pending_if_needed(state, &job, item, params.now_unix_secs)?;
                    }
                }
            }
            JobStore::record_event(
                state,
                params.now_unix_secs,
                "decision_submitted",
                params.job_id,
                params.pairing_id,
                Some(&decision.item_id),
                Some(effective.label().to_string()),
            );
        }
        let new_version = bump_version_in_state(state, &job);
        state.decision_submissions.push(DecisionSubmissionRecord {
            job_id: params.job_id.to_string(),
            pairing_id: params.pairing_id.to_string(),
            idempotency_key: params.idempotency_key.to_string(),
            plan_version: params.expected_plan_version,
            decisions: params.decisions.clone(),
            outcomes: outcomes.clone(),
            submitted_at_unix_secs: params.now_unix_secs,
        });
        Ok(DecisionSubmissionResult {
            job_id: params.job_id.to_string(),
            plan_version: new_version,
            idempotency_key: params.idempotency_key.to_string(),
            replayed: false,
            outcomes,
        })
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
            |state| {
                let result = self.claim_execution_locked(state, &params);
                let dirty = result.is_ok();
                (result, dirty)
            },
        )
    }

    fn claim_execution_locked(
        &self,
        state: &mut JobsState,
        params: &ClaimExecutionParams<'_>,
    ) -> Result<ExecutionClaim, JobError> {
        let Some(job) = find_owned(state, params.job_id, params.pairing_id).cloned() else {
            return Err(JobError::NotFound);
        };
        let owner = job.pairing_id.clone();
        if let Some(existing) = state.executions.iter().find(|record| {
            record.job_id == params.job_id
                && record.pairing_id == owner
                && record.idempotency_key == params.idempotency_key
        }) {
            if existing.plan_version != params.expected_plan_version {
                return Err(JobError::IdempotencyConflict);
            }
            return match existing.state {
                ExecutionState::Completed => Ok(ExecutionClaim::Replay {
                    plan_version: existing.plan_version,
                    results: existing.results.clone(),
                }),
                ExecutionState::InProgress => Err(JobError::ExecutionInProgress),
            };
        }
        if job.status != super::model::JobStatus::Completed {
            return Err(JobError::JobNotCompleted);
        }
        let current = current_version_in_state(state, &job);
        if params.expected_plan_version != current {
            return Err(JobError::StalePlan {
                current_version: current,
            });
        }
        if state.executions.iter().any(|record| {
            record.job_id == params.job_id && record.state == ExecutionState::InProgress
        }) {
            return Err(JobError::ExecutionInProgress);
        }
        state.executions.push(ExecutionRecord {
            job_id: params.job_id.to_string(),
            pairing_id: owner.clone(),
            idempotency_key: params.idempotency_key.to_string(),
            plan_version: params.expected_plan_version,
            state: ExecutionState::InProgress,
            results: Vec::new(),
            created_at_unix_secs: params.now_unix_secs,
        });
        Ok(ExecutionClaim::Claimed {
            plan_version: params.expected_plan_version,
            pairing_id: owner,
        })
    }

    /// Record the results of a claimed execution and bump the plan version.
    pub fn complete_execution(&self, params: CompleteExecutionParams) -> Result<(), JobError> {
        let CompleteExecutionParams {
            job_id,
            pairing_id,
            idempotency_key,
            results,
            now_unix_secs: now,
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let Some(record) = state.executions.iter_mut().find(|record| {
                    record.job_id == job_id
                        && record.pairing_id == pairing_id
                        && record.idempotency_key == idempotency_key
                        && record.state == ExecutionState::InProgress
                }) else {
                    return (Err(JobError::NotFound), false);
                };
                record.results = results.clone();
                record.state = ExecutionState::Completed;
                let Some(job) = find_owned(state, &job_id, None).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                bump_version_in_state(state, &job);
                for outcome in &results {
                    let label = match &outcome.reason {
                        Some(reason) => format!("{}:{reason}", outcome.status.label()),
                        None => outcome.status.label().to_string(),
                    };
                    JobStore::record_event(
                        state,
                        now,
                        "execution_item_outcome",
                        &job_id,
                        &pairing_id,
                        Some(&outcome.item_id),
                        Some(label),
                    );
                }
                JobStore::record_event(
                    state,
                    now,
                    "plan_executed",
                    &job_id,
                    &pairing_id,
                    None,
                    None,
                );
                (Ok(()), true)
            },
        )?;
        Ok(())
    }

    /// Drop an in-progress claim whose execution failed before recording
    /// results, so a later retry with a fresh key is not blocked forever.
    pub fn abandon_execution(
        &self,
        job_id: &str,
        pairing_id: &str,
        idempotency_key: &str,
    ) -> Result<(), JobError> {
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let before = state.executions.len();
                state.executions.retain(|record| {
                    !(record.job_id == job_id
                        && record.pairing_id == pairing_id
                        && record.idempotency_key == idempotency_key
                        && record.state == ExecutionState::InProgress)
                });
                (Ok(()), state.executions.len() != before)
            },
        )?;
        Ok(())
    }

    /// Snapshot everything execution evaluation needs for one plan.
    pub fn decision_context(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
    ) -> Result<DecisionContext, JobError> {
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
                };
                (Ok(context), false)
            },
        )?;
        Ok(result)
    }

    /// Ensure pending notifications exist for the listed items (execution
    /// path: policy may have tightened since submission).
    pub fn ensure_pending_notifications(
        &self,
        job_id: &str,
        item_ids: &[String],
        now: u64,
    ) -> Result<(), JobError> {
        let item_ids = item_ids.to_vec();
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let Some(job) = find_owned(state, job_id, None).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                let items = match self.load_all_items_from_state(state, job_id) {
                    Ok(items) => items,
                    Err(error) => return (Err(error), false),
                };
                for item_id in &item_ids {
                    if let Some(item) = items.iter().find(|i| &i.item_id == item_id) {
                        if push_pending_if_needed(state, &job, item, now).is_err() {
                            return (Err(JobError::InvalidInput), false);
                        }
                    }
                }
                (Ok(()), true)
            },
        )?;
        Ok(())
    }

    /// Every trust-policy rule (GUI surface; daemon filters by principal).
    pub fn trust_rules(&self) -> Result<Vec<TrustRule>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.trust_rules.clone()), false),
        )?;
        Ok(result)
    }

    /// Replace the whole user-only trust policy (GUI commands only — the
    /// MCP surface has no write operation for this setting).
    pub fn replace_trust_rules(
        &self,
        rules: Vec<TrustRule>,
        now: u64,
    ) -> Result<Vec<TrustRule>, JobError> {
        for rule in &rules {
            validate_trust_rule(rule)?;
        }
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                state.trust_rules = rules.clone();
                JobStore::record_event(state, now, "trust_policy_updated", "", "", None, None);
                (Ok(rules), true)
            },
        )?;
        Ok(result)
    }

    /// Every pending notification (GUI notification center), oldest first.
    pub fn list_pending_notifications(&self) -> Result<Vec<StoredPendingNotification>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.pending_notifications.clone()), false),
        )?;
        Ok(result)
    }

    /// Resolve one pending notification locally. Approving records a
    /// local-user approval; rejecting records a local hold that wins over
    /// any agent approval. Already-resolved notifications return unchanged
    /// (idempotent). Pending items are never deleted by timeout.
    pub fn resolve_pending_notification(
        &self,
        notification_id: &str,
        approve: bool,
        now: u64,
    ) -> Result<StoredPendingNotification, JobError> {
        let notification_id = notification_id.to_string();
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let Some(index) = state
                    .pending_notifications
                    .iter()
                    .position(|pending| pending.notification_id == notification_id)
                else {
                    return (Err(JobError::NotFound), false);
                };
                if state.pending_notifications[index].status != PendingStatus::Pending {
                    return (Ok(state.pending_notifications[index].clone()), false);
                }
                let pending = &mut state.pending_notifications[index];
                pending.status = if approve {
                    PendingStatus::ApprovedLocally
                } else {
                    PendingStatus::RejectedLocally
                };
                let snapshot = pending.clone();
                let Some(job) = find_owned(state, &snapshot.job_id, None).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                state.item_decisions.push(StoredItemDecision {
                    job_id: snapshot.job_id.clone(),
                    item_id: snapshot.item_id.clone(),
                    pairing_id: LOCAL_USER_PAIRING_ID.to_string(),
                    source: DecisionSource::LocalUser,
                    decision: if approve {
                        DecisionKind::Approve
                    } else {
                        DecisionKind::Reject
                    },
                    idempotency_key: format!("local:{}", snapshot.notification_id),
                    submitted_at_unix_secs: now,
                });
                bump_version_in_state(state, &job);
                JobStore::record_event(
                    state,
                    now,
                    if approve {
                        "pending_approved_locally"
                    } else {
                        "pending_rejected_locally"
                    },
                    &snapshot.job_id,
                    LOCAL_USER_PAIRING_ID,
                    Some(&snapshot.item_id),
                    Some(if approve { "approve" } else { "reject" }.to_string()),
                );
                (Ok(snapshot), true)
            },
        )?;
        Ok(result)
    }
}

fn validate_trust_rule(rule: &TrustRule) -> Result<(), JobError> {
    let valid_risk = matches!(
        rule.risk.as_str(),
        "Safe" | "Caution" | "Unknown" | "Protected" | "*"
    );
    if rule.pairing_id.trim().is_empty()
        || rule.category.trim().is_empty()
        || rule.scope.trim().is_empty()
        || !valid_risk
    {
        return Err(JobError::InvalidInput);
    }
    Ok(())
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
    use super::{DecisionKind, ItemDecisionInput, TrustRule};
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

    fn item(id: &str, category: &str, risk: Risk, path: &str, root: &str) -> StoredReportItem {
        StoredReportItem {
            item_id: id.to_string(),
            category: category.to_string(),
            label: "Label".to_string(),
            risk,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: path.to_string(),
            target_root: root.to_string(),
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

    fn submit(
        store: &JobStore,
        job_id: &str,
        pairing_id: &str,
        version: u64,
        key: &str,
        decisions: Vec<ItemDecisionInput>,
    ) -> Result<super::DecisionSubmissionResult, DecisionError> {
        store.submit_decisions(SubmitDecisionsParams {
            job_id,
            pairing_id,
            principal_name: "Host",
            expected_plan_version: version,
            idempotency_key: key,
            decisions,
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

    #[test]
    fn submission_requires_current_version_and_replay_is_idempotent() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item("item-1", "user-temp", Risk::Safe, "a.tmp", "root")],
        );
        assert_eq!(store.plan_version(&job_id).expect("version"), 1);

        let first = submit(
            &store,
            &job_id,
            "pairing-1",
            1,
            "key-1",
            vec![approve("item-1")],
        )
        .expect("first submit");
        assert!(!first.replayed);
        assert_eq!(first.plan_version, 2);
        assert_eq!(first.outcomes.len(), 1);
        assert_eq!(first.outcomes[0].effective, "approve");

        // Replay with the same key returns the recorded result even though
        // the plan version has since moved on, and duplicates no effects.
        let replay = submit(
            &store,
            &job_id,
            "pairing-1",
            1,
            "key-1",
            vec![approve("item-1")],
        )
        .expect("replay");
        assert!(replay.replayed);
        assert_eq!(replay.plan_version, 2);
        assert_eq!(store.plan_version(&job_id).expect("version"), 2);

        // Same key, different payload: conflict, no silent overwrite.
        let conflict = submit(
            &store,
            &job_id,
            "pairing-1",
            2,
            "key-1",
            vec![ItemDecisionInput {
                item_id: "item-1".to_string(),
                decision: DecisionKind::Reject,
            }],
        );
        assert_eq!(conflict.err(), Some(DecisionError::IdempotencyConflict));

        // Old version with a fresh key: stale, actionable.
        let stale = submit(
            &store,
            &job_id,
            "pairing-1",
            1,
            "key-2",
            vec![approve("item-1")],
        );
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
            vec![item("item-1", "user-temp", Risk::Safe, "a.tmp", "root")],
        );
        let foreign = submit(
            &store,
            &job_id,
            "pairing-2",
            1,
            "k",
            vec![approve("item-1")],
        );
        assert_eq!(foreign.err(), Some(DecisionError::NotFound));

        let empty_key = submit(&store, &job_id, "pairing-1", 1, "", vec![approve("item-1")]);
        assert_eq!(empty_key.err(), Some(DecisionError::InvalidInput));

        let unknown = submit(&store, &job_id, "pairing-1", 1, "k", vec![approve("nope")]);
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
            vec![item(
                "item-1",
                "gradle-cache",
                Risk::Caution,
                "a.tmp",
                "root",
            )],
        );
        submit(
            &store,
            &job_id,
            "pairing-1",
            1,
            "k1",
            vec![approve("item-1")],
        )
        .expect("submit caution approve");

        let pending = store.list_pending_notifications().expect("pending list");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].item_id, "item-1");
        assert_eq!(pending[0].status.label(), "pending");

        let resolved = store
            .resolve_pending_notification(&pending[0].notification_id.clone(), true, 3000)
            .expect("local approve");
        assert_eq!(resolved.status.label(), "approved_locally");
        // Idempotent: resolving again returns the same record, no bump done twice.
        let version = store.plan_version(&job_id).expect("version");
        let again = store
            .resolve_pending_notification(&pending[0].notification_id.clone(), true, 3001)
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
                vec![item(
                    "item-1",
                    "gradle-cache",
                    Risk::Caution,
                    "a.tmp",
                    "root",
                )],
            );
            // No rule yet: default deny -> pending on approval.
            submit(
                &store,
                &job_id,
                "pairing-1",
                1,
                "k1",
                vec![approve("item-1")],
            )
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
        assert_eq!(rules.len(), 1);
        assert!(rules[0].agent_approval_sufficient);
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
        assert_eq!(
            effective_decision(&[approve.clone(), reject]).label(),
            "reject"
        );
        assert_eq!(
            effective_decision(&[approve.clone(), defer.clone()]).label(),
            "defer"
        );
        assert_eq!(effective_decision(&[approve]).label(), "approve");
        assert_eq!(effective_decision(&[defer, local]).label(), "approve_local");
        assert_eq!(effective_decision(&[]).label(), "none");
    }

    #[test]
    fn trust_matching_specific_deny_beats_wildcard_allow() {
        let job = crate::jobs::StoredJob {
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
            config_fingerprint: "fp".to_string(),
            failure_reason: None,
            categories: Vec::new(),
            total_item_count: 1,
            total_skipped_count: 0,
            total_size_bytes: 0,
        };
        let caution = item("i", "gradle-cache", Risk::Caution, "a", "root");
        let wildcard_allow = TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: "*".to_string(),
            risk: "*".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        };
        assert!(agent_approval_sufficient(
            std::slice::from_ref(&wildcard_allow),
            "pairing-1",
            &caution,
            &job
        ));
        let exact_deny = TrustRule {
            category: "gradle-cache".to_string(),
            risk: "Caution".to_string(),
            scope: "full".to_string(),
            agent_approval_sufficient: false,
            ..wildcard_allow.clone()
        };
        assert!(!agent_approval_sufficient(
            &[wildcard_allow, exact_deny],
            "pairing-1",
            &caution,
            &job
        ));
        // Foreign principal never matches.
        assert!(!agent_approval_sufficient(
            &[TrustRule {
                pairing_id: "pairing-2".to_string(),
                category: "*".to_string(),
                risk: "*".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            "pairing-1",
            &caution,
            &job
        ));
    }
}
