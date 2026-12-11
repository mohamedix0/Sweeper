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

use super::audit::{record_event, AuditEventInput};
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

/// Whether two rules share one (pairing, category, risk, scope) key.
fn same_trust_key(left: &TrustRule, right: &TrustRule) -> bool {
    left.pairing_id == right.pairing_id
        && left.category == right.category
        && left.risk == right.risk
        && left.scope == right.scope
}

/// Collapse duplicate-key rules with logical AND: a deny anywhere among
/// duplicates governs, so GUI row duplication can never turn a deny into
/// an allow by ordering. Allow-only duplicates still allow.
pub(crate) fn dedupe_trust_rules(rules: Vec<TrustRule>) -> Vec<TrustRule> {
    let mut deduped: Vec<TrustRule> = Vec::with_capacity(rules.len());
    for rule in rules {
        if let Some(existing) = deduped
            .iter_mut()
            .find(|existing| same_trust_key(existing, &rule))
        {
            existing.agent_approval_sufficient &= rule.agent_approval_sufficient;
        } else {
            deduped.push(rule);
        }
    }
    deduped
}

/// Parameters for one trust-policy sufficiency check: the owner's
/// rules, the approving principal, and the item/job under evaluation.
#[derive(Debug, Clone, Copy)]
pub struct TrustApprovalQuery<'a> {
    /// The user-only trust-policy rules.
    pub rules: &'a [TrustRule],
    /// Principal (pairing id) whose approval is being judged.
    pub pairing_id: &'a str,
    /// The item under evaluation.
    pub item: &'a StoredReportItem,
    /// The job (plan) the item belongs to.
    pub job: &'a StoredJob,
    /// Whether the current settings allow deleting `Unknown` items
    /// (mirrors the GUI preview gate; `Protected` is never sufficient).
    pub allow_delete_unknown: bool,
}

/// The per-rule matching inputs of a [`TrustApprovalQuery`] (everything
/// except the rule list itself).
#[derive(Debug, Clone, Copy)]
struct TrustMatchInput<'a> {
    pairing_id: &'a str,
    item: &'a StoredReportItem,
    job: &'a StoredJob,
}

/// Specificity of one rule dimension against one item field: a wildcard
/// rule value scores `0`, an exact match scores `specificity`, anything
/// else does not match.
fn match_score(rule_value: &str, field: &str, specificity: u32) -> Option<u32> {
    if rule_value == "*" {
        Some(0)
    } else if rule_value == field {
        Some(specificity)
    } else {
        None
    }
}

/// Scope specificity of one rule against one job: wildcard `0`, a scope
/// naming the job profile or one of its scope labels `1`, anything else
/// no match.
fn scope_match_score(rule: &TrustRule, job: &StoredJob) -> Option<u32> {
    if rule.scope == "*" {
        Some(0)
    } else if rule.scope == job.profile || job.scope_labels.iter().any(|s| s == &rule.scope) {
        Some(1)
    } else {
        None
    }
}

/// Specificity score of `rule` against the matching inputs, or `None`
/// when the rule does not apply (foreign principal or any dimension
/// mismatch).
fn trust_rule_matches(rule: &TrustRule, input: TrustMatchInput<'_>) -> Option<u32> {
    if rule.pairing_id != input.pairing_id {
        return None;
    }
    Some(
        match_score(&rule.category, &input.item.category, 2)?
            + match_score(&rule.risk, risk_label(input.item.risk), 2)?
            + scope_match_score(rule, input.job)?,
    )
}

/// The most specific matching trust verdict so far: a strictly more
/// specific rule replaces it, an equally specific rule ties into it
/// (allow and deny both set), a less specific rule is ignored.
#[derive(Debug, Default)]
struct BestTrustMatch {
    score: Option<u32>,
    allows: bool,
    denies: bool,
}

impl BestTrustMatch {
    fn consider(&mut self, score: u32, sufficient: bool) {
        match self.score {
            None => self.replace(score, sufficient),
            Some(current) if score > current => self.replace(score, sufficient),
            Some(current) if score == current => {
                self.allows |= sufficient;
                self.denies |= !sufficient;
            }
            Some(_) => {}
        }
    }

    fn replace(&mut self, score: u32, sufficient: bool) {
        self.score = Some(score);
        self.allows = sufficient;
        self.denies = !sufficient;
    }

    /// Whether the folded verdict approves: some rule matched, no
    /// equally-best deny tied, and the best verdict allows.
    fn allows_approval(&self) -> bool {
        if self.score.is_none() || self.denies {
            return false;
        }
        self.allows
    }
}

/// Whether the trust policy deems this principal's approval sufficient for
/// this item of this job. Default deny: no matching allow rule means the
/// item is sensitive and waits for local confirmation. `Protected` is
/// never agent-sufficient; `Unknown` is sufficient only when the current
/// settings allow deleting unknown items (the GUI preview gate). Among
/// matching rules the most specific wins; a tie resolves to deny.
pub fn agent_approval_sufficient(query: TrustApprovalQuery<'_>) -> bool {
    if query.item.risk == Risk::Protected {
        return false;
    }
    if query.item.risk == Risk::Unknown && !query.allow_delete_unknown {
        return false;
    }
    let input = TrustMatchInput {
        pairing_id: query.pairing_id,
        item: query.item,
        job: query.job,
    };
    let mut best = BestTrustMatch::default();
    for rule in query.rules {
        let Some(score) = trust_rule_matches(rule, input) else {
            continue;
        };
        best.consider(score, rule.agent_approval_sufficient);
    }
    best.allows_approval()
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
        /// Owning pairing of the recorded execution.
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
}

/// Which job a decision-context snapshot is taken for, and its owner.
#[derive(Debug, Clone, Copy)]
pub struct DecisionContextQuery<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Ownership restriction (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
}

/// Parameters for ensuring pending notifications for listed items.
#[derive(Debug, Clone, Copy)]
pub struct EnsurePendingParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Item handles awaiting confirmation.
    pub item_ids: &'a [String],
    /// Operation time (unix seconds).
    pub now_unix_secs: u64,
}

/// Parameters for resolving one pending notification locally.
#[derive(Debug, Clone, Copy)]
pub struct ResolvePendingParams<'a> {
    /// Notification handle (GUI resolution addresses this, never a path).
    pub notification_id: &'a str,
    /// Whether the local user approved the item.
    pub approve: bool,
    /// Resolution time (unix seconds).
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
    /// Pending notifications for the plan (all statuses). An item with an
    /// unresolved `Pending` notification stays pending at execution even
    /// if a later trust rule would allow it: pending is sticky until an
    /// explicit local resolution.
    pub pending_notifications: Vec<StoredPendingNotification>,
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

/// Completion bookkeeping shared by `complete_execution` and preserved
/// replay finalization: bump the plan version and audit every item
/// outcome plus `plan_executed`, exactly once per completed execution.
fn apply_completion_bookkeeping(
    state: &mut JobsState,
    job: &StoredJob,
    pairing_id: &str,
    results: &[ItemExecutionResult],
    now: u64,
) {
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

/// Locked body of [`JobStore::finalize_preserved_execution`]: an
/// `Abandoned` record with preserved outcomes transitions to `Completed`
/// with full bookkeeping; a `Completed` record is a no-op success.
fn finalize_preserved_locked(
    state: &mut JobsState,
    job_id: &str,
    pairing_id: &str,
    idempotency_key: &str,
    now: u64,
) -> (Result<(), JobError>, bool) {
    let Some(existing) = state
        .executions
        .iter()
        .find(|record| execution_record_matches_claim(record, job_id, pairing_id, idempotency_key))
    else {
        return (Err(JobError::NotFound), false);
    };
    if existing.state == ExecutionState::Completed {
        return (Ok(()), false);
    }
    if existing.state != ExecutionState::Abandoned || existing.results.is_empty() {
        return (Err(JobError::NotFound), false);
    }
    let Some(job) = find_owned(state, job_id, None).cloned() else {
        return (Err(JobError::NotFound), false);
    };
    let preserved = existing.results.clone();
    if let Some(record) = state
        .executions
        .iter_mut()
        .find(|record| execution_record_matches_claim(record, job_id, pairing_id, idempotency_key))
    {
        record.state = ExecutionState::Completed;
    }
    apply_completion_bookkeeping(state, &job, pairing_id, &preserved, now);
    (Ok(()), true)
}

/// Job + item identity for per-item decision lookups.
#[derive(Debug, Clone, Copy)]
struct ItemKey<'a> {
    job_id: &'a str,
    item_id: &'a str,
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

fn has_local_approval(state: &JobsState, key: ItemKey<'_>) -> bool {
    state.item_decisions.iter().any(|record| {
        record.job_id == key.job_id
            && record.item_id == key.item_id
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
    let already_approved = has_local_approval(
        state,
        ItemKey {
            job_id: &job.job_id,
            item_id: &item.item_id,
        },
    );
    if item.risk == Risk::Protected || already_approved {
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

/// Replay check for a decision submission, BEFORE any staleness check:
/// a recorded submission with the same key returns its recorded result;
/// the same key with a different payload conflicts.
fn replayed_submission(
    state: &JobsState,
    params: &SubmitDecisionsParams<'_>,
    job: &StoredJob,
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
    let _ = job;
    Ok(Some(DecisionSubmissionResult {
        job_id: params.job_id.to_string(),
        plan_version: recorded_version,
        idempotency_key: params.idempotency_key.to_string(),
        replayed: true,
        outcomes: existing.outcomes.clone(),
    }))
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

/// The approval context of one submitted decision for pending checks:
/// the decided item's effective decision plus the plan context the
/// trust judgment needs.
struct PendingApprovalCheck<'a> {
    job: &'a StoredJob,
    items: &'a [StoredReportItem],
    decision: &'a ItemDecisionInput,
    effective: EffectiveDecision,
}

/// When one submitted decision is an agent approval whose effective
/// decision is a plain approval and the trust policy does not deem it
/// sufficient, ensure its pending notification exists.
fn push_pending_for_insufficient_approval(
    state: &mut JobsState,
    params: &SubmitDecisionsParams<'_>,
    check: PendingApprovalCheck<'_>,
) -> Result<(), JobError> {
    if check.decision.decision != DecisionKind::Approve {
        return Ok(());
    }
    if check.effective != EffectiveDecision::Approve {
        return Ok(());
    }
    let Some(item) = check
        .items
        .iter()
        .find(|item| item.item_id == check.decision.item_id)
    else {
        return Ok(());
    };
    // Submission-time pending creation samples no settings; fail closed
    // for Unknown here (execution re-checks the raw setting). An approval
    // that later proves sufficient at execution never needed the pending
    // notification to be correct, only to exist when insufficient.
    let sufficient = agent_approval_sufficient(TrustApprovalQuery {
        rules: &state.trust_rules,
        pairing_id: params.pairing_id,
        item,
        job: check.job,
        allow_delete_unknown: false,
    });
    if !sufficient {
        push_pending_if_needed(state, check.job, item, params.now_unix_secs)?;
    }
    Ok(())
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

/// Creation-time token of this process (`0` when unreadable: the legacy
/// no-token sentinel, for which the sweep keeps its pre-instance
/// dead-pid/alive-pid crash-recovery semantics).
fn current_owner_creation_token() -> u64 {
    sweeper_core::elevation::current_process_creation_token().unwrap_or(0)
}

/// Whether a record is the execution claim for one job/owner/key (the
/// replay/claim identity shared by every claim lookup).
fn execution_record_matches_claim(
    record: &ExecutionRecord,
    job_id: &str,
    pairing_id: &str,
    idempotency_key: &str,
) -> bool {
    (
        record.job_id.as_str(),
        record.pairing_id.as_str(),
        record.idempotency_key.as_str(),
    ) == (job_id, pairing_id, idempotency_key)
}

/// The recorded execution for one job/owner/key, when one exists.
fn find_execution_record<'a>(
    state: &'a JobsState,
    params: &ClaimExecutionParams<'_>,
    owner: &str,
) -> Option<&'a ExecutionRecord> {
    state.executions.iter().find(|record| {
        execution_record_matches_claim(record, params.job_id, owner, params.idempotency_key)
    })
}

/// A previously recorded COMPLETED execution for this key replays (key +
/// job is the replay identity, regardless of the presented plan version);
/// an in-progress one fails closed. An abandoned record is not a prior
/// claim result: the claim path reactivates it after the usual checks.
fn prior_execution_claim(
    state: &JobsState,
    params: &ClaimExecutionParams<'_>,
    owner: &str,
) -> Option<Result<ExecutionClaim, JobError>> {
    let existing = find_execution_record(state, params, owner)?;
    Some(match existing.state {
        ExecutionState::Completed => Ok(ExecutionClaim::Replay {
            plan_version: existing.plan_version,
            results: existing.results.clone(),
            pairing_id: owner.to_string(),
            finalized: true,
        }),
        ExecutionState::InProgress => Err(JobError::ExecutionInProgress),
        // An abandoned record that already durably recorded its outcomes
        // (removal ran, then completion failed) replays them: the retry
        // must never re-run removal or report the deleted file missing.
        // It is NOT finalized: the caller completes the bookkeeping
        // (version bump + audit) before returning success.
        ExecutionState::Abandoned if !existing.results.is_empty() => Ok(ExecutionClaim::Replay {
            plan_version: existing.plan_version,
            results: existing.results.clone(),
            pairing_id: owner.to_string(),
            finalized: false,
        }),
        ExecutionState::Abandoned => return None,
    })
}

/// Whether any execution of this job is currently claimed in progress.
fn execution_in_progress(state: &JobsState, job_id: &str) -> bool {
    state
        .executions
        .iter()
        .any(|record| record.job_id == job_id && record.state == ExecutionState::InProgress)
}

/// Whether ANY execution in the store is currently claimed in progress.
/// While one is, decision/trust/pending mutations are blocked so the
/// claims snapshot can never be invalidated mid-run underneath it
/// (execution additionally re-checks its context before invoking the
/// remover, as defense in depth for writers that slip past this gate).
fn any_execution_in_progress(state: &JobsState) -> bool {
    state
        .executions
        .iter()
        .any(|record| record.state == ExecutionState::InProgress)
}

fn ensure_no_execution_in_progress(state: &JobsState) -> Result<(), JobError> {
    if any_execution_in_progress(state) {
        return Err(JobError::ExecutionInProgress);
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
        if let Some(replayed) = replayed_submission(state, params, &job)? {
            return Ok(replayed);
        }
        // Mid-run mutation block: a fresh submission must not land while
        // an execution is in flight (replays above mutate nothing).
        ensure_no_execution_in_progress(state)?;
        require_completed_current_version(state, &job, params.expected_plan_version)?;
        let items = self.load_all_items_from_state(state, params.job_id)?;
        let outcomes = apply_submission(state, params, &job, &items)?;
        let new_version = bump_version_in_state(state, &job);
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
        if let Some(prior) = prior_execution_claim(state, params, &owner) {
            return prior;
        }
        require_completed_current_version(state, &job, params.expected_plan_version)?;
        if execution_in_progress(state, params.job_id) {
            return Err(JobError::ExecutionInProgress);
        }
        // An abandoned record for this key reactivates in place (same-key
        // retry after recovery); its recorded version is refreshed to the
        // version actually being claimed.
        let owner_kind = if params.pairing_id.is_none() {
            "gui".to_string()
        } else {
            "daemon".to_string()
        };
        if let Some(record) = state.executions.iter_mut().find(|record| {
            execution_record_matches_claim(record, params.job_id, &owner, params.idempotency_key)
                && record.state == ExecutionState::Abandoned
        }) {
            record.state = ExecutionState::InProgress;
            record.plan_version = params.expected_plan_version;
            record.results.clear();
            record.created_at_unix_secs = params.now_unix_secs;
            record.owner_pid = std::process::id();
            record.owner_creation_token = current_owner_creation_token();
            record.owner_kind = owner_kind;
            return Ok(ExecutionClaim::Claimed {
                plan_version: params.expected_plan_version,
                pairing_id: owner,
            });
        }
        state.executions.push(ExecutionRecord {
            job_id: params.job_id.to_string(),
            pairing_id: owner.clone(),
            idempotency_key: params.idempotency_key.to_string(),
            plan_version: params.expected_plan_version,
            state: ExecutionState::InProgress,
            results: Vec::new(),
            created_at_unix_secs: params.now_unix_secs,
            owner_pid: std::process::id(),
            owner_creation_token: current_owner_creation_token(),
            owner_kind,
        });
        Ok(ExecutionClaim::Claimed {
            plan_version: params.expected_plan_version,
            pairing_id: owner,
        })
    }

    /// Durably record a claimed execution's outcomes on its (still
    /// `InProgress`) record, before any completion transition. A later
    /// abandon preserves them and a same-key claim replays them, so a
    /// removal that already happened is never lost or re-run.
    pub fn record_execution_outcomes(
        &self,
        params: RecordExecutionOutcomesParams,
    ) -> Result<(), JobError> {
        let RecordExecutionOutcomesParams {
            job_id,
            pairing_id,
            idempotency_key,
            results,
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let Some(record) = state.executions.iter_mut().find(|record| {
                    execution_record_matches_claim(record, &job_id, &pairing_id, &idempotency_key)
                        && record.state == ExecutionState::InProgress
                }) else {
                    return (Err(JobError::NotFound), false);
                };
                record.results = results;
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
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let Some(record) = state.executions.iter_mut().find(|record| {
                    execution_record_matches_claim(record, &job_id, &pairing_id, &idempotency_key)
                        && record.state == ExecutionState::InProgress
                }) else {
                    return (Err(JobError::NotFound), false);
                };
                record.results = results.clone();
                record.state = ExecutionState::Completed;
                let Some(job) = find_owned(state, &job_id, None).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                apply_completion_bookkeeping(state, &job, &pairing_id, &results, now);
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
            ..
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| finalize_preserved_locked(state, &job_id, &pairing_id, &idempotency_key, now),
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
        } = params;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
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

    /// Ensure pending notifications exist for the listed items (execution
    /// path: policy may have tightened since submission).
    pub fn ensure_pending_notifications(
        &self,
        params: EnsurePendingParams<'_>,
    ) -> Result<(), JobError> {
        let EnsurePendingParams {
            job_id,
            item_ids,
            now_unix_secs: now,
        } = params;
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
        // Storage-level deny-wins collapse (see `dedupe_trust_rules`): the
        // GUI path dedupes too, but no caller can store a later allow over
        // an earlier deny for the same key.
        let rules = dedupe_trust_rules(rules);
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                // Mid-run mutation block: the trust policy must not change
                // underneath a claimed execution.
                if let Err(error) = ensure_no_execution_in_progress(state) {
                    return (Err(error), false);
                }
                state.trust_rules = rules.clone();
                record_event(
                    state,
                    AuditEventInput {
                        now,
                        event: "trust_policy_updated",
                        job_id: "",
                        pairing_id: "",
                        item_id: None,
                        outcome: None,
                    },
                );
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
    /// for the SAME decision (idempotent); the opposite decision conflicts.
    /// Pending items are never deleted by timeout.
    pub fn resolve_pending_notification(
        &self,
        params: ResolvePendingParams<'_>,
    ) -> Result<StoredPendingNotification, JobError> {
        let notification_id = params.notification_id.to_string();
        let mut params = params;
        params.notification_id = &notification_id;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| resolve_pending_locked(state, &params),
        )
    }
}

/// The already-resolved outcome for a repeat resolution: `Ok(Some(_))` for
/// the same decision (unchanged), a conflict for the opposite decision,
/// `Ok(None)` when the notification is still pending.
fn already_resolved_outcome(
    pending: &StoredPendingNotification,
    approve: bool,
) -> Result<Option<StoredPendingNotification>, JobError> {
    if pending.status == PendingStatus::Pending {
        return Ok(None);
    }
    let same = matches!(
        (pending.status, approve),
        (PendingStatus::ApprovedLocally, true) | (PendingStatus::RejectedLocally, false)
    );
    if same {
        Ok(Some(pending.clone()))
    } else {
        Err(JobError::IdempotencyConflict)
    }
}

/// Apply a fresh local resolution to a still-pending notification: flip
/// its status, record the local decision, bump the plan version, audit.
fn apply_pending_resolution(
    state: &mut JobsState,
    index: usize,
    approve: bool,
    now: u64,
) -> Result<StoredPendingNotification, JobError> {
    let mut snapshot = state.pending_notifications[index].clone();
    let Some(job) = find_owned(state, &snapshot.job_id, None).cloned() else {
        return Err(JobError::NotFound);
    };
    snapshot.status = if approve {
        PendingStatus::ApprovedLocally
    } else {
        PendingStatus::RejectedLocally
    };
    state.pending_notifications[index].status = snapshot.status;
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
    record_event(
        state,
        AuditEventInput {
            now,
            event: if approve {
                "pending_approved_locally"
            } else {
                "pending_rejected_locally"
            },
            job_id: &snapshot.job_id,
            pairing_id: LOCAL_USER_PAIRING_ID,
            item_id: Some(&snapshot.item_id),
            outcome: Some(if approve { "approve" } else { "reject" }),
        },
    );
    Ok(snapshot)
}

/// Locked body of [`JobStore::resolve_pending_notification`]: repeat
/// resolutions short-circuit (same decision unchanged, opposite decision
/// a conflict); a fresh resolution is blocked while any execution is in
/// progress (mid-run mutation block — repeats mutate nothing).
fn resolve_pending_locked(
    state: &mut JobsState,
    params: &ResolvePendingParams<'_>,
) -> (Result<StoredPendingNotification, JobError>, bool) {
    let Some(index) = state
        .pending_notifications
        .iter()
        .position(|pending| pending.notification_id == params.notification_id)
    else {
        return (Err(JobError::NotFound), false);
    };
    match already_resolved_outcome(&state.pending_notifications[index], params.approve) {
        Ok(Some(resolved)) => return (Ok(resolved), false),
        Ok(None) => {}
        Err(error) => return (Err(error), false),
    }
    if let Err(error) = ensure_no_execution_in_progress(state) {
        return (Err(error), false);
    }
    let applied = apply_pending_resolution(state, index, params.approve, params.now_unix_secs);
    let dirty = applied.is_ok();
    (applied, dirty)
}

/// Whether a trust rule's pairing, category, and scope fields are all
/// non-blank.
fn trust_rule_fields_present(rule: &TrustRule) -> bool {
    [
        rule.pairing_id.as_str(),
        rule.category.as_str(),
        rule.scope.as_str(),
    ]
    .iter()
    .all(|field| !field.trim().is_empty())
}

/// Whether a trust rule's risk label is a known risk or the wildcard.
fn trust_risk_label_valid(risk: &str) -> bool {
    matches!(risk, "Safe" | "Caution" | "Unknown" | "Protected" | "*")
}

fn validate_trust_rule(rule: &TrustRule) -> Result<(), JobError> {
    if !trust_rule_fields_present(rule) || !trust_risk_label_valid(&rule.risk) {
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
            Some(DecisionError::ExecutionInProgress),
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
            Some(DecisionError::ExecutionInProgress),
            "trust replace during execution must be blocked"
        );

        let resolve_err = store.resolve_pending_notification(ResolvePendingParams {
            notification_id: &nid,
            approve: true,
            now_unix_secs: 2600,
        });
        assert_eq!(
            resolve_err.err(),
            Some(DecisionError::ExecutionInProgress),
            "resolve during execution must be blocked"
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
}
