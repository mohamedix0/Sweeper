//! Safe plan execution (#194): policy-checked, revalidated removal through
//! the existing handle-based remover.
//!
//! The caller (daemon service or GUI command) has already authenticated and
//! authorized the principal; this module owns the execution claim
//! (idempotency + single-writer), trust-policy evaluation, validated-item
//! construction from the scan-time record, and the per-item outcome
//! recording. Removal itself always goes through
//! `sweeper_core::remover`, whose moment-of-deletion revalidation (handle
//! identity, Protected Paths, Link Points, cloud placeholders, Minimum
//! Age, target-root containment) stays authoritative — agent approval is
//! input to policy here, never a bypass of the remover.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use sweeper_core::knowledge::{TargetDefinition, Tier};
use sweeper_core::policy;
use sweeper_core::remover::{
    AllowlistedScanInput, CleanOptions, CleanReport, Tier3ProjectDirectoryInput, ValidatedItem,
};
use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

use super::decisions::{
    agent_approval_sufficient, effective_decision, AbandonExecutionParams, ClaimExecutionParams,
    CompleteExecutionParams, DecisionContext, DecisionContextQuery, EffectiveDecision,
    EnsurePendingParams, ExecutionClaim, ItemExecutionResult, ItemOutcomeStatus,
    MarkRemovalStartedParams, RecordExecutionOutcomesParams, TrustApprovalQuery,
};
use super::model::{
    is_worktree_category, ClaimOwnerKind, JobError, StoredReportItem, GIT_WORKTREE_CATEGORY,
};
use super::store::JobStore;
use super::worktree_run::{check_worktree_classification, WorktreeAdminCleanup};

/// Injected removal seam: production runs the handle-based remover; tests
/// inject a fake returning canned per-item outcomes without touching disk.
pub type CleanRunner =
    Arc<dyn Fn(Vec<ValidatedItem>, CleanOptions) -> Result<CleanReport, String> + Send + Sync>;

/// Test seam invoked immediately before the pre-run context re-check (and
/// the remover invocation). Production callers pass `None`.
pub type BeforeRunHook = Arc<dyn Fn() + Send + Sync>;

/// The production clean runner: the existing `sweeper_core::remover`
/// entry point, unchanged. The journal base dir rides in `CleanOptions`.
pub fn production_clean_runner() -> CleanRunner {
    Arc::new(|items, opts| {
        sweeper_core::remover::execute_clean(items, opts).map_err(|error| error.to_string())
    })
}

/// Production runner with an explicit journal base directory (tests point
/// it at a tempdir so no real log directory is ever written).
pub fn production_clean_runner_with_journal(base_dir: Option<PathBuf>) -> CleanRunner {
    Arc::new(move |items, mut opts| {
        opts.journal_base_dir = base_dir.clone();
        sweeper_core::remover::execute_clean(items, opts).map_err(|error| error.to_string())
    })
}

/// Parameters for one plan execution.
#[derive(Clone)]
pub struct ExecutePlanParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Ownership restriction (`None` is the local GUI user, who may execute
    /// any plan but still obeys the owner's trust policy for agent items).
    pub pairing_id: Option<&'a str>,
    /// Plan version the caller observed.
    pub expected_plan_version: u64,
    /// Client idempotency key (required, non-empty).
    pub idempotency_key: &'a str,
    /// Execution time (unix seconds).
    pub now_unix_secs: u64,
    /// Caller's absolute lock deadline, when carried.
    pub lock_deadline: Option<std::time::Instant>,
    /// RAW user settings sampled at execution time (Minimum Age and tier
    /// toggles are re-read here, never trusted from scan time). Profile
    /// forcing is a SCAN contract only and must never be applied here:
    /// a tier the user disabled must stay disabled at execution even on
    /// a `full` plan.
    pub settings: SweeperSettings,
    /// Whether the settings loader reported a read failure or an
    /// invalid-field fallback for `settings` (any sanitization warning).
    /// Fresh execution fails closed with `SettingsUnavailable` BEFORE
    /// the remover runs — defaults must never silently govern tier,
    /// Minimum Age, or Custom Path membership. Recorded-result replay
    /// is exempt (it re-runs no removal and reads no fresh policy).
    pub settings_read_failed: bool,
    /// Removal seam.
    pub runner: &'a CleanRunner,
    /// Journal base directory override (production: `None` = default).
    pub journal_base_dir: Option<PathBuf>,
    /// Test seam run immediately before the pre-run re-check.
    pub before_run_hook: Option<BeforeRunHook>,
}

/// Recorded result of one plan execution (or its replay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanExecution {
    /// Job (plan) executed.
    pub job_id: String,
    /// Plan version the execution claimed.
    pub plan_version: u64,
    /// Idempotency key used.
    pub idempotency_key: String,
    /// Whether this is a recorded replay (no removal re-ran).
    pub replayed: bool,
    /// Per-item outcomes covering every plan item, in plan order.
    pub results: Vec<ItemExecutionResult>,
}

fn skipped(item_id: &str, reason: &str) -> ItemExecutionResult {
    ItemExecutionResult {
        item_id: item_id.to_string(),
        status: ItemOutcomeStatus::Skipped,
        reason: Some(reason.to_string()),
    }
}

/// Execute one approved plan end-to-end: claim (idempotency/stale/single-
/// writer), evaluate decisions + trust policy, build validated items,
/// run the handle-based remover, record per-item results. A stale plan
/// errors before any removal and deletes nothing.
pub fn execute_plan(
    store: &JobStore,
    params: ExecutePlanParams<'_>,
) -> Result<PlanExecution, JobError> {
    // Round-10 #12: the GUI execute path first sweeps dead-owner claims
    // (claim-only; no scan interruption), so reopening the GUI recovers
    // a dead GUI claim without restarting the daemon. A failed sweep
    // never fabricates recovery — the claim below still fails closed.
    if params.pairing_id.is_none() {
        let _ = store.reclaim_dead_owner_claims();
    }
    let claim = store.claim_execution(ClaimExecutionParams {
        job_id: params.job_id,
        pairing_id: params.pairing_id,
        expected_plan_version: params.expected_plan_version,
        idempotency_key: params.idempotency_key,
        now_unix_secs: params.now_unix_secs,
        lock_deadline: params.lock_deadline,
        settings_read_failed: params.settings_read_failed,
    })?;
    match claim {
        ExecutionClaim::Replay {
            plan_version,
            results,
            pairing_id,
            finalized,
        } => replay_execution(
            store,
            &params,
            ReplayExecutionRequest {
                plan_version,
                pairing_id: &pairing_id,
                finalized,
                results,
            },
        ),
        ExecutionClaim::Claimed { pairing_id, .. } => execute_claimed(store, &params, &pairing_id),
    }
}

/// Recorded-replay inputs from the execution claim (everything replay
/// needs besides the store and the caller's execution params).
struct ReplayExecutionRequest<'a> {
    /// Plan version the recorded execution claimed.
    plan_version: u64,
    /// Caller identity recorded on the claim (its settlement key).
    pairing_id: &'a str,
    /// Whether the preserved outcomes were already finalized.
    finalized: bool,
    /// Recorded per-item outcomes to return (and finalize, if needed).
    results: Vec<ItemExecutionResult>,
}

/// Replay phase of [`execute_plan`]: a preserved
/// (abandoned-with-outcomes) replay must complete its bookkeeping BEFORE
/// success is returned, so the plan version and audit trail reflect the
/// returned results. A failed finalize errors instead of presenting
/// success; the outcomes stay preserved for the next retry.
fn replay_execution(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    request: ReplayExecutionRequest<'_>,
) -> Result<PlanExecution, JobError> {
    if !request.finalized {
        finalize_preserved_bounded(store, params, request.pairing_id, request.results.clone())?;
    }
    // #195 round 2: recorded results replay through the CALLER's item
    // scope — a restricted co-owner receives only its in-scope items'
    // outcomes (finalization above still records the full results).
    let results = caller_scoped_results(store, params, request.results)?;
    Ok(PlanExecution {
        job_id: params.job_id.to_string(),
        plan_version: request.plan_version,
        idempotency_key: params.idempotency_key.trim().to_string(),
        replayed: true,
        results,
    })
}

/// Filter recorded execution results to the calling principal's item
/// scope (#195 round 2). The decision context already applies the
/// caller's scope to its items, so retained results are exactly those
/// whose item id survives in that context. The GUI (`pairing_id:
/// None`) receives the full recorded results.
///
/// Round 3: an unrestricted caller (visibility proven from metadata
/// alone) receives the recorded results directly — the report is
/// loaded only when filtering is actually necessary, so an unreadable
/// items file can never fail an already-recorded replay.
fn caller_scoped_results(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    results: Vec<ItemExecutionResult>,
) -> Result<Vec<ItemExecutionResult>, JobError> {
    let Some(pairing_id) = params.pairing_id else {
        return Ok(results);
    };
    // Round 4: both replay reads wait on the ORIGINAL request
    // deadline — replay filtering never starts a fresh lock budget.
    if !store.replay_needs_item_filter(params.job_id, pairing_id, params.lock_deadline)? {
        return Ok(results);
    }
    let context = store.decision_context(DecisionContextQuery {
        job_id: params.job_id,
        pairing_id: Some(pairing_id),
        lock_deadline: params.lock_deadline,
    })?;
    let visible: std::collections::HashSet<&str> = context
        .items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    Ok(results
        .into_iter()
        .filter(|result| visible.contains(result.item_id.as_str()))
        .collect())
}

/// Fresh-claim phase of [`execute_plan`]: fail closed on an unfaithful
/// settings read, otherwise evaluate + run + complete, releasing the
/// claim on every error path (honestly, via [`release_claim`]).
fn execute_claimed(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    caller_pairing: &str,
) -> Result<PlanExecution, JobError> {
    // Fail closed on an unfaithful settings read: release the claim and
    // refuse before any evaluation or remover invocation. (Replay above
    // already returned, so recorded results stay readable.)
    if params.settings_read_failed {
        release_claim(store, params, caller_pairing)?;
        return Err(JobError::SettingsUnavailable);
    }
    let (results, removal_started) = match run_claimed_execution(store, params) {
        Ok(claimed) => claimed,
        Err(error) => {
            // Release the claim so a retry is not blocked forever; the
            // plan version is unchanged and nothing was recorded. If the
            // release write itself fails, say so honestly instead of
            // claiming the claim was released.
            release_claim(store, params, caller_pairing)?;
            return Err(error);
        }
    };
    complete_execution_bounded(
        store,
        params,
        CompleteExecutionBoundedRequest {
            caller_pairing,
            results: results.clone(),
            removal_started,
        },
    )?;
    Ok(PlanExecution {
        job_id: params.job_id.to_string(),
        plan_version: params.expected_plan_version,
        idempotency_key: params.idempotency_key.trim().to_string(),
        replayed: false,
        results,
    })
}

/// Release one claim, mapping a failed release write to the fixed
/// `AbandonFailed` error (never a false confirmed-release).
fn release_claim(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    caller_pairing: &str,
) -> Result<(), JobError> {
    // Pre-settlement release: no removal has run, so the store's own
    // lock budget governs (unchanged behavior).
    abandon_claimed(store, params, caller_pairing, None).map_err(|_| abandon_failed_error(params))
}

/// The fixed `AbandonFailed` error for one execution: its owner kind is
/// the claiming surface (`pairing_id: None` is the local GUI execution).
fn abandon_failed_error(params: &ExecutePlanParams<'_>) -> JobError {
    JobError::AbandonFailed {
        owner_kind: if params.pairing_id.is_none() {
            ClaimOwnerKind::Gui
        } else {
            ClaimOwnerKind::Daemon
        },
    }
}

/// Abandon one claimed execution (the release write shared by every
/// failure path of `execute_plan`). Bounded in-process retry (3 attempts,
/// like completion): a transient abandon-write failure recovers without
/// a restart; only persistent failure surfaces as `AbandonFailed`.
fn abandon_claimed(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    caller_pairing: &str,
    lock_deadline: Option<std::time::Instant>,
) -> Result<(), JobError> {
    let attempt = AbandonExecutionParams {
        job_id: params.job_id,
        pairing_id: caller_pairing,
        idempotency_key: params.idempotency_key.trim(),
        lock_deadline,
    };
    let mut last_error = JobError::PersistFailed;
    for _ in 0..3 {
        match store.abandon_execution(attempt) {
            Ok(()) => return Ok(()),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Settlement inputs for [`complete_execution_bounded`] (everything it
/// needs besides the store and the caller's execution params).
struct CompleteExecutionBoundedRequest<'a> {
    /// Caller identity recorded on the claim.
    caller_pairing: &'a str,
    /// Per-item outcomes to record durably.
    results: Vec<ItemExecutionResult>,
    /// Whether removal actually started (durable marker set).
    removal_started: bool,
}

/// Record a claimed execution's results with bounded retry; on exhaustion
/// abandon the claim to its terminal state (so a fresh-key execution can
/// proceed) and return the fixed recovery error. Outcomes are first
/// recorded on the claim record itself: removal has already happened, so
/// they must survive any completion/abandon failure and replay on retry.
/// A failed abandon write surfaces as `AbandonFailed` (claim may still be
/// held), never as a confirmed release.
fn complete_execution_bounded(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    request: CompleteExecutionBoundedRequest<'_>,
) -> Result<(), JobError> {
    let CompleteExecutionBoundedRequest {
        caller_pairing,
        results,
        removal_started,
    } = request;
    // Round-13 (#5) + round-15 (#3/#4): removal has ALREADY RUN, so
    // settlement never reuses the caller's (possibly expired) request
    // deadline — and no single step's lock wait may exhaust the budget
    // for later steps. EACH settlement step (outcome checkpoint,
    // completion attempts, abandon fallback) gets its OWN bounded
    // lock window starting at that step: bounded, never unbounded.
    let checkpointed = checkpoint_outcomes_bounded(store, params, caller_pairing, &results);
    let completion_deadline = super::lifecycle::bounded_lock_deadline(None);
    let attempt = CompleteExecutionParams {
        job_id: params.job_id.to_string(),
        pairing_id: caller_pairing.to_string(),
        idempotency_key: params.idempotency_key.trim().to_string(),
        results,
        now_unix_secs: params.now_unix_secs,
        lock_deadline: Some(completion_deadline),
    };
    for _ in 0..3 {
        if store.complete_execution(attempt.clone()).is_ok() {
            return Ok(());
        }
    }
    // Completion failed too. The claim carries the durable
    // removal-started marker (round-15 #4), so abandoning it can never
    // make it safely re-runnable into a second removal.
    let abandon_deadline = super::lifecycle::bounded_lock_deadline(None);
    if abandon_claimed(store, params, caller_pairing, Some(abandon_deadline)).is_err() {
        return Err(abandon_failed_error(params));
    }
    // Round-17: with no recorded checkpoint the abandoned claim is
    // terminally unreplayable, so surface `OutcomesUnrecorded` NOW —
    // the retryable `ExecutionFailed` would mislead the caller into
    // an original-key retry that can only meet the same terminal
    // error. A recorded checkpoint keeps the preserved-outcomes
    // `ExecutionFailed` path (the retry replays and finalizes).
    // Round-18: that terminal error applies only when removal
    // actually started (the durable marker; empty/all-skipped plans
    // never set it). A no-removal claim abandoned without a
    // checkpoint stays safely re-runnable, so it keeps the retryable
    // `ExecutionFailed` — removal never ran and the same key may
    // re-execute after recovery.
    if !checkpointed && removal_started {
        return Err(JobError::OutcomesUnrecorded);
    }
    Err(JobError::ExecutionFailed)
}

/// Outcome-checkpoint step of settlement: each attempt gets its own
/// bounded lock window. Failure is not fatal here — completion records
/// the same results durably — but success preserves them across every
/// later failure. Returns whether a checkpoint was durably recorded.
fn checkpoint_outcomes_bounded(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    caller_pairing: &str,
    results: &[ItemExecutionResult],
) -> bool {
    for _ in 0..3 {
        let checkpoint = RecordExecutionOutcomesParams {
            job_id: params.job_id.to_string(),
            pairing_id: caller_pairing.to_string(),
            idempotency_key: params.idempotency_key.trim().to_string(),
            results: results.to_vec(),
            lock_deadline: Some(super::lifecycle::bounded_lock_deadline(None)),
        };
        if store.record_execution_outcomes(checkpoint).is_ok() {
            return true;
        }
    }
    false
}

/// Finalize a preserved-outcomes replay with bounded retry (3 attempts).
/// Exhaustion returns the fixed `ExecutionFailed`: results are NOT
/// presented as a completed success, and the record stays `Abandoned`
/// with its outcomes preserved for a later same-key retry.
fn finalize_preserved_bounded(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    caller_pairing: &str,
    results: Vec<ItemExecutionResult>,
) -> Result<(), JobError> {
    let attempt = CompleteExecutionParams {
        job_id: params.job_id.to_string(),
        pairing_id: caller_pairing.to_string(),
        idempotency_key: params.idempotency_key.trim().to_string(),
        results,
        now_unix_secs: params.now_unix_secs,
        // Round-10 #11: every attempt waits on the CALLER's original
        // deadline, never a fresh window.
        lock_deadline: params.lock_deadline,
    };
    for _ in 0..3 {
        match store.finalize_preserved_execution(attempt.clone()) {
            Ok(()) => return Ok(()),
            // Round-10 #10: another key's live claim is not a transient
            // write failure — surface it immediately, outcomes kept.
            Err(error @ JobError::ExecutionInProgress { .. }) => return Err(error),
            Err(_) => {}
        }
    }
    Err(JobError::ExecutionFailed)
}

/// Re-check the plan version and effective decision context immediately
/// before the remover runs: any drift since the snapshot (a decision
/// submission, a local resolution, a trust-policy change) aborts the
/// execution as stale with NO deletions; the caller abandons the claim.
fn verify_context_unchanged(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    snapshot: &DecisionContext,
) -> Result<(), JobError> {
    let current_version = store.plan_version(params.job_id)?;
    if current_version != params.expected_plan_version {
        return Err(JobError::StalePlan { current_version });
    }
    let fresh = store.decision_context(DecisionContextQuery {
        job_id: params.job_id,
        pairing_id: params.pairing_id,
        lock_deadline: None,
    })?;
    if fresh.decisions != snapshot.decisions {
        return Err(JobError::StalePlan { current_version });
    }
    if fresh.trust_rules != snapshot.trust_rules {
        return Err(JobError::StalePlan { current_version });
    }
    // Round 3: the caller-AUTHORIZED item set is part of the context —
    // a grant change that keeps the job visible but drops items from
    // the caller's scope must abort as stale here, never let the
    // snapshot's candidates reach the remover.
    if !same_authorized_items(&fresh.items, &snapshot.items) {
        return Err(JobError::StalePlan { current_version });
    }
    Ok(())
}

/// Whether two contexts authorize exactly the same item IDs, in order
/// (#195 round 4): ID iterators compared directly, no allocation.
fn same_authorized_items(
    left: &[crate::jobs::StoredReportItem],
    right: &[crate::jobs::StoredReportItem],
) -> bool {
    left.iter()
        .map(|item| item.item_id.as_str())
        .eq(right.iter().map(|item| item.item_id.as_str()))
}

/// The claimed-execution body: evaluate every plan item, run the remover
/// for the executable subset, and assemble per-item results in plan order.
/// Also returns whether removal started (durable marker written), which
/// settlement needs to choose between the terminal `OutcomesUnrecorded`
/// and the retryable `ExecutionFailed` on exhausted writes (round-18).
fn run_claimed_execution(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
) -> Result<(Vec<ItemExecutionResult>, bool), JobError> {
    let context = store.decision_context(DecisionContextQuery {
        job_id: params.job_id,
        pairing_id: params.pairing_id,
        lock_deadline: None,
    })?;
    let evaluated = evaluate_all_items(&context, params);
    let mut preliminary = evaluated.preliminary;
    let pending_ids = evaluated.pending_ids;
    let candidates = evaluated.candidates;
    let worktree_admins = evaluated.worktree_admins;
    if !pending_ids.is_empty() {
        store.ensure_pending_notifications(EnsurePendingParams {
            job_id: params.job_id,
            item_ids: &pending_ids,
            now_unix_secs: params.now_unix_secs,
        })?;
    }
    if let Some(hook) = &params.before_run_hook {
        hook();
    }
    verify_context_unchanged(store, params, &context)?;
    let removal_started =
        mark_removal_started_for_candidates(store, params, &context, !candidates.is_empty())?;
    let candidate_outcomes = run_all_candidates(candidates, &worktree_admins, params)?;
    for (item_id, outcome) in candidate_outcomes {
        preliminary.insert(item_id, outcome);
    }
    let results = context
        .items
        .iter()
        .map(|item| {
            preliminary
                .remove(&item.item_id)
                .unwrap_or_else(|| skipped(&item.item_id, "skipped"))
        })
        .collect();
    Ok((results, removal_started))
}

/// Evaluate every context item, returning the preliminary outcomes,
/// the newly pending-local-confirmation item ids, and the removal
/// candidates (in plan order).
/// Outputs of evaluating every plan item (see [`evaluate_all_items`]).
struct ItemEvaluationOutcome {
    preliminary: HashMap<String, ItemExecutionResult>,
    pending_ids: Vec<String>,
    candidates: Vec<ValidatedItem>,
    worktree_admins: HashMap<String, WorktreeAdminCleanup>,
}

fn evaluate_all_items(
    context: &DecisionContext,
    params: &ExecutePlanParams<'_>,
) -> ItemEvaluationOutcome {
    let targets = embedded_target_map();
    let mut preliminary: HashMap<String, ItemExecutionResult> = HashMap::new();
    let mut pending_ids: Vec<String> = Vec::new();
    let mut candidates: Vec<ValidatedItem> = Vec::new();
    let mut worktree_admins: HashMap<String, WorktreeAdminCleanup> = HashMap::new();
    for item in &context.items {
        evaluate_item(
            ItemEvaluation {
                context,
                targets: &targets,
                settings: &params.settings,
                now_unix_secs: params.now_unix_secs,
                preliminary: &mut preliminary,
                pending_ids: &mut pending_ids,
                candidates: &mut candidates,
                worktree_admins: &mut worktree_admins,
            },
            item,
        );
    }
    ItemEvaluationOutcome {
        preliminary,
        pending_ids,
        candidates,
        worktree_admins,
    }
}

/// Durably mark removal-started BEFORE the remover runs, when there
/// are candidates (round-15 #4). If the marker write fails, execution
/// refuses here and the claim releases safely re-runnable (removal
/// never ran). Round-16 (#4): removal has NOT run yet, so the marker
/// write obeys the REQUEST's absolute lock deadline
/// (`params.lock_deadline`) — never a fresh lock window. Round 3:
/// keyed on the executing CALLER, revalidating the snapshot's
/// authorized item IDs against current grants under the same lock.
/// Returns whether removal was marked started.
fn mark_removal_started_for_candidates(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
    context: &DecisionContext,
    has_candidates: bool,
) -> Result<bool, JobError> {
    if !has_candidates {
        return Ok(false);
    }
    let authorized_item_ids: Vec<String> = context
        .items
        .iter()
        .map(|item| item.item_id.clone())
        .collect();
    store.mark_execution_removal_started(MarkRemovalStartedParams {
        job_id: params.job_id,
        pairing_id: params.pairing_id.unwrap_or(&context.job.pairing_id),
        idempotency_key: params.idempotency_key.trim(),
        lock_deadline: params.lock_deadline,
        authorized_item_ids: &authorized_item_ids,
        scope_pairing_id: params.pairing_id,
    })?;
    Ok(true)
}

/// Everything one item evaluation needs: the plan context, embedded
/// targets, execution settings, and the accumulating outputs.
struct ItemEvaluation<'a> {
    context: &'a DecisionContext,
    targets: &'a HashMap<String, TargetDefinition>,
    settings: &'a SweeperSettings,
    /// Injected execution clock (#215): worktree revalidation at
    /// candidate build evaluates activity against this, never the
    /// wall clock inside core logic.
    now_unix_secs: u64,
    preliminary: &'a mut HashMap<String, ItemExecutionResult>,
    pending_ids: &'a mut Vec<String>,
    candidates: &'a mut Vec<ValidatedItem>,
    /// Scoped admin cleanups captured for worktree candidates (#197).
    worktree_admins: &'a mut HashMap<String, WorktreeAdminCleanup>,
}

/// Evaluate one item into a preliminary outcome, a pending marker, or a
/// removal candidate.
/// Record one preliminary `skipped` outcome for an item.
fn insert_skipped(evaluation: &mut ItemEvaluation<'_>, item: &StoredReportItem, reason: &str) {
    evaluation
        .preliminary
        .insert(item.item_id.clone(), skipped(&item.item_id, reason));
}

/// Whether the local user has an approving decision recorded for an item.
fn has_local_approval(context: &DecisionContext, item_id: &str) -> bool {
    context.decisions.iter().any(|record| {
        (record.item_id.as_str(), &record.source, &record.decision)
            == (
                item_id,
                &super::decisions::DecisionSource::LocalUser,
                &super::decisions::DecisionKind::Approve,
            )
    })
}

fn evaluate_item(mut evaluation: ItemEvaluation<'_>, item: &StoredReportItem) {
    let records: Vec<_> = evaluation
        .context
        .decisions
        .iter()
        .filter(|record| record.item_id == item.item_id)
        .cloned()
        .collect();
    match effective_decision(&records) {
        EffectiveDecision::None => insert_skipped(&mut evaluation, item, "no_approval"),
        EffectiveDecision::Reject => insert_skipped(&mut evaluation, item, "rejected"),
        EffectiveDecision::Defer => insert_skipped(&mut evaluation, item, "deferred"),
        EffectiveDecision::Approve | EffectiveDecision::ApproveLocal => {
            evaluate_approval(evaluation, item);
        }
    }
}

/// Hard-skip gate for an approved item: `Protected` is never allowed
/// through, and `Unknown` is hard-skipped unless the CURRENT settings
/// allow deleting unknown items — for agent and local approval alike
/// (the GUI preview gate).
fn hard_skip_reason(item: &StoredReportItem, settings: &SweeperSettings) -> Option<&'static str> {
    if item.risk == Risk::Protected {
        return Some("protected_path");
    }
    if item.risk == Risk::Unknown && !settings.allow_delete_unknown {
        return Some("unknown_not_allowed");
    }
    None
}

/// The item the trust lookup judges. Custom Path categories are
/// STABLE root-derived ids (`custom-path-<hash>`, round-10 #7): derive
/// the category the item's root holds in the CURRENT settings list. A
/// stored category that does not name this root — including every
/// LEGACY positional `custom-path-N` id, which fails closed and never
/// transfers to a new scan — must not execute under a grant made for a
/// different root: skip fail-closed as `category_changed`, the same
/// classification-skip family as `classification_changed`, whatever
/// the approval source. A custom root no longer configured (`None`)
/// keeps the stored item, mirroring the pre-extraction behaviour
/// (classification revalidation later skips it fail-closed).
fn approval_item_for<'a>(
    item: &'a StoredReportItem,
    settings: &SweeperSettings,
) -> Result<Cow<'a, StoredReportItem>, &'static str> {
    if !item.category.starts_with("custom-path-") {
        return Ok(Cow::Borrowed(item));
    }
    match current_custom_category(item, settings) {
        Some(derived) if derived != item.category => Err("category_changed"),
        Some(derived) => {
            let mut derived_item = item.clone();
            derived_item.category = derived;
            Ok(Cow::Owned(derived_item))
        }
        None => Ok(Cow::Borrowed(item)),
    }
}

/// Whether approval is sufficient for an item: a local-user approval of
/// record, or an agent approval the owner's trust rules deem sufficient
/// for the (possibly derived-category) approval item.
fn approval_sufficient(
    evaluation: &ItemEvaluation<'_>,
    item: &StoredReportItem,
    approval_item: &StoredReportItem,
) -> bool {
    has_local_approval(evaluation.context, &item.item_id)
        || agent_approval_sufficient(TrustApprovalQuery {
            rules: &evaluation.context.trust_rules,
            pairing_id: &evaluation.context.job.pairing_id,
            item: approval_item,
            job: &evaluation.context.job,
            allow_delete_unknown: evaluation.settings.allow_delete_unknown,
        })
}

/// Whether an item has an unresolved pending notification in the
/// snapshot. Such an item is sticky-pending: a later allowing trust rule
/// must not execute it until the notification itself is locally resolved
/// (approval then arrives as a local decision; rejection as a hold).
fn has_unresolved_pending(context: &DecisionContext, item_id: &str) -> bool {
    context.pending_notifications.iter().any(|pending| {
        pending.item_id == item_id && pending.status == super::decisions::PendingStatus::Pending
    })
}

/// Record the pending-local-confirmation outcome for an approved item
/// whose approval is not sufficient.
fn record_pending_outcome(evaluation: &mut ItemEvaluation<'_>, item: &StoredReportItem) {
    evaluation.pending_ids.push(item.item_id.clone());
    insert_skipped(evaluation, item, "pending_local_confirmation");
}

/// Record the outcome for an approved item whose approval is
/// sufficient: queue it as a removal candidate, or skip it with the
/// validated-item reason when it cannot be built.
fn record_sufficient_outcome(evaluation: &mut ItemEvaluation<'_>, item: &StoredReportItem) {
    match build_validated_item(
        item,
        ItemPolicy {
            settings: evaluation.settings,
            now_unix_secs: evaluation.now_unix_secs,
        },
        evaluation.targets,
        evaluation.worktree_admins,
    ) {
        Ok(validated) => evaluation.candidates.push(validated),
        Err(reason) => insert_skipped(evaluation, item, reason),
    }
}

fn evaluate_approval(mut evaluation: ItemEvaluation<'_>, item: &StoredReportItem) {
    if let Some(reason) = hard_skip_reason(item, evaluation.settings) {
        insert_skipped(&mut evaluation, item, reason);
        return;
    }
    let approval_item = match approval_item_for(item, evaluation.settings) {
        Ok(approval_item) => approval_item,
        Err(reason) => {
            insert_skipped(&mut evaluation, item, reason);
            return;
        }
    };
    if has_unresolved_pending(evaluation.context, &item.item_id) {
        // Already pending (round-10 #8): same sticky outcome, but the
        // store is NOT asked to re-ensure this id — only NEWLY pending
        // ids travel to `ensure_pending_notifications`.
        insert_skipped(&mut evaluation, item, "pending_local_confirmation");
    } else if approval_sufficient(&evaluation, item, &approval_item) {
        record_sufficient_outcome(&mut evaluation, item);
    } else {
        record_pending_outcome(&mut evaluation, item);
    }
}

/// Run every executable candidate: ordinary items through the
/// generic runner, worktree items through the tree-then-registration
/// sequencing in `worktree_run` (#197). Partitioned by the validated
/// item's target id, which the worktree constructor stamps.
fn run_all_candidates(
    candidates: Vec<ValidatedItem>,
    worktree_admins: &HashMap<String, WorktreeAdminCleanup>,
    params: &ExecutePlanParams<'_>,
) -> Result<Vec<(String, ItemExecutionResult)>, JobError> {
    let (worktree_candidates, normal_candidates): (Vec<ValidatedItem>, Vec<ValidatedItem>) =
        candidates
            .into_iter()
            .partition(|item| item.target_id() == GIT_WORKTREE_CATEGORY);
    let mut outcomes = run_candidates(normal_candidates, params)?;
    outcomes.extend(super::worktree_run::run_worktree_candidates(
        worktree_candidates,
        worktree_admins,
        params,
    )?);
    Ok(outcomes)
}

/// Run the remover for the executable subset and map its report back to
/// per-item outcomes (fixed reason codes only — remover detail strings
/// never cross this boundary verbatim).
pub(super) fn run_candidates(
    candidates: Vec<ValidatedItem>,
    params: &ExecutePlanParams<'_>,
) -> Result<Vec<(String, ItemExecutionResult)>, JobError> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let estimated: u64 = candidates.iter().map(ValidatedItem::size_bytes).sum();
    let opts = CleanOptions {
        preview_estimated_bytes: estimated,
        min_age: std::time::Duration::from_secs(u64::from(params.settings.min_age_hours) * 3600),
        now: std::time::UNIX_EPOCH + std::time::Duration::from_secs(params.now_unix_secs),
        journal_base_dir: params.journal_base_dir.clone(),
    };
    let candidate_ids: Vec<String> = candidates
        .iter()
        .map(|item| item.id().to_string())
        .collect();
    // The runner is contained: a panic (release profile is panic=unwind)
    // abandons the claim via the caller's error path instead of bricking
    // the plan forever; per-item outcomes already persisted by the runner
    // itself are unaffected.
    let runner_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (params.runner)(candidates, opts)
    }));
    let runner_outcome = match runner_outcome {
        Ok(outcome) => outcome,
        Err(_) => return Err(JobError::ExecutionFailed),
    };
    Ok(match runner_outcome {
        Ok(report) => candidate_ids
            .into_iter()
            .map(|id| {
                let outcome = report
                    .items
                    .iter()
                    .find(|result| result.id == id)
                    .map(map_clean_outcome)
                    .unwrap_or_else(|| ItemExecutionResult {
                        item_id: id.clone(),
                        status: ItemOutcomeStatus::Failed,
                        reason: Some("clean_failed".to_string()),
                    });
                (id, outcome)
            })
            .collect(),
        Err(_) => candidate_ids
            .into_iter()
            .map(|id| {
                (
                    id.clone(),
                    ItemExecutionResult {
                        item_id: id,
                        status: ItemOutcomeStatus::Failed,
                        reason: Some("clean_failed".to_string()),
                    },
                )
            })
            .collect(),
    })
}

fn map_clean_outcome(result: &sweeper_core::remover::ItemCleanResult) -> ItemExecutionResult {
    if result.status == "deleted" {
        return ItemExecutionResult {
            item_id: result.id.clone(),
            status: ItemOutcomeStatus::Deleted,
            reason: None,
        };
    }
    // Round-13 (#6) + round-15 (#5): the remover carries a STRUCTURED
    // outcome kind. Only `AttemptedDeleteFailed` (delete syscall ran and
    // failed, incl. ACCESS_DENIED at the attempt) maps to `Failed` with
    // the fixed `delete_failed` code. Mapping is by KIND only — never by
    // substring-matching free-text reasons, which may contain a skipped
    // child's path (e.g. one named "delete failed cache"). Locked /
    // missing / pre-removal revalidation kinds keep `Skipped`.
    if result.outcome_kind == sweeper_core::remover::ItemOutcomeKind::AttemptedDeleteFailed {
        return ItemExecutionResult {
            item_id: result.id.clone(),
            status: ItemOutcomeStatus::Failed,
            reason: Some("delete_failed".to_string()),
        };
    }
    if result.status == "Skipped" || result.status == "aborted" {
        return ItemExecutionResult {
            item_id: result.id.clone(),
            status: ItemOutcomeStatus::Skipped,
            reason: Some(map_clean_reason(&result.reason).to_string()),
        };
    }
    ItemExecutionResult {
        item_id: result.id.clone(),
        status: ItemOutcomeStatus::Failed,
        reason: Some("clean_failed".to_string()),
    }
}

/// Keyword-to-code rules for remover reason strings, in priority
/// order: the first rule with any matching keyword wins. The remover's
/// `reparse point (cloud/unknown)` string covers non-cloud reparse tags
/// too, so it maps to the generic `link_point` — never `cloud_placeholder`
/// (true cloud placeholders are assigned before the runner sees the item).
/// Escape wording wins over link-point wording where a string carries
/// both (the divergence IS the escape).
const CLEAN_REASON_RULES: &[(&[&str], &str)] = &[
    (&["protected"], "protected_path"),
    (&["locked"], "locked"),
    (&["file changed since preview"], "identity_changed"),
    (
        &["minimum age", "newer than", "future mtime", "too recent"],
        "minimum_age",
    ),
    (&["escape", "escaped", "final path"], "escape_detected"),
    (&["reparse", "link point"], "link_point"),
    (&["target root"], "target_root"),
    (&["cloud"], "cloud_placeholder"),
];

fn contains_any_keyword(lower: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|keyword| lower.contains(keyword))
}

/// Map a remover reason string to a fixed reason code (no paths, OS detail,
/// or verbatim internal text ever leaves the execution boundary).
fn map_clean_reason(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    for &(keywords, code) in CLEAN_REASON_RULES {
        if contains_any_keyword(&lower, keywords) {
            return code;
        }
    }
    "skipped"
}

fn embedded_target_map() -> HashMap<String, TargetDefinition> {
    sweeper_core::knowledge::embedded_targets()
        .into_iter()
        .map(|target| (target.id.clone(), target))
        .collect()
}

fn tier_enabled(settings: &SweeperSettings, tier: Tier) -> bool {
    match tier {
        Tier::Tier1 => settings.enable_tier1,
        Tier::Tier2 => settings.enable_tier2,
        Tier::Tier3 => settings.enable_tier3,
    }
}

/// Revalidate classification against current knowledge: an embedded target
/// must still exist with the same risk and an enabled tier; a custom-path
/// category must still validate as a Custom Path root. Anything else is
/// skipped fail-closed before any removal is attempted.
fn check_classification(
    item: &StoredReportItem,
    settings: &SweeperSettings,
    targets: &HashMap<String, TargetDefinition>,
) -> Result<(), &'static str> {
    if let Some(definition) = targets.get(&item.category) {
        return check_embedded_classification(definition, item, settings);
    }
    if is_worktree_category(&item.category) {
        return check_worktree_classification(item);
    }
    if item.category.starts_with("custom-path-") {
        return check_custom_path_classification(item, settings);
    }
    if matches!(
        item.category.as_str(),
        "stale-rust-target" | "stale-node-modules"
    ) {
        return check_stale_project_classification(item, settings);
    }
    Err("unknown_category")
}

/// Scanner-emitted stale project categories: Tier 3, Caution (the same
/// definitions `stale_projects.rs` emits). Tier must be enabled NOW and
/// the stored risk must still match; anything else skips fail-closed.
fn check_stale_project_classification(
    item: &StoredReportItem,
    settings: &SweeperSettings,
) -> Result<(), &'static str> {
    if item.risk != Risk::Caution {
        return Err("classification_changed");
    }
    if !settings.enable_tier3 {
        return Err("target_disabled");
    }
    Ok(())
}

/// The stable `custom-path-<hash>` category `item`'s root holds in
/// the CURRENT settings list (canonical membership), or `None` when
/// the root is no longer configured. Derived from the matched
/// configured root, so list reordering/removal of OTHER roots never
/// changes it (round-10 #7).
fn current_custom_category(item: &StoredReportItem, settings: &SweeperSettings) -> Option<String> {
    settings
        .custom_paths
        .iter()
        .find(|configured| same_path(configured, &item.target_root))
        .map(|configured| sweeper_core::paths::stable_custom_path_category_id(configured))
}

/// An embedded target must still exist with the same risk and an
/// enabled tier.
fn check_embedded_classification(
    definition: &TargetDefinition,
    item: &StoredReportItem,
    settings: &SweeperSettings,
) -> Result<(), &'static str> {
    if definition.risk != item.risk {
        return Err("classification_changed");
    }
    if !tier_enabled(settings, definition.tier) {
        return Err("target_disabled");
    }
    Ok(())
}

/// A custom-path category must still validate as a Caution Custom Path
/// root AND still be a member of the CURRENT settings' Custom Paths
/// (canonical comparison, the scanner membership pattern): a path the
/// user removed after the scan must not execute.
fn check_custom_path_classification(
    item: &StoredReportItem,
    settings: &SweeperSettings,
) -> Result<(), &'static str> {
    if item.risk != Risk::Caution {
        return Err("classification_changed");
    }
    if !policy::validate_custom_path(&item.target_root).allowed {
        return Err("custom_path_invalid");
    }
    if !settings
        .custom_paths
        .iter()
        .any(|configured| same_path(configured, &item.target_root))
    {
        return Err("custom_path_invalid");
    }
    Ok(())
}

fn same_path(a: &str, b: &str) -> bool {
    match (
        sweeper_core::paths::CanonicalPath::parse_lexical(a),
        sweeper_core::paths::CanonicalPath::parse_lexical(b),
    ) {
        (Ok(left), Ok(right)) => left.is_same_path(&right),
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Build the remover's validated item for one executable plan item, or a
/// fixed skip reason. Mirrors the GUI preview pipeline: existence is
/// checked symlink-aware, whole-cache/tier3/custom root items use their
/// root constructors, everything else must sit inside its target root,
/// and the scan-time filesystem identity is bound for moment-of-deletion
/// revalidation (a missing identity fails closed).
/// Execution-time policy inputs for candidate building: the
/// settings sampled at execution plus the injected clock (#215).
#[derive(Clone, Copy)]
struct ItemPolicy<'a> {
    settings: &'a SweeperSettings,
    now_unix_secs: u64,
}

fn build_validated_item(
    item: &StoredReportItem,
    policy: ItemPolicy<'_>,
    targets: &HashMap<String, TargetDefinition>,
    worktree_admins: &mut HashMap<String, WorktreeAdminCleanup>,
) -> Result<ValidatedItem, &'static str> {
    let ItemPolicy {
        settings,
        now_unix_secs,
    } = policy;
    if item.target_root.is_empty() {
        return Err("target_root_unavailable");
    }
    check_classification(item, settings, targets)?;
    match std::fs::symlink_metadata(&item.local_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err("not_found"),
        Err(_) => return Err("inaccessible"),
    }
    let Some(identity) = item.file_identity else {
        return Err("identity_unavailable");
    };
    // #197/#198: worktree items (automatic and sensitive) revalidate
    // fresh Git state against their scan-time classification key and
    // capture their scoped admin registration BEFORE any removal
    // runs; the identity binding below stays identical to every
    // other item.
    if is_worktree_category(&item.category) {
        let (validated, admin) =
            super::worktree_run::build_worktree_candidate(item, settings, now_unix_secs)?;
        worktree_admins.insert(item.item_id.clone(), admin);
        return Ok(validated.with_identity_binding(Some(identity.into())));
    }
    let validated = if same_path(&item.target_root, &item.local_path) {
        build_root_item(item)?
    } else {
        ValidatedItem::from_allowlisted_scan(AllowlistedScanInput {
            id: item.item_id.clone(),
            target_id: item.category.clone(),
            target_root: item.target_root.clone(),
            path: item.local_path.clone(),
            size_bytes: item.size_bytes,
            mtime_unix_secs: item.mtime_unix_secs,
        })
        .map_err(|_| "validation_failed")?
    };
    Ok(validated.with_identity_binding(Some(identity.into())))
}

fn build_root_item(item: &StoredReportItem) -> Result<ValidatedItem, &'static str> {
    if sweeper_core::scanner::is_whole_cache_target_id(&item.category) {
        return ValidatedItem::from_whole_cache_root(
            item.item_id.clone(),
            item.category.clone(),
            item.local_path.clone(),
            item.size_bytes,
        )
        .map_err(|_| "validation_failed");
    }
    if matches!(
        item.category.as_str(),
        "stale-rust-target" | "stale-node-modules"
    ) {
        return ValidatedItem::from_tier3_project_directory(Tier3ProjectDirectoryInput {
            id: item.item_id.clone(),
            logical_target_id: item.category.clone(),
            path: item.local_path.clone(),
            size_bytes: item.size_bytes,
            mtime_unix_secs: item.mtime_unix_secs,
        })
        .map_err(|_| "validation_failed");
    }
    if item.category.starts_with("custom-path-") {
        return ValidatedItem::from_custom_path_root(
            item.item_id.clone(),
            item.local_path.clone(),
            item.size_bytes,
        )
        .map_err(|_| "validation_failed");
    }
    Err("not_within_target_root")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::super::decisions::{DecisionKind, ItemDecisionInput, TrustRule};
    use super::super::model::{StoredFileIdentity, StoredReportItem};
    use super::super::profile::profile_by_name;
    use super::super::store::JobStore;
    use super::{
        map_clean_outcome, production_clean_runner_with_journal, CleanRunner, ExecutePlanParams,
    };
    use crate::jobs::{
        config_fingerprint, CreateJobParams, FinishJobParams, JobOutcome, JobProgress,
    };
    use sweeper_core::remover::{CleanReport, ValidatedItem};
    use sweeper_core::settings::SweeperSettings;
    use sweeper_core::Risk;

    fn stored_identity(path: &std::path::Path) -> Option<StoredFileIdentity> {
        sweeper_core::remover::capture_file_identity(path).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        })
    }

    struct ItemOnDiskSpec<'a> {
        id: &'a str,
        category: &'a str,
        risk: Risk,
        path: &'a std::path::Path,
        root: &'a std::path::Path,
    }

    fn item_on_disk(spec: ItemOnDiskSpec<'_>) -> StoredReportItem {
        StoredReportItem {
            item_id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: "Label".to_string(),
            risk: spec.risk,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: spec.path.to_string_lossy().into_owned(),
            target_root: spec.root.to_string_lossy().into_owned(),
            mtime_unix_secs: None,
            file_identity: stored_identity(spec.path),
            worktree_repository_path: None,
            worktree_branch: None,
            worktree_head_oid: None,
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

    fn rule(category: &str, risk: &str) -> TrustRule {
        TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: category.to_string(),
            risk: risk.to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }
    }

    fn decide(store: &JobStore, job_id: &str, decisions: Vec<(&str, DecisionKind)>) {
        let version = store.plan_version(job_id).expect("version");
        store
            .submit_decisions(crate::jobs::SubmitDecisionsParams {
                job_id,
                pairing_id: "pairing-1",
                principal_name: "Host",
                expected_plan_version: version,
                idempotency_key: "decide-1",
                decisions: decisions
                    .into_iter()
                    .map(|(item_id, decision)| ItemDecisionInput {
                        item_id: item_id.to_string(),
                        decision,
                    })
                    .collect(),
                now_unix_secs: 2000,
                lock_deadline: None,
            })
            .expect("submit decisions");
    }

    /// The all-deleted report every fake runner returns for its items.
    fn deleted_report(items: Vec<ValidatedItem>) -> CleanReport {
        CleanReport {
            items: items
                .into_iter()
                .map(|item| sweeper_core::remover::ItemCleanResult {
                    id: item.id().to_string(),
                    path: item.path().to_string(),
                    status: "deleted".to_string(),
                    reason: String::new(),
                    outcome_kind: sweeper_core::remover::ItemOutcomeKind::Deleted,
                    bytes_deleted: item.size_bytes(),
                })
                .collect(),
            bytes_freed: 0,
            skipped_count: 0,
            aborted: false,
            abort_reason: None,
            journal_errors: Vec::new(),
        }
    }

    /// The counting fake runner behind `fake_runner`/`slow_runner`: it
    /// optionally pauses first (so a duplicate execution launched
    /// concurrently observes the first claim still in progress), counts
    /// the items it was handed, and reports every item deleted.
    fn counting_runner(calls: Arc<AtomicUsize>, pause: std::time::Duration) -> CleanRunner {
        Arc::new(move |items: Vec<ValidatedItem>, _opts| {
            if !pause.is_zero() {
                std::thread::sleep(pause);
            }
            calls.fetch_add(items.len(), Ordering::SeqCst);
            Ok(deleted_report(items))
        })
    }

    fn fake_runner(calls: Arc<AtomicUsize>) -> CleanRunner {
        counting_runner(calls, std::time::Duration::ZERO)
    }

    /// A fake runner that pauses first, so a duplicate execution launched
    /// concurrently observes the first claim still in progress.
    fn slow_runner(calls: Arc<AtomicUsize>) -> CleanRunner {
        counting_runner(calls, std::time::Duration::from_millis(100))
    }

    struct ExecuteSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        key: &'a str,
        runner: &'a CleanRunner,
        min_age_hours: u32,
    }

    struct ExecuteAtSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        key: &'a str,
        runner: &'a CleanRunner,
        min_age_hours: u32,
        now_unix_secs: u64,
    }

    /// Execution "now" derived from the wall clock at call time (fixture
    /// files are written immediately before each execute call, so their
    /// mtimes sit at/just-before this instant) plus one hour of slack:
    /// never a fixed future date a later fixture mtime could overtake.
    fn derived_fixture_now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs()
            + 3600
    }

    fn execute(
        spec: ExecuteSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        execute_at(ExecuteAtSpec {
            store: spec.store,
            job_id: spec.job_id,
            version: spec.version,
            key: spec.key,
            runner: spec.runner,
            min_age_hours: spec.min_age_hours,
            now_unix_secs: derived_fixture_now_secs(),
        })
    }

    /// The ONE parameterized `execute_plan` call every test execute
    /// helper funnels through (round-15 CS merge): pairing owner,
    /// sampled settings + read-failed flag, key, and hook are all data.
    struct ExecuteCallSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        pairing_id: Option<&'a str>,
        version: u64,
        key: &'a str,
        settings: SweeperSettings,
        settings_read_failed: bool,
        runner: &'a CleanRunner,
        before_run_hook: Option<crate::jobs::BeforeRunHook>,
        now_unix_secs: u64,
    }

    fn execute_call(
        spec: ExecuteCallSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        super::execute_plan(
            spec.store,
            ExecutePlanParams {
                job_id: spec.job_id,
                pairing_id: spec.pairing_id,
                expected_plan_version: spec.version,
                idempotency_key: spec.key,
                now_unix_secs: spec.now_unix_secs,
                lock_deadline: None,
                settings: spec.settings,
                settings_read_failed: spec.settings_read_failed,
                runner: spec.runner,
                journal_base_dir: None,
                before_run_hook: spec.before_run_hook,
            },
        )
    }

    /// Pairing-1 funnel for the `ExecuteSpec`/`ExecuteFullSpec` family.
    fn run_execute(
        spec: ExecuteFullSpec<'_>,
        now_unix_secs: u64,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        execute_call(ExecuteCallSpec {
            store: spec.store,
            job_id: spec.job_id,
            pairing_id: Some("pairing-1"),
            version: spec.version,
            key: spec.key,
            settings: spec.settings,
            settings_read_failed: false,
            runner: spec.runner,
            before_run_hook: spec.before_run_hook,
            now_unix_secs,
        })
    }

    fn execute_at(
        spec: ExecuteAtSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        let now_unix_secs = spec.now_unix_secs;
        run_execute(
            ExecuteFullSpec {
                store: spec.store,
                job_id: spec.job_id,
                version: spec.version,
                key: spec.key,
                runner: spec.runner,
                settings: SweeperSettings {
                    min_age_hours: spec.min_age_hours,
                    ..Default::default()
                },
                before_run_hook: None,
            },
            now_unix_secs,
        )
    }

    struct ExecuteFullSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        key: &'a str,
        runner: &'a CleanRunner,
        settings: SweeperSettings,
        before_run_hook: Option<crate::jobs::BeforeRunHook>,
    }

    fn execute_full(
        spec: ExecuteFullSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        run_execute(spec, derived_fixture_now_secs())
    }

    fn outcome<'a>(
        result: &'a crate::jobs::PlanExecution,
        item_id: &str,
    ) -> &'a crate::jobs::ItemExecutionResult {
        result
            .results
            .iter()
            .find(|r| r.item_id == item_id)
            .expect("outcome present")
    }

    struct SandboxFixture {
        _dir: tempfile::TempDir,
        root: std::path::PathBuf,
        file: std::path::PathBuf,
        canary: std::path::PathBuf,
    }

    /// Canonical (long-form, extended-prefix-stripped) spelling of an
    /// existing path: the same form handle final paths resolve to.
    fn canonical_stripped(path: &std::path::Path) -> std::path::PathBuf {
        let canon = std::fs::canonicalize(path).expect("canonicalize sandbox path");
        let text = canon.to_string_lossy();
        match text.strip_prefix(r"\\?\") {
            Some(rest) => std::path::PathBuf::from(rest.to_string()),
            None => canon,
        }
    }

    #[test]
    fn sandbox_fixture_paths_are_canonical_long_form() {
        // Regression (CI-only escape failures): `%TEMP%` may arrive in 8.3
        // short-name form, while handle final paths are long-form. Stored
        // fixture paths must use the canonical spelling the remover's
        // lexical-vs-final comparison (and Tier 3 short-name rejection)
        // expects — the form a real scan emits.
        let fixture = sandbox_fixture();
        for path in [&fixture.root, &fixture.file, &fixture.canary] {
            assert_eq!(
                canonical_stripped(path),
                *path,
                "fixture path must already be canonical: {}",
                path.display()
            );
            // No blanket '~' rejection: a canonical long-form name may
            // literally contain '~' (e.g. `qa~scratch`). The equality
            // assertion above is the real guard — it proves the stored
            // spelling IS the resolved long form, so an 8.3 alias
            // spelling (`QA~SCRA~1` for a different long name) still
            // fails, while a literal tilde in the long name passes
            // (see `canonical_tilde_directory_name_is_accepted` below
            // and the production validator in `sweeper-core::paths`).
        }
    }

    #[test]
    fn canonical_tilde_directory_name_is_accepted_as_long_form() {
        // Regression: a real directory literally named `qa~scratch`
        // canonicalizes to itself. The fixture-path contract is
        // canonical equality (already long form), NOT "no '~' anywhere".
        let dir = tempfile::tempdir().expect("tempdir");
        let tilde_root = canonical_stripped(dir.path()).join("qa~scratch");
        std::fs::create_dir_all(&tilde_root).expect("tilde root");
        let file = tilde_root.join("junk.tmp");
        std::fs::write(&file, b"junk-bytes").expect("write junk");
        for path in [&tilde_root, &file] {
            assert_eq!(
                canonical_stripped(path),
                *path,
                "literal-tilde canonical path must be accepted: {}",
                path.display()
            );
        }
    }

    fn sandbox_fixture() -> SandboxFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        // Derive every stored path from the canonical spelling of the
        // tempdir: `%TEMP%` can arrive in 8.3 short-name form (observed on
        // GitHub runners), while handle final paths and Tier 3 resolution
        // are long-form — a lexical short-name path would (fail-closed)
        // read as an escape. Real scans only ever emit canonical paths;
        // the fixture must do the same. (The TempDir guard still owns and
        // removes the same directory; only the spelling changes.)
        let base = canonical_stripped(dir.path());
        let root = base.join("cache-root");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&outside).expect("outside");
        let file = root.join("junk.tmp");
        std::fs::write(&file, b"junk-bytes").expect("write junk");
        let canary = outside.join("canary.txt");
        std::fs::write(&canary, b"must-survive").expect("write canary");
        SandboxFixture {
            _dir: dir,
            root,
            file,
            canary,
        }
    }

    struct ApprovedDiskJob {
        job_id: String,
        calls: Arc<AtomicUsize>,
        version: u64,
    }

    struct ApprovedDiskJobSpec<'a> {
        store: &'a JobStore,
        file: &'a std::path::Path,
        root: &'a std::path::Path,
        category: &'a str,
        risk: Risk,
        rule_risk: &'a str,
    }

    /// One on-disk item with a trust rule for its category/risk and an
    /// agent approval: the shared arrange phase of the single-item
    /// execution tests. The caller picks the runner (fake or slow) over
    /// the returned call counter and executes at the returned version.
    fn approved_disk_job(spec: ApprovedDiskJobSpec<'_>) -> ApprovedDiskJob {
        let job_id = completed_job(
            spec.store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: spec.category,
                risk: spec.risk,
                path: spec.file,
                root: spec.root,
            })],
        );
        let _ = spec
            .store
            .replace_trust_rules(vec![rule(spec.category, spec.rule_risk)], 1500);
        decide(spec.store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let version = spec.store.plan_version(&job_id).expect("version");
        ApprovedDiskJob {
            job_id,
            calls: Arc::new(AtomicUsize::new(0)),
            version,
        }
    }

    /// A single-item sandbox job arranged end-to-end (fixture, store,
    /// completed plan, trust rule, agent approval) with its call counter
    /// and decided plan version: the shared arrange phase of the
    /// single-item execution tests.
    struct SingleApprovedJob {
        fixture: SandboxFixture,
        store: JobStore,
        job_id: String,
        calls: Arc<AtomicUsize>,
        version: u64,
    }

    fn single_approved_job(category: &str, risk: Risk, rule_risk: &str) -> SingleApprovedJob {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let approved = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category,
            risk,
            rule_risk,
        });
        SingleApprovedJob {
            fixture,
            store,
            job_id: approved.job_id,
            calls: approved.calls,
            version: approved.version,
        }
    }

    /// Like [`single_approved_job`], but the caller supplies the stored
    /// item (built against `fixture`) — for tests that mutate the item
    /// before completion (e.g. stripping its file identity).
    fn single_approved_job_from_item(
        fixture: SandboxFixture,
        item: StoredReportItem,
        category: &str,
        rule_risk: &str,
    ) -> SingleApprovedJob {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, "pairing-1", vec![item]);
        let _ = store.replace_trust_rules(vec![rule(category, rule_risk)], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let version = store.plan_version(&job_id).expect("version");
        SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls: Arc::new(AtomicUsize::new(0)),
            version,
        }
    }

    /// Assert one item's outcome status label.
    fn assert_item_status(result: &crate::jobs::PlanExecution, item_id: &str, status: &str) {
        assert_eq!(outcome(result, item_id).status.label(), status);
    }

    /// Assert one item's fixed reason code.
    fn assert_item_reason(result: &crate::jobs::PlanExecution, item_id: &str, reason: &str) {
        assert_eq!(outcome(result, item_id).reason.as_deref(), Some(reason));
    }

    /// Assert the shared preserved-replay tail: recorded replay, the
    /// single item deleted, removal ran exactly once.
    fn assert_preserved_replay(replay: &crate::jobs::PlanExecution, calls: &AtomicUsize) {
        assert!(replay.replayed);
        assert_eq!(outcome(replay, "item-1").status.label(), "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran once");
    }

    /// Assert the sandbox survivors of a production deletion: the file
    /// is gone, the canary and the target root remain.
    fn assert_sandbox_survivors(fixture: &SandboxFixture) {
        assert!(!fixture.file.exists(), "approved sandbox file removed");
        assert!(fixture.canary.exists(), "canary outside scope survives");
        assert!(fixture.root.exists(), "target root kept (contents-only)");
    }

    /// Assert a replay returned the recorded results without re-running
    /// removal.
    fn assert_replay_results_unchanged(
        first: &crate::jobs::PlanExecution,
        replay: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
    ) {
        assert_eq!(replay.results, first.results);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "replay must not re-run removal"
        );
    }

    /// Assert a replay is flagged replayed at the recorded plan version.
    fn assert_recorded_replay_version(replay: &crate::jobs::PlanExecution, version: u64) {
        assert!(replay.replayed);
        assert_eq!(replay.plan_version, version, "recorded plan version");
    }

    /// Assert the runner never ran and the file at `file` is intact.
    fn assert_no_runner_and_file_exists(calls: &AtomicUsize, file: &std::path::Path) {
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
        assert!(file.exists(), "file intact under shifted category");
    }

    /// Assert the stored plan version is exactly `expected` (`context`
    /// labels the version lookup in failure output).
    fn assert_plan_version_after(store: &JobStore, job_id: &str, expected: u64, context: &str) {
        assert_eq!(store.plan_version(job_id).expect(context), expected);
    }

    /// Assert exactly one `plan_executed` audit event was recorded.
    fn assert_plan_executed_once(store: &JobStore) {
        assert_eq!(audit_event_count(store, "plan_executed"), 1);
    }

    /// Assert the audit trail of one finalized execution.
    fn assert_finalize_audit_counts(store: &JobStore) {
        assert_plan_executed_once(store);
        assert!(audit_event_count(store, "execution_item_outcome") >= 1);
    }

    /// The mixed-outcome assertions of
    /// `execution_deletes_only_approved_sufficient_items`.
    fn assert_mixed_execution_outcomes(
        result: &crate::jobs::PlanExecution,
        store: &JobStore,
        calls: &AtomicUsize,
    ) {
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "only the sufficient item runs"
        );
        assert_eq!(outcome(result, "item-safe").status.label(), "deleted");
        let caution = outcome(result, "item-caution");
        assert_eq!(caution.status.label(), "skipped");
        assert_eq!(
            caution.reason.as_deref(),
            Some("pending_local_confirmation")
        );
        let rejected = outcome(result, "item-rejected");
        assert_eq!(rejected.status.label(), "skipped");
        assert_eq!(rejected.reason.as_deref(), Some("rejected"));
        assert_eq!(
            store.list_pending_notifications().expect("pending").len(),
            1
        );
    }

    #[test]
    fn execution_deletes_only_approved_sufficient_items() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let on_disk = |id: &str, category: &str, risk: Risk| {
            item_on_disk(ItemOnDiskSpec {
                id,
                category,
                risk,
                path: &fixture.file,
                root: &fixture.root,
            })
        };
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                on_disk("item-safe", "user-temp", Risk::Safe),
                on_disk("item-caution", "gradle-caches", Risk::Caution),
                on_disk("item-rejected", "user-temp", Risk::Safe),
            ],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(
            &store,
            &job_id,
            vec![
                ("item-safe", DecisionKind::Approve),
                ("item-caution", DecisionKind::Approve),
                ("item-rejected", DecisionKind::Reject),
            ],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");

        assert_mixed_execution_outcomes(&result, &store, &calls);
    }

    fn assert_replay_without_rerun(
        first: &crate::jobs::PlanExecution,
        replay: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
    ) {
        assert!(replay.replayed);
        assert_replay_results_unchanged(first, replay, calls);
    }

    /// Inputs of [`first_and_replay`]: the first execution presents
    /// `version`, the same-key replay presents `replay_version`; the
    /// labels keep each caller's original `expect` messages.
    struct FirstReplaySpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        replay_version: u64,
        runner: &'a CleanRunner,
        first_label: &'a str,
        replay_label: &'a str,
    }

    /// Run the first `exec-1` execution and its same-key replay,
    /// returning both executions (single source for the replay tests).
    fn first_and_replay(
        spec: FirstReplaySpec<'_>,
    ) -> (crate::jobs::PlanExecution, crate::jobs::PlanExecution) {
        let first = execute(ExecuteSpec {
            store: spec.store,
            job_id: spec.job_id,
            version: spec.version,
            key: "exec-1",
            runner: spec.runner,
            min_age_hours: 0,
        })
        .expect(spec.first_label);
        let replay = execute(ExecuteSpec {
            store: spec.store,
            job_id: spec.job_id,
            version: spec.replay_version,
            key: "exec-1",
            runner: spec.runner,
            min_age_hours: 0,
        })
        .expect(spec.replay_label);
        (first, replay)
    }

    #[test]
    fn execution_replay_returns_recorded_results_without_rerunning() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));

        let (first, replay) = first_and_replay(FirstReplaySpec {
            store: &store,
            job_id: &job_id,
            version,
            replay_version: version,
            runner: &runner,
            first_label: "execute",
            replay_label: "replay",
        });
        assert!(!first.replayed);
        assert_replay_without_rerun(&first, &replay, &calls);
    }

    #[test]
    fn stale_plan_execution_deletes_nothing() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));

        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version: 1,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::StalePlan { current_version: 2 }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(fixture.file.exists(), "stale plan must delete nothing");
    }

    #[test]
    fn missing_identity_skips_without_running_removal() {
        let fixture = sandbox_fixture();
        let mut stored = item_on_disk(ItemOnDiskSpec {
            id: "item-1",
            category: "user-temp",
            risk: Risk::Safe,
            path: &fixture.file,
            root: &fixture.root,
        });
        stored.file_identity = None;
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job_from_item(fixture, stored, "user-temp", "Safe");
        let runner = fake_runner(Arc::clone(&calls));

        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("identity_unavailable")
        );
        assert!(fixture.file.exists());
    }

    fn assert_production_deletion(result: &crate::jobs::PlanExecution, fixture: &SandboxFixture) {
        assert_item_status(result, "item-1", "deleted");
        assert_sandbox_survivors(fixture);
    }

    #[test]
    fn production_execution_deletes_sandbox_file_and_canary_survives() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let runner = production_clean_runner_with_journal(Some(journal_dir));

        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_production_deletion(&result, &fixture);
    }

    #[test]
    fn production_execution_skips_replaced_file_by_identity() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        // Replace the file at the same path (different filesystem object).
        let moved = fixture.root.join("moved-away.tmp");
        std::fs::rename(&fixture.file, &moved).expect("move original away");
        std::fs::write(&fixture.file, b"replacement").expect("write replacement");

        let runner = production_clean_runner_with_journal(Some(journal_dir));
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(outcome(&result, "item-1").status.label(), "skipped");
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("identity_changed")
        );
        assert!(fixture.file.exists(), "replacement file must survive");
    }

    #[test]
    fn production_execution_skips_too_recent_by_minimum_age() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let runner = production_clean_runner_with_journal(Some(journal_dir));
        // Execute "now" at the file's own wall-clock moment: a just-written
        // file is far inside a 24h Minimum Age, so moment-of-deletion
        // revalidation must skip it.
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        let result = execute_at(ExecuteAtSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 24,
            now_unix_secs: now_secs,
        })
        .expect("execute");
        assert_eq!(outcome(&result, "item-1").status.label(), "skipped");
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("minimum_age")
        );
        assert!(fixture.file.exists(), "too-recent file must survive");
    }

    #[test]
    fn tier_disabled_at_execution_skips_target_disabled_tier_on_proceeds() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("windows-temp", Risk::Caution, "Caution");
        let runner = fake_runner(Arc::clone(&calls));

        let off = SweeperSettings {
            enable_tier3: false,
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: off,
            before_run_hook: None,
        })
        .expect("execute tier off");
        assert_item_reason(&result, "item-1", "target_disabled");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
        assert!(fixture.file.exists(), "file intact when tier disabled");

        // Execution bumped the version; a fresh execution at the new
        // version with the tier on proceeds (unchanged behavior).
        let version = store.plan_version(&job_id).expect("version");
        let on = SweeperSettings {
            enable_tier3: true,
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            settings: on,
            before_run_hook: None,
        })
        .expect("execute tier on");
        assert_item_status(&result, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn classification_changed_risk_skips_without_running() {
        // Embedded user-temp is Safe; the stored item claims Caution.
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Caution, "Caution");
        let runner = fake_runner(Arc::clone(&calls));
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("classification_changed")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(fixture.file.exists());
    }

    struct CustomFixture {
        // RAII cleanup guard: dropping the fixture removes its whole
        // temp tree (the `tempfile` library's own cleanup; no recursive
        // removal call lives in this codebase, per Gate A).
        _dir: tempfile::TempDir,
        root: std::path::PathBuf,
        file: std::path::PathBuf,
    }

    /// Custom Path roots under `%TEMP%` are protected for selection, so
    /// (like the daemon-settings fixture) this lives under the gitignored
    /// `target-fallback/` tree, built dynamically inside an isolated
    /// `tempdir_in` whose guard cleans up on drop.
    fn custom_fixture() -> CustomFixture {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target-fallback");
        std::fs::create_dir_all(&base).expect("target-fallback base");
        let dir = tempfile::tempdir_in(&base).expect("custom fixture tempdir");
        let root = canonical_stripped(dir.path()).join("CacheRoot");
        std::fs::create_dir_all(&root).expect("root");
        let file = root.join("junk.tmp");
        std::fs::write(&file, b"junk-bytes").expect("write junk");
        CustomFixture {
            _dir: dir,
            root,
            file,
        }
    }

    #[test]
    fn custom_fixture_guard_cleans_up_tree_on_drop() {
        let (root, file) = {
            let fixture = custom_fixture();
            (fixture.root.clone(), fixture.file.clone())
        };
        assert!(
            !root.exists() && !file.exists(),
            "custom fixture tree must be cleaned up on drop: {}",
            root.display()
        );
    }

    #[test]
    fn custom_path_removed_from_settings_skips_present_proceeds() {
        let fixture = custom_fixture();
        let store = JobStore::new_in_memory();
        let root_text = fixture.root.to_string_lossy().into_owned();
        let category = sweeper_core::paths::stable_custom_path_category_id(&root_text);
        let ApprovedDiskJob {
            job_id,
            calls,
            version,
        } = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: &category,
            risk: Risk::Caution,
            rule_risk: "Caution",
        });
        let runner = fake_runner(Arc::clone(&calls));
        let root = fixture.root.to_string_lossy().into_owned();

        // Removed from current settings.custom_paths: skip, no runner.
        let removed = SweeperSettings {
            custom_paths: Vec::new(),
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: removed,
            before_run_hook: None,
        })
        .expect("execute removed");
        assert_item_reason(&result, "item-1", "custom_path_invalid");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            fixture.file.exists(),
            "file intact when custom path removed"
        );

        // Present again: proceeds.
        let version = store.plan_version(&job_id).expect("version");
        let present = SweeperSettings {
            custom_paths: vec![root],
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            settings: present,
            before_run_hook: None,
        })
        .expect("execute present");
        assert_eq!(
            outcome(&result, "item-1").status.label(),
            "deleted",
            "reason: {:?}",
            outcome(&result, "item-1").reason
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn execution_replay_returns_recorded_completed_regardless_of_presented_version() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        // Replay with a wrong (stale) presented version: key+job is the
        // replay identity for a Completed record.
        let (first, replay) = first_and_replay(FirstReplaySpec {
            store: &store,
            job_id: &job_id,
            version,
            replay_version: 999,
            runner: &runner,
            first_label: "first",
            replay_label: "replay regardless of presented version",
        });
        assert_eq!(first.plan_version, version);
        assert_recorded_replay_version(&replay, version);
        assert_replay_results_unchanged(&first, &replay, &calls);
    }

    #[test]
    fn unknown_risk_local_approval_gated_by_allow_delete_unknown() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Unknown,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        // Local approval (notification-center style): agent approve creates
        // a pending item (no trust rule), local resolve approves.
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let pending = store.list_pending_notifications().expect("pending");
        assert_eq!(pending.len(), 1);
        store
            .resolve_pending_notification(crate::jobs::ResolvePendingParams {
                notification_id: &pending[0].notification_id,
                approve: true,
                now_unix_secs: 2100,
            })
            .expect("local approve");
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let denied = SweeperSettings {
            allow_delete_unknown: false,
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: denied,
            before_run_hook: None,
        })
        .expect("execute unknown denied");
        assert_item_status(&result, "item-1", "skipped");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "Unknown gated: no runner");

        let version = store.plan_version(&job_id).expect("version");
        let allowed = SweeperSettings {
            allow_delete_unknown: true,
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            settings: allowed,
            before_run_hook: None,
        })
        .expect("execute unknown allowed");
        // With the setting on, local approval proceeds to classification;
        // the stored Unknown risk disagrees with embedded Safe, so the
        // honest outcome is classification_changed, still no runner call
        // for this fixture category. The sufficient-approval gate itself
        // is proven by the direct agent_approval_sufficient tests.
        assert_item_reason(&result, "item-1", "classification_changed");
    }

    /// Before-run hook standing in for a writer that slipped past the
    /// mid-run mutation block: clears the store's trust rules under a
    /// locked-state mutation (defense in depth).
    fn clear_trust_rules_hook(store: &Arc<JobStore>) -> crate::jobs::BeforeRunHook {
        let hook_store = Arc::clone(store);
        Arc::new(move || {
            use crate::jobs::store::LockedStateContext;
            let _ = hook_store.with_locked_state(
                LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    state.trust_rules.clear();
                    (Ok(()), true)
                },
            );
        })
    }

    #[test]
    fn trust_revoked_between_snapshot_and_run_abandons_with_no_deletions() {
        let fixture = sandbox_fixture();
        let store = std::sync::Arc::new(JobStore::new_in_memory());
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        // Revoke trust AFTER the execution snapshot, via a direct locked
        // mutation standing in for a writer that slipped past the mid-run
        // mutation block (defense in depth).
        let hook = clear_trust_rules_hook(&store);
        let err = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: SweeperSettings::default(),
            before_run_hook: Some(hook),
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::StalePlan {
                current_version: version
            },
            "changed context before run must abort as stale"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "NO deletions on abort");
        assert!(fixture.file.exists());
        // Claim was abandoned: a fresh-key execution at the same version
        // is not blocked (trust restored first via the public API).
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1600);
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("fresh execution after abandon");
        assert_item_status(&result, "item-1", "deleted");
    }

    /// Before-run hook standing in for a grant writer that slipped
    /// past the mid-run mutation block: narrows pairing-1's grants to
    /// the profile name only (job stays visible, its `user-temp` item
    /// falls out of the caller's item scope) under a locked mutation.
    fn narrow_pairing_scope_hook(store: &Arc<JobStore>) -> crate::jobs::BeforeRunHook {
        let hook_store = Arc::clone(store);
        Arc::new(move || {
            use crate::jobs::store::LockedStateContext;
            let _ = hook_store.with_locked_state(
                LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    state
                        .principal_scopes
                        .retain(|s| s.pairing_id != "pairing-1");
                    state.principal_scopes.push(crate::jobs::PrincipalScope {
                        pairing_id: "pairing-1".to_string(),
                        granted_roots: vec!["full".to_string()],
                        granted_projects: Vec::new(),
                        revision: 1,
                    });
                    (Ok(()), true)
                },
            );
        })
    }

    /// Round 3 (#2639): a grant narrowing between the execution
    /// snapshot and removal start (job still visible, item scope
    /// shrinks) aborts as stale with NO deletions — the authorized
    /// item set is revalidated before removal, not just decisions
    /// and trust rules.
    #[test]
    fn grant_narrowed_between_snapshot_and_run_aborts_with_no_deletions() {
        let fixture = sandbox_fixture();
        let store = std::sync::Arc::new(JobStore::new_in_memory());
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let hook = narrow_pairing_scope_hook(&store);
        let err = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: SweeperSettings::default(),
            before_run_hook: Some(hook),
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::StalePlan {
                current_version: version
            },
            "narrowed item authorization must abort as stale"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "NO deletions on abort");
        assert!(fixture.file.exists());
    }

    /// Round 3 (#2637): an unrestricted caller's recorded replay does
    /// not load the report items — an unreadable items file cannot
    /// fail a replay whose results are already durably recorded.
    #[test]
    fn unrestricted_replay_survives_unreadable_items_file() {
        let fixture = sandbox_fixture();
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let first = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("first execution");
        assert_item_status(&first, "item-1", "deleted");

        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        std::fs::write(&items_path, "not-json\n").expect("corrupt items file");
        let replay = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("unrestricted replay survives unreadable items file");
        assert!(replay.replayed);
        assert_item_status(&replay, "item-1", "deleted");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "replay must not re-run removal"
        );
    }

    /// Round 5 (#195): a restricted caller's execution replay rejects a
    /// TRUNCATED report (valid rows short of the committed count) with
    /// `PersistFailed` instead of a successful partial replay — even
    /// when the caller's grants still authorize both items, the missing
    /// row must not read as grant-filtered. Restoring the report makes
    /// the same replay succeed with both recorded outcomes intact and
    /// no removal repeated.
    #[test]
    fn restricted_replay_rejects_truncated_report() {
        let fixture = sandbox_fixture();
        let file2 = fixture.root.join("junk2.tmp");
        std::fs::write(&file2, b"junk2-bytes").expect("write second fixture file");
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                item_on_disk(ItemOnDiskSpec {
                    id: "item-1",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &fixture.file,
                    root: &fixture.root,
                }),
                item_on_disk(ItemOnDiskSpec {
                    id: "item-2",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &file2,
                    root: &fixture.root,
                }),
            ],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(
            &store,
            &job_id,
            vec![
                ("item-1", DecisionKind::Approve),
                ("item-2", DecisionKind::Approve),
            ],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let first = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("first execution");
        assert_eq!(first.results.len(), 2, "both items recorded");
        assert_item_status(&first, "item-1", "deleted");
        assert_item_status(&first, "item-2", "deleted");

        // Restrict pairing-1, but keep grants authorizing BOTH items
        // ("full" covers the job profile, "user-temp" both categories).
        store
            .set_principal_scope(
                crate::jobs::PrincipalScope {
                    pairing_id: "pairing-1".to_string(),
                    granted_roots: vec!["full".to_string(), "user-temp".to_string()],
                    granted_projects: Vec::new(),
                    revision: 1,
                },
                1600,
            )
            .expect("narrow caller scope");

        // Truncate the NDJSON report to its first valid row (committed
        // count is still 2).
        let items_path = JobStore::items_path_for(&path, &job_id).expect("items path");
        let complete_report = std::fs::read_to_string(&items_path).expect("read items file");
        let first_row = complete_report
            .lines()
            .next()
            .expect("first report row")
            .to_string();
        std::fs::write(&items_path, format!("{first_row}\n")).expect("truncate items file");

        let replay = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        });
        assert_eq!(
            replay.err(),
            Some(crate::jobs::DecisionError::PersistFailed),
            "truncated report must reject the restricted replay, never filter silently"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "no removal repeated on the rejected replay"
        );

        // Stored outcomes stay intact: restoring the full report makes
        // the same-key replay succeed with both results, still without
        // re-running removal.
        std::fs::write(&items_path, &complete_report).expect("restore items file");
        let restored = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("replay after report restore");
        assert!(restored.replayed);
        assert_eq!(restored.results.len(), 2, "both recorded outcomes survive");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "replay must not re-run removal"
        );
    }

    #[test]
    fn panicking_runner_abandons_claim_and_returns_actionable_error() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let panicky: CleanRunner = Arc::new(|_items, _opts| panic!("runner boom"));
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &panicky,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::ExecutionFailed,
            "panic must surface as a fixed actionable error"
        );
        // Claim released: fresh-key execution at the same version works.
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("re-run after panic abandon");
        assert_item_status(&result, "item-1", "deleted");
    }

    #[test]
    fn failing_complete_execution_abandons_claim_and_is_rerunnable() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_complete_failures(u32::MAX);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::ExecutionFailed,
            "exhausted complete retries must name recovery"
        );
        store.inject_complete_failures(0);
        // Claim abandonable/re-runnable with the SAME key and version.
        // Outcomes were recorded before completion was attempted, so the
        // re-run replays them instead of re-running removal.
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("same-key re-run after abandon");
        assert!(result.replayed, "recorded outcomes replay, not re-run");
        assert_item_status(&result, "item-1", "deleted");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "removal ran once across both attempts"
        );
    }

    #[test]
    fn failing_abandon_reports_claim_may_still_be_held() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_complete_failures(u32::MAX);
        // Persistent abandon failure: every bounded retry fails, so the
        // honesty contract (claim may still be held) must survive.
        store.inject_abandon_failures(u32::MAX);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::AbandonFailed {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            },
            "failed abandon must not masquerade as a confirmed release"
        );
        // The claim is still held (abandon never landed): a competing
        // claim at the same version is rejected as in progress.
        let competing = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: "exec-other",
            now_unix_secs: 2000,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert_eq!(
            competing.err(),
            Some(crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            })
        );
    }

    #[test]
    fn complete_failure_after_real_deletion_replays_recorded_deleted_outcome() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let runner = production_clean_runner_with_journal(Some(journal_dir));
        store.inject_complete_failures(u32::MAX);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(err, crate::jobs::DecisionError::ExecutionFailed);
        assert!(!fixture.file.exists(), "removal already happened");
        store.inject_complete_failures(0);
        let replay = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("replay after abandon preserves outcome");
        assert!(replay.replayed);
        assert_item_status(&replay, "item-1", "deleted");
    }

    /// The other-root-rule-phase assertions of
    /// `custom_path_shifted_by_removed_earlier_root_skips_under_old_rule`.
    fn assert_shifted_custom_path_skipped(
        result: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
        file: &std::path::Path,
    ) {
        assert_item_status(result, "item-1", "skipped");
        assert_item_reason(result, "item-1", "pending_local_confirmation");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "runner ran only in phase 1"
        );
        assert!(file.exists(), "file must survive the other-root rule");
    }

    /// The stable-id-phase assertions of
    /// `custom_path_shifted_by_removed_earlier_root_skips_under_old_rule`.
    fn assert_unchanged_custom_path_deleted(
        result: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
    ) {
        assert_eq!(
            outcome(result, "item-1").status.label(),
            "deleted",
            "reason: {:?}",
            outcome(result, "item-1").reason
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn custom_path_shifted_by_removed_earlier_root_skips_under_old_rule() {
        let fixture = custom_fixture();
        let store = JobStore::new_in_memory();
        let root_b = fixture.root.to_string_lossy().into_owned();
        let root_a = fixture
            .root
            .parent()
            .expect("parent")
            .join("RemovedRootA")
            .to_string_lossy()
            .into_owned();
        // Stable root-derived ids (round-10 #7): B's category is bound
        // to B itself, and a trust rule allows exactly that id.
        let category_b = sweeper_core::paths::stable_custom_path_category_id(&root_b);
        let category_a = sweeper_core::paths::stable_custom_path_category_id(&root_a);
        let ApprovedDiskJob {
            job_id,
            calls,
            version,
        } = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: &category_b,
            risk: Risk::Caution,
            rule_risk: "Caution",
        });
        let runner = fake_runner(Arc::clone(&calls));

        // Earlier root A removed from the list: B's stable id is
        // UNCHANGED, so B's own grant still binds and B executes.
        let shifted = SweeperSettings {
            custom_paths: vec![root_b.clone()],
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: shifted,
            before_run_hook: None,
        })
        .expect("execute with earlier root removed");
        assert_unchanged_custom_path_deleted(&result, &calls);

        // Only A's rule remains: it must NOT authorize B's item, even
        // with both roots configured again.
        let _ = store.replace_trust_rules(vec![rule(&category_a, "Caution")], 1700);
        let version = store.plan_version(&job_id).expect("version");
        let unchanged = SweeperSettings {
            custom_paths: vec![root_a, root_b],
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-2",
            runner: &runner,
            settings: unchanged,
            before_run_hook: None,
        })
        .expect("execute under other root rule");
        assert_shifted_custom_path_skipped(&result, &calls, &fixture.file);
    }

    #[test]
    fn stale_project_item_executes_when_approved_and_tier3_enabled() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        // Root-style item: the directory itself (path == root) is the item.
        let ApprovedDiskJob {
            job_id,
            calls,
            version,
        } = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.root,
            root: &fixture.root,
            category: "stale-rust-target",
            risk: Risk::Caution,
            rule_risk: "Caution",
        });
        let runner = fake_runner(Arc::clone(&calls));
        let settings = SweeperSettings {
            enable_tier3: true,
            min_age_hours: 0,
            ..Default::default()
        };
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings,
            before_run_hook: None,
        })
        .expect("execute stale project");
        assert_eq!(
            outcome(&result, "item-1").status.label(),
            "deleted",
            "reason: {:?}",
            outcome(&result, "item-1").reason
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn bogus_category_still_skips_unknown_category() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("bogus-category", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute bogus");
        assert_item_reason(&result, "item-1", "unknown_category");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(fixture.file.exists());
    }

    #[test]
    fn startup_sweep_leaves_live_owner_claim_in_progress() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        // Claimed by THIS (live) process, as a GUI execution would be.
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: "exec-live",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("claim");
        store.mark_interrupted_on_startup(3000).expect("sweep");
        // The sweep must not abandon a live owner's claim: a competing
        // claim still sees it in progress.
        let competing = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: "exec-other",
            now_unix_secs: 3001,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert_eq!(
            competing.err(),
            Some(crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }),
            "live owner's claim survives the startup sweep"
        );
        assert!(fixture.file.exists(), "sweep deletes nothing");
    }

    #[test]
    fn startup_sweep_abandons_leftover_in_progress_claims() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: "exec-stuck",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("claim");
        // Simulate a crashed owner (legacy/dead pid): claims from a live
        // process are left running by the sweep (see the live-owner test).
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    for record in &mut state.executions {
                        record.owner_pid = 0;
                    }
                    (Ok(()), true)
                },
            )
            .expect("simulate dead owner");
        store.mark_interrupted_on_startup(3000).expect("sweep");
        assert!(fixture.file.exists(), "sweep deletes nothing");
        // The stale claim is now Abandoned: fresh-key execution proceeds.
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-fresh",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute after sweep");
        assert_item_status(&result, "item-1", "deleted");
    }

    /// Round-13 (#2): the claim-only sweep the GUI runs AT STARTUP
    /// (`AppState::new_default`) reclaims a dead GUI-owned claim so a
    /// reopened GUI — and an MCP retry with the original key — is no
    /// longer blocked, while a LIVE claim stays untouched.
    #[test]
    fn startup_claim_sweep_reclaims_dead_gui_claim_and_spares_live() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            version,
            ..
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        // GUI-owned claim (pairing None), then the GUI "crashes".
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: None,
                expected_plan_version: version,
                idempotency_key: "gui-exec-dead",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("GUI claim");
        mutate_owner_token(&store, Some(0), Some(0));
        // Simulated GUI startup: the claim-only dead-owner sweep.
        store.reclaim_dead_owner_claims().expect("startup sweep");
        // The original key reactivates the reclaimed claim (an MCP or
        // GUI retry after reopening is unblocked).
        let reclaimed = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: None,
            expected_plan_version: version,
            idempotency_key: "gui-exec-dead",
            now_unix_secs: 3000,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert!(
            matches!(reclaimed, Ok(crate::jobs::ExecutionClaim::Claimed { .. })),
            "dead GUI claim must be reclaimed at GUI startup: {reclaimed:?}"
        );
        // That reactivated claim is owned by THIS live process: a
        // further sweep must leave it running.
        store.reclaim_dead_owner_claims().expect("second sweep");
        let competing = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: "exec-other",
            now_unix_secs: 3001,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert_eq!(
            competing.err(),
            Some(crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Gui,
            }),
            "live owner's claim survives the startup sweep"
        );
    }

    /// Mutate every execution record's owner pid/token inside the store
    /// (a stand-in for a crashed owner / a reused pid).
    fn mutate_owner_token(store: &JobStore, pid: Option<u32>, token: Option<u64>) {
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    for record in &mut state.executions {
                        if let Some(pid) = pid {
                            record.owner_pid = pid;
                        }
                        if let Some(token) = token {
                            record.owner_creation_token = token;
                        }
                    }
                    (Ok(()), true)
                },
            )
            .expect("mutate owner identity");
    }

    fn claim_one_execution(store: &JobStore, job_id: &str, version: u64, key: &str) {
        let claim = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: key,
            now_unix_secs: 2000,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert!(
            matches!(claim, Ok(crate::jobs::ExecutionClaim::Claimed { .. })),
            "claim must succeed: {claim:?}"
        );
    }

    #[test]
    fn claim_records_current_process_creation_token() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let version = store.plan_version(&job_id).expect("version");
        claim_one_execution(&store, &job_id, version, "exec-token");
        let expected = sweeper_core::elevation::current_process_creation_token()
            .expect("current token available in tests");
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    assert_eq!(state.executions.len(), 1);
                    assert_eq!(state.executions[0].owner_pid, std::process::id());
                    assert_eq!(state.executions[0].owner_creation_token, expected.get());
                    (Ok(()), false)
                },
            )
            .expect("read claim");
    }

    #[test]
    fn startup_sweep_abandons_claim_when_owner_pid_was_reused() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let version = store.plan_version(&job_id).expect("version");
        claim_one_execution(&store, &job_id, version, "exec-stuck");
        // Same pid, different instance: the owner died and Windows reused
        // the pid for an unrelated process before the daemon started.
        let live_token =
            sweeper_core::elevation::current_process_creation_token().expect("current token");
        mutate_owner_token(&store, None, Some(live_token.get().wrapping_add(1).max(1)));
        store.mark_interrupted_on_startup(3000).expect("sweep");
        let competing = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: "exec-other",
            now_unix_secs: 3001,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert!(
            matches!(competing, Ok(crate::jobs::ExecutionClaim::Claimed { .. })),
            "reused-pid claim must be abandonable: {competing:?}"
        );
    }

    #[test]
    fn startup_sweep_keeps_claim_for_same_owner_instance() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let version = store.plan_version(&job_id).expect("version");
        claim_one_execution(&store, &job_id, version, "exec-live");
        let live_token =
            sweeper_core::elevation::current_process_creation_token().expect("current token");
        mutate_owner_token(&store, Some(std::process::id()), Some(live_token.get()));
        store.mark_interrupted_on_startup(3000).expect("sweep");
        let competing = store.claim_execution(crate::jobs::ClaimExecutionParams {
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            expected_plan_version: version,
            idempotency_key: "exec-other",
            now_unix_secs: 3001,
            lock_deadline: None,
            settings_read_failed: false,
        });
        assert_eq!(
            competing.err(),
            Some(crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }),
            "same-instance owner's claim survives the sweep"
        );
    }

    /// Count records over one exclusive locked read of the store state
    /// (the single locked-readback shape behind the count helpers).
    fn locked_count(
        store: &JobStore,
        label: &str,
        count: impl FnOnce(&crate::jobs::store::JobsState) -> usize,
    ) -> usize {
        let mut total = 0;
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    total = count(state);
                    (Ok(()), false)
                },
            )
            .expect(label);
        total
    }

    /// Number of execution records stored for one job (claim readback).
    fn execution_record_count(store: &JobStore, job_id: &str) -> usize {
        locked_count(store, "read executions", |state| {
            state
                .executions
                .iter()
                .filter(|record| record.job_id == job_id)
                .count()
        })
    }

    fn audit_event_count(store: &JobStore, event: &str) -> usize {
        locked_count(store, "read audit", |state| {
            state.audit.iter().filter(|e| e.event == event).count()
        })
    }

    /// Arrange one approved item whose completion writes keep failing,
    /// then run the first execution: it errors and abandons the claim
    /// with outcomes preserved. Returns the live arrange state.
    fn abandoned_preserved_job() -> (SandboxFixture, JobStore, String, Arc<AtomicUsize>) {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_complete_failures(u32::MAX);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(err, crate::jobs::DecisionError::ExecutionFailed);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran once");
        (fixture, store, job_id, calls)
    }

    fn execute_key(
        store: &JobStore,
        job_id: &str,
        key: &str,
        calls: &Arc<AtomicUsize>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        let runner = fake_runner(Arc::clone(calls));
        let version = store.plan_version(job_id).expect("version");
        execute(ExecuteSpec {
            store,
            job_id,
            version,
            key,
            runner: &runner,
            min_age_hours: 0,
        })
    }

    #[test]
    fn transient_abandon_failure_recovers_without_restart() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_complete_failures(u32::MAX);
        store.inject_abandon_failures(1);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::ExecutionFailed,
            "one transient abandon failure must recover in-process"
        );
        store.inject_complete_failures(0);
        let replay = execute_key(&store, &job_id, "exec-1", &calls).expect("replay");
        assert_preserved_replay(&replay, &calls);
    }

    /// The bookkeeping assertions after a preserved replay finalizes.
    fn assert_preserved_finalize_bookkeeping(
        store: &JobStore,
        job_id: &str,
        version_before: u64,
        replay: &crate::jobs::PlanExecution,
    ) {
        assert!(replay.replayed);
        assert_plan_version_after(store, job_id, version_before + 1, "version after replay");
        assert_finalize_audit_counts(store);
    }

    /// Inputs of [`assert_completed_replay_is_noop`]: the store and job
    /// under test, the plan version before the first replay, the second
    /// (completed) replay result, and the removal-run counter.
    struct CompletedReplayNoopSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version_before: u64,
        again: &'a crate::jobs::PlanExecution,
        calls: &'a AtomicUsize,
    }

    /// The no-repeat assertions of an already-completed replay.
    fn assert_completed_replay_is_noop(spec: CompletedReplayNoopSpec<'_>) {
        assert!(spec.again.replayed);
        assert_plan_version_after(
            spec.store,
            spec.job_id,
            spec.version_before + 1,
            "version after second replay",
        );
        assert_plan_executed_once(spec.store);
        assert_eq!(spec.calls.load(Ordering::SeqCst), 1, "removal ran once");
    }

    #[test]
    fn preserved_replay_finalizes_bookkeeping_before_returning_success() {
        let (_fixture, store, job_id, calls) = abandoned_preserved_job();
        let version_before = store.plan_version(&job_id).expect("version before replay");
        assert_eq!(audit_event_count(&store, "plan_executed"), 0);
        store.inject_complete_failures(0);
        let replay = execute_key(&store, &job_id, "exec-1", &calls).expect("preserved replay");
        assert_preserved_finalize_bookkeeping(&store, &job_id, version_before, &replay);
        // A second replay is an already-completed replay: no repeat
        // bookkeeping, no version bump, removal still ran once.
        let again = execute_key(&store, &job_id, "exec-1", &calls).expect("completed replay");
        assert_completed_replay_is_noop(CompletedReplayNoopSpec {
            store: &store,
            job_id: &job_id,
            version_before,
            again: &again,
            calls: &calls,
        });
    }

    /// The failed-finalize assertions: no version bump, no bookkeeping.
    fn assert_failed_finalize_preserved(store: &JobStore, job_id: &str, version_before: u64) {
        assert_eq!(
            store
                .plan_version(job_id)
                .expect("version after failed replay"),
            version_before,
            "failed finalize must not bump the version"
        );
        assert_eq!(audit_event_count(store, "plan_executed"), 0);
    }

    #[test]
    fn preserved_replay_finalize_failure_errors_and_preserves_outcomes() {
        let (_fixture, store, job_id, calls) = abandoned_preserved_job();
        let version_before = store.plan_version(&job_id).expect("version before replay");
        // Completion writes still fail: the replay must NOT present the
        // preserved results as a completed success.
        let err = execute_key(&store, &job_id, "exec-1", &calls).unwrap_err();
        assert_eq!(err, crate::jobs::DecisionError::ExecutionFailed);
        assert_failed_finalize_preserved(&store, &job_id, version_before);
        // Outcomes survive for the next retry, which finalizes exactly once.
        store.inject_complete_failures(0);
        let replay = execute_key(&store, &job_id, "exec-1", &calls).expect("retry replay");
        assert_preserved_replay(&replay, &calls);
        assert_eq!(
            store.plan_version(&job_id).expect("version after retry"),
            version_before + 1
        );
    }

    /// Assert one execution left the item pending local confirmation and
    /// never invoked the runner.
    fn assert_pending_confirmation(
        result: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
        reason_message: &str,
        calls_message: &str,
    ) {
        assert_eq!(
            outcome(result, "item-1").reason.as_deref(),
            Some("pending_local_confirmation"),
            "{reason_message}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{calls_message}");
    }

    #[test]
    fn pending_item_stays_pending_after_trust_rule_added_until_local_resolution() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        // No trust rule yet: default deny creates the pending notification.
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let first = execute_key(&store, &job_id, "exec-1", &calls).expect("first execute");
        assert_pending_confirmation(&first, &calls, "", "");
        let pending = store
            .list_pending_notifications()
            .expect("pending list")
            .into_iter()
            .find(|p| p.job_id == job_id && p.status.label() == "pending")
            .expect("pending notification created");
        // Trust later allows this category/risk: still not executable
        // while the notification is unresolved (pending is sticky).
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1600);
        let second = execute_key(&store, &job_id, "exec-2", &calls).expect("second execute");
        assert_pending_confirmation(
            &second,
            &calls,
            "unresolved pending must survive a later allowing trust rule",
            "runner must not run",
        );
        // Local approve resolves the stickiness.
        store
            .resolve_pending_notification(crate::jobs::ResolvePendingParams {
                notification_id: &pending.notification_id,
                approve: true,
                now_unix_secs: 1700,
            })
            .expect("local approve");
        let third = execute_key(&store, &job_id, "exec-3", &calls).expect("third execute");
        assert_item_status(&third, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn pending_item_rejected_locally_stays_held_after_trust_rule_added() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let _first = execute_key(&store, &job_id, "exec-1", &calls).expect("first execute");
        let pending = store
            .list_pending_notifications()
            .expect("pending list")
            .into_iter()
            .find(|p| p.job_id == job_id && p.status.label() == "pending")
            .expect("pending notification created");
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1600);
        store
            .resolve_pending_notification(crate::jobs::ResolvePendingParams {
                notification_id: &pending.notification_id,
                approve: false,
                now_unix_secs: 1700,
            })
            .expect("local reject");
        let held = execute_key(&store, &job_id, "exec-2", &calls).expect("execute held");
        assert_item_status(&held, "item-1", "skipped");
        assert_item_reason(&held, "item-1", "rejected");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
    }

    #[test]
    fn same_key_replay_after_restart_sweep_preserves_recorded_outcomes() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_complete_failures(u32::MAX);
        store.inject_abandon_failures(u32::MAX);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert!(
            matches!(err, crate::jobs::DecisionError::AbandonFailed { .. }),
            "persistent abandon failure must surface AbandonFailed, got {err:?}"
        );
        // While the claim is held, retrying with either key is refused.
        assert_eq!(
            execute_key(&store, &job_id, "exec-1", &calls).unwrap_err(),
            crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }
        );
        assert_eq!(
            execute_key(&store, &job_id, "exec-fresh", &calls).unwrap_err(),
            crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Daemon,
            }
        );
        // Restart: the claiming process is gone (legacy dead owner), the
        // startup sweep abandons the claim preserving recorded outcomes,
        // and the ORIGINAL key replays (and finalizes) them.
        store.inject_complete_failures(0);
        store.inject_abandon_failures(0);
        mutate_owner_token(&store, Some(0), Some(0));
        store.mark_interrupted_on_startup(3000).expect("sweep");
        let replay = execute_key(&store, &job_id, "exec-1", &calls).expect("same-key replay");
        assert_preserved_replay(&replay, &calls);
    }

    fn assert_settings_refusal(err: crate::jobs::DecisionError, calls: &AtomicUsize) {
        assert_eq!(err, crate::jobs::DecisionError::SettingsUnavailable);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
    }

    #[test]
    fn settings_read_failure_refuses_fresh_execution_but_not_replay() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        let execute_flagged = |store: &JobStore, key: &str, failed: bool| {
            super::execute_plan(
                store,
                ExecutePlanParams {
                    job_id: &job_id,
                    pairing_id: Some("pairing-1"),
                    expected_plan_version: store.plan_version(&job_id).expect("version"),
                    idempotency_key: key,
                    now_unix_secs: derived_fixture_now_secs(),
                    lock_deadline: None,
                    settings: SweeperSettings {
                        min_age_hours: 0,
                        ..Default::default()
                    },
                    settings_read_failed: failed,
                    runner: &runner,
                    journal_base_dir: None,
                    before_run_hook: None,
                },
            )
        };
        // Fresh execution under a failed settings read: refused before
        // the runner, claim released (same key retries cleanly below).
        let err = execute_flagged(&store, "exec-1", true).unwrap_err();
        assert_settings_refusal(err, &calls);
        let _ = version;
        let done = execute_flagged(&store, "exec-1", false).expect("retry with readable settings");
        assert_item_status(&done, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Replay of the recorded result stays independent of a settings
        // read failure.
        let replay = execute_flagged(&store, "exec-1", true).expect("replay despite settings");
        assert!(replay.replayed);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran once");
    }

    /// Round-13 (#3): a `random_hex` failure while the execution-time
    /// ensure creates a NEW pending notification must surface as
    /// `RandomUnavailable` end-to-end — never collapsed to
    /// `InvalidInput` (which MCP renders as a misleading bad limit).
    /// The claim is abandoned exactly as before (a same-key retry
    /// proceeds), and no removal runs.
    #[test]
    fn random_failure_during_execution_ensure_surfaces_random_unavailable() {
        let SingleApprovedJob {
            fixture,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        // Approval was sufficient at submission (no pending created);
        // revoking the allow rule makes execution newly need one.
        store
            .replace_trust_rules(Vec::new(), 1600)
            .expect("revoke allow rule");
        let runner = fake_runner(Arc::clone(&calls));
        crate::pairing::inject_random_hex_failures(1);
        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::RandomUnavailable,
            "the real cause must surface, not InvalidInput"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no removal may run");
        assert!(fixture.file.exists(), "item must survive");
        // Abandon semantics unchanged: the same key retries cleanly and
        // now creates the pending notification (item skipped pending).
        let retry = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("same-key retry after abandon");
        assert_item_reason(&retry, "item-1", "pending_local_confirmation");
    }

    /// Runner for `delete_syscall_failure_maps_to_failed_not_skipped`:
    /// item-1 opened but its delete syscall failed; item-2 is a genuine
    /// pre-removal minimum-age skip.
    fn delete_syscall_failure_runner(calls: Arc<AtomicUsize>) -> CleanRunner {
        let counting = Arc::clone(&calls);
        Arc::new(move |items, _opts| {
            counting.fetch_add(items.len(), Ordering::SeqCst);
            let result = |item: &ValidatedItem,
                          reason: &str,
                          kind: sweeper_core::remover::ItemOutcomeKind| {
                sweeper_core::remover::ItemCleanResult {
                    id: item.id().to_string(),
                    path: item.path().to_string(),
                    status: "Skipped".to_string(),
                    reason: reason.to_string(),
                    outcome_kind: kind,
                    bytes_deleted: 0,
                }
            };
            Ok(CleanReport {
                items: items
                    .iter()
                    .map(|item| {
                        if item.id() == "item-1" {
                            result(
                                item,
                                "Skipped: delete failed: access denied",
                                sweeper_core::remover::ItemOutcomeKind::AttemptedDeleteFailed,
                            )
                        } else {
                            result(
                                item,
                                "Skipped: newer than minimum age",
                                sweeper_core::remover::ItemOutcomeKind::SkippedOther,
                            )
                        }
                    })
                    .collect(),
                bytes_freed: 0,
                skipped_count: 2,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        })
    }

    struct DeleteSyscallFailureJob {
        _fixture: SandboxFixture,
        store: JobStore,
        job_id: String,
        version: u64,
        calls: Arc<AtomicUsize>,
        runner: CleanRunner,
    }

    /// Arrange phase of `delete_syscall_failure_maps_to_failed_not_skipped`:
    /// two approved on-disk items under one trust rule.
    fn delete_syscall_failure_job() -> DeleteSyscallFailureJob {
        let fixture = sandbox_fixture();
        let second = fixture.root.join("junk-2.tmp");
        std::fs::write(&second, b"junk-bytes-2").expect("write second junk");
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                item_on_disk(ItemOnDiskSpec {
                    id: "item-1",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &fixture.file,
                    root: &fixture.root,
                }),
                item_on_disk(ItemOnDiskSpec {
                    id: "item-2",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &second,
                    root: &fixture.root,
                }),
            ],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(
            &store,
            &job_id,
            vec![
                ("item-1", DecisionKind::Approve),
                ("item-2", DecisionKind::Approve),
            ],
        );
        let version = store.plan_version(&job_id).expect("version");
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = delete_syscall_failure_runner(Arc::clone(&calls));
        DeleteSyscallFailureJob {
            _fixture: fixture,
            store,
            job_id,
            version,
            calls,
            runner,
        }
    }

    /// Assert phase of `delete_syscall_failure_maps_to_failed_not_skipped`:
    /// the delete-syscall failure maps to Failed/`delete_failed`; the
    /// genuine minimum-age skip stays Skipped.
    fn assert_delete_syscall_failure_outcomes(
        result: &crate::jobs::PlanExecution,
        calls: &AtomicUsize,
    ) {
        assert_item_status(result, "item-1", "failed");
        assert_item_reason(result, "item-1", "delete_failed");
        assert_item_status(result, "item-2", "skipped");
        assert_item_reason(result, "item-2", "minimum_age");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// Round-13 (#6): a remover result that OPENED the item but failed
    /// the delete syscall (`Skipped: delete failed: ...`, e.g.
    /// ACCESS_DENIED) is an attempted deletion that FAILED — it must
    /// surface as `Failed` with the fixed `delete_failed` code, while
    /// genuine pre-removal policy skips (minimum age) stay `Skipped`.
    #[test]
    fn delete_syscall_failure_maps_to_failed_not_skipped() {
        let setup = delete_syscall_failure_job();
        let result = execute(ExecuteSpec {
            store: &setup.store,
            job_id: &setup.job_id,
            version: setup.version,
            key: "exec-1",
            runner: &setup.runner,
            min_age_hours: 0,
        })
        .expect("plan completes");
        assert_delete_syscall_failure_outcomes(&result, &setup.calls);
    }

    /// Round-15 (#5): a Link Point skip whose PATH contains the words
    /// "delete failed" (a child named `delete failed cache`) must stay
    /// `Skipped` — the bridge maps by structured outcome kind, never by
    /// substring-matching free-text reasons. The companion item carries
    /// a genuine attempted-delete failure and must stay `Failed`.
    #[test]
    fn link_point_named_delete_failed_cache_maps_to_skipped() {
        let setup = delete_syscall_failure_job();
        let runner: CleanRunner = Arc::new(|items, _opts| {
            let result = |item: &ValidatedItem,
                          reason: &str,
                          kind: sweeper_core::remover::ItemOutcomeKind| {
                sweeper_core::remover::ItemCleanResult {
                    id: item.id().to_string(),
                    path: item.path().to_string(),
                    status: "Skipped".to_string(),
                    reason: reason.to_string(),
                    outcome_kind: kind,
                    bytes_deleted: 0,
                }
            };
            Ok(CleanReport {
                items: items
                    .iter()
                    .map(|item| {
                        if item.id() == "item-1" {
                            result(
                                item,
                                "Skipped: queued directory became a link point \
                                 during contents clean: C:\\cache\\delete failed cache",
                                sweeper_core::remover::ItemOutcomeKind::SkippedOther,
                            )
                        } else {
                            result(
                                item,
                                "Skipped: delete failed: access denied",
                                sweeper_core::remover::ItemOutcomeKind::AttemptedDeleteFailed,
                            )
                        }
                    })
                    .collect(),
                bytes_freed: 0,
                skipped_count: 2,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        });
        let result = execute(ExecuteSpec {
            store: &setup.store,
            job_id: &setup.job_id,
            version: setup.version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("plan completes");
        assert_item_status(&result, "item-1", "skipped");
        assert_item_reason(&result, "item-1", "link_point");
        assert_item_status(&result, "item-2", "failed");
        assert_item_reason(&result, "item-2", "delete_failed");
    }

    /// Round-20 (MAJOR-1): a partial-contents result (some siblings
    /// deleted, bytes accounted) whose kind is AttemptedDeleteFailed
    /// maps to Failed/`delete_failed` at the bridge — never Deleted.
    #[test]
    fn partial_attempted_delete_failure_maps_to_failed() {
        let result = sweeper_core::remover::ItemCleanResult {
            id: "item-1".to_string(),
            path: "fixture.tmp".to_string(),
            status: "Skipped".to_string(),
            reason: "Skipped: delete failed: access denied (os error 5)".to_string(),
            outcome_kind: sweeper_core::remover::ItemOutcomeKind::AttemptedDeleteFailed,
            bytes_deleted: 42,
        };
        let mapped = map_clean_outcome(&result);
        assert_eq!(mapped.status.label(), "failed");
        assert_eq!(mapped.reason.as_deref(), Some("delete_failed"));
    }

    struct LostSavedSettings {
        _dir: tempfile::TempDir,
        settings_path: std::path::PathBuf,
        saved: SweeperSettings,
        sampled: sweeper_core::settings::SanitizedSettings,
    }

    /// Arrange phase of `lost_saved_settings_refuse_fresh_execution_on_both_paths`:
    /// settings saved at 168h Minimum Age (writing the initialization
    /// marker), then the settings file lost (renamed; Gate A bans
    /// `remove_file` in these crates, tests included) while the marker
    /// stays beside it, sampled through the untrusted loader.
    fn arrange_lost_saved_settings() -> LostSavedSettings {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings_path = dir.path().join("settings.json");
        let saved = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        sweeper_core::settings::persist_settings_json(&settings_path, &saved)
            .expect("save settings (writes the initialization marker)");
        std::fs::rename(&settings_path, dir.path().join("settings.json.lost"))
            .expect("lose the settings file");
        let sampled = SweeperSettings::load_untrusted(&settings_path);
        LostSavedSettings {
            _dir: dir,
            settings_path,
            saved,
            sampled,
        }
    }

    /// Explicit reset of [`arrange_lost_saved_settings`]: saving the
    /// settings again restores execution; returns the restored sample.
    fn restore_lost_saved_settings(
        lost: &LostSavedSettings,
    ) -> sweeper_core::settings::SanitizedSettings {
        sweeper_core::settings::persist_settings_json(&lost.settings_path, &lost.saved)
            .expect("restore settings");
        SweeperSettings::load_untrusted(&lost.settings_path)
    }

    /// Assert the lost-settings sample warned.
    fn assert_lost_settings_warned(sampled: &sweeper_core::settings::SanitizedSettings) {
        assert!(
            !sampled.warnings.is_empty(),
            "loss of saved settings must warn: {:?}",
            sampled.warnings
        );
    }

    /// Assert the restored-settings sample loaded clean.
    fn assert_restored_settings_load_clean(restored: &sweeper_core::settings::SanitizedSettings) {
        assert!(restored.warnings.is_empty(), "restored settings load clean");
    }

    /// Assert both entry paths refuse fresh execution on lost saved
    /// settings with zero remover calls.
    fn assert_lost_saved_settings_refuse_both(
        daemon: Result<crate::jobs::PlanExecution, crate::jobs::DecisionError>,
        gui: Result<crate::jobs::PlanExecution, crate::jobs::DecisionError>,
        calls: &AtomicUsize,
    ) {
        assert_eq!(
            daemon.err(),
            Some(crate::jobs::DecisionError::SettingsUnavailable),
            "daemon path must refuse on lost saved settings"
        );
        assert_eq!(
            gui.err(),
            Some(crate::jobs::DecisionError::SettingsUnavailable),
            "GUI path must refuse on lost saved settings"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
    }

    /// Assert the restored execution ran fresh: no replayed claim was
    /// left behind by the refusals, and the remover ran exactly once.
    fn assert_restored_execution(done: &crate::jobs::PlanExecution, calls: &AtomicUsize) {
        assert!(!done.replayed, "refusals must leave no claim behind");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "restored execution must run the remover once: {:?}",
            done.results
        );
    }

    /// Round-13 (#1): settings SAVED (168h Minimum Age) and then LOST
    /// (file removed, initialization marker remains) must refuse FRESH
    /// execution on BOTH entry paths — the daemon sample and the GUI
    /// fresh sample both derive `settings_read_failed` from the same
    /// core loader — with ZERO remover calls, until settings are
    /// restored (the explicit reset). A never-initialized missing file
    /// still executes on defaults with no warning (round-10 #6).
    #[test]
    fn lost_saved_settings_refuse_fresh_execution_on_both_paths() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        let lost = arrange_lost_saved_settings();
        assert_lost_settings_warned(&lost.sampled);
        let execute_lost = |pairing_id: Option<&str>| {
            execute_call(ExecuteCallSpec {
                store: &store,
                job_id: &job_id,
                pairing_id,
                version,
                key: "exec-1",
                settings: lost.sampled.settings.clone(),
                settings_read_failed: !lost.sampled.warnings.is_empty(),
                runner: &runner,
                before_run_hook: None,
                now_unix_secs: derived_fixture_now_secs(),
            })
        };
        // Daemon path (paired principal) and GUI path (local user):
        // both refuse, neither runs the remover.
        assert_lost_saved_settings_refuse_both(
            execute_lost(Some("pairing-1")),
            execute_lost(None),
            &calls,
        );
        // Explicit reset: saving settings again restores execution
        // (same key, no claim was left behind by the refusals).
        let restored = restore_lost_saved_settings(&lost);
        assert_restored_settings_load_clean(&restored);
        let done = execute_call(ExecuteCallSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: Some("pairing-1"),
            version,
            key: "exec-1",
            settings: restored.settings.clone(),
            settings_read_failed: !restored.warnings.is_empty(),
            runner: &runner,
            before_run_hook: None,
            now_unix_secs: derived_fixture_now_secs(),
        })
        .expect("restored settings execute fresh");
        assert_restored_execution(&done, &calls);
    }

    /// Round-13 (#5): the request deadline expires DURING removal
    /// (claim taken in time, remover slow). Settlement after removal
    /// must NOT reuse that expired deadline — it runs under its own
    /// bounded budget, so the recorded outcomes complete terminally
    /// instead of stranding the claim `InProgress`/`Abandoned` after
    /// files were already deleted. (The caller deadline still governs
    /// claims and preserved-replay finalization — round-10 #11.)
    #[test]
    fn expired_request_deadline_does_not_block_settlement_after_removal() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        // Remover outlives the request deadline below.
        let runner = counting_runner(Arc::clone(&calls), std::time::Duration::from_millis(300));
        let execute = |deadline: Option<std::time::Instant>| {
            super::execute_plan(
                &store,
                ExecutePlanParams {
                    job_id: &job_id,
                    pairing_id: Some("pairing-1"),
                    expected_plan_version: version,
                    idempotency_key: "exec-1",
                    now_unix_secs: derived_fixture_now_secs(),
                    lock_deadline: deadline,
                    settings: SweeperSettings {
                        min_age_hours: 0,
                        ..Default::default()
                    },
                    settings_read_failed: false,
                    runner: &runner,
                    journal_base_dir: None,
                    before_run_hook: None,
                },
            )
        };
        let started = std::time::Instant::now();
        let done = execute(Some(started + std::time::Duration::from_millis(75)))
            .expect("settlement completes under its own bounded budget");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "settlement stays bounded"
        );
        assert_item_status(&done, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran exactly once");
        // Terminal: the same key now replays the COMPLETED result
        // without re-running removal.
        let replay = execute(None).expect("completed replay");
        assert!(replay.replayed);
        assert_item_status(&replay, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "replay re-runs no removal");
    }

    /// Round-10 #10: preserved-replay finalization of A must REFUSE while
    /// a fresh key B holds a live claim at the same version (no
    /// bookkeeping mutation); once B is terminal, A finalizes normally.
    #[test]
    fn preserved_replay_finalize_refuses_while_another_key_holds_live_claim() {
        let (_fixture, store, job_id, calls) = abandoned_preserved_job();
        store.inject_complete_failures(0);
        let version = store.plan_version(&job_id).expect("version");
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: "exec-b",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("B claims the plan");
        let err = execute_key(&store, &job_id, "exec-1", &calls).unwrap_err();
        assert!(
            matches!(err, crate::jobs::DecisionError::ExecutionInProgress { .. }),
            "finalize must refuse under B live claim, got {err:?}"
        );
        assert_eq!(
            store.plan_version(&job_id).expect("version after refusal"),
            version,
            "refused finalize must not bump the version"
        );
        assert_eq!(audit_event_count(&store, "plan_executed"), 0);
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    let a = state
                        .executions
                        .iter()
                        .find(|r| r.idempotency_key == "exec-1")
                        .expect("A record");
                    assert_eq!(
                        a.state,
                        crate::jobs::decisions::ExecutionState::Abandoned,
                        "A stays abandoned with outcomes preserved"
                    );
                    assert_eq!(a.results.len(), 1);
                    (Ok(()), false)
                },
            )
            .expect("read A record");
        // B terminal (abandoned): A replay now finalizes exactly once.
        store
            .abandon_execution(crate::jobs::AbandonExecutionParams {
                job_id: &job_id,
                pairing_id: "pairing-1",
                idempotency_key: "exec-b",
                lock_deadline: None,
            })
            .expect("abandon B");
        let replay = execute_key(&store, &job_id, "exec-1", &calls).expect("A finalize after B");
        assert!(replay.replayed);
        assert_eq!(
            store.plan_version(&job_id).expect("version after finalize"),
            version + 1
        );
    }

    /// Round-10 #11: finalization must carry the caller's lock deadline;
    /// an already-expired deadline fails closed with NO partial
    /// bookkeeping (record stays Abandoned, version/audit unchanged).
    #[test]
    fn finalize_with_expired_lock_deadline_fails_closed_without_bookkeeping() {
        let (_fixture, store, job_id, _calls) = abandoned_preserved_job();
        store.inject_complete_failures(0);
        let version_before = store.plan_version(&job_id).expect("version before");
        let expired = std::time::Instant::now() - std::time::Duration::from_secs(1);
        let err = store
            .finalize_preserved_execution(crate::jobs::CompleteExecutionParams {
                job_id: job_id.clone(),
                pairing_id: "pairing-1".to_string(),
                idempotency_key: "exec-1".to_string(),
                results: Vec::new(),
                now_unix_secs: 3000,
                lock_deadline: Some(expired),
            })
            .unwrap_err();
        assert_eq!(err, crate::jobs::DecisionError::PersistFailed);
        assert_eq!(
            store.plan_version(&job_id).expect("version after"),
            version_before,
            "expired-deadline finalize must not bump the version"
        );
        assert_eq!(audit_event_count(&store, "plan_executed"), 0);
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    let a = state
                        .executions
                        .iter()
                        .find(|r| r.idempotency_key == "exec-1")
                        .expect("A record");
                    assert_eq!(a.state, crate::jobs::decisions::ExecutionState::Abandoned);
                    (Ok(()), false)
                },
            )
            .expect("read A record");
    }

    /// Round-15 (#3): the jobs lock is held for 300ms starting just
    /// before settlement (the runner installs the hold). The outcome
    /// checkpoint's 250ms lock budget expires, but completion must still
    /// get its OWN bounded window and record the result — one step's
    /// lock wait must never exhaust every settlement step.
    #[test]
    fn settlement_lock_hold_spanning_checkpoint_does_not_exhaust_completion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let fixture = sandbox_fixture();
        let approved = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: "user-temp",
            risk: Risk::Safe,
            rule_risk: "Safe",
        });
        let runner: CleanRunner = {
            let calls = Arc::clone(&approved.calls);
            let lock_path = path.clone();
            Arc::new(move |items, _opts| {
                calls.fetch_add(items.len(), Ordering::SeqCst);
                let lock = crate::pairing::acquire_file_lock(&lock_path, true, None)
                    .expect("runner holds jobs lock");
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    drop(lock);
                });
                Ok(deleted_report(items))
            })
        };
        let done = execute(ExecuteSpec {
            store: &store,
            job_id: &approved.job_id,
            version: approved.version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("completion succeeds in its own settlement window");
        assert_item_status(&done, "item-1", "deleted");
    }

    /// Round-15 (#4) + round-16 (#2) + round-17: after removal ran, a
    /// failed outcome checkpoint plus failed completion must never
    /// settle into a re-runnable Abandoned claim. The FIRST attempt
    /// already surfaces the distinct TERMINAL `OutcomesUnrecorded`
    /// (round-17: immediately, not only on retry), every same-key
    /// retry returns it too (never the retryable `ExecutionFailed`),
    /// and the runner never runs a second time.
    #[test]
    fn failed_checkpoint_after_removal_never_reruns_removal_on_retry() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store.inject_outcome_failures(u32::MAX);
        store.inject_complete_failures(u32::MAX);
        let attempt = |runner: &CleanRunner| {
            execute(ExecuteSpec {
                store: &store,
                job_id: &job_id,
                version,
                key: "exec-1",
                runner,
                min_age_hours: 0,
            })
        };
        let first = attempt(&runner);
        assert_eq!(
            first.err(),
            Some(crate::jobs::DecisionError::OutcomesUnrecorded),
            "checkpoint+completion failure surfaces the terminal error on the first attempt (round-17)",
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran once");
        store.inject_outcome_failures(0);
        store.inject_complete_failures(0);
        let retry = attempt(&runner);
        assert_eq!(
            retry.err(),
            Some(crate::jobs::DecisionError::OutcomesUnrecorded),
            "removal-ran claim without a recorded checkpoint is terminally unreplayable"
        );
        let retry_again = attempt(&runner);
        assert_eq!(
            retry_again.err(),
            Some(crate::jobs::DecisionError::OutcomesUnrecorded),
            "terminal kind returns on every same-key retry"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "same-key retry must never re-run removal"
        );
    }

    /// Round-18 (CR 4892604031): a no-removal plan (empty here, so no
    /// candidates and no removal-started marker) whose checkpoint and
    /// completion writes both exhaust must surface the RETRYABLE
    /// `ExecutionFailed`, not the terminal `OutcomesUnrecorded` reserved
    /// for removal-started claims. A same-key retry after recovery
    /// re-executes and completes empty; the runner never runs.
    #[test]
    fn no_removal_checkpoint_failure_stays_retryable_on_same_key_retry() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, "pairing-1", Vec::new());
        let version = store.plan_version(&job_id).expect("version");
        let invocations = Arc::new(AtomicUsize::new(0));
        let runner: CleanRunner = {
            let invocations = Arc::clone(&invocations);
            Arc::new(move |items, _opts| {
                invocations.fetch_add(1, Ordering::SeqCst);
                Ok(deleted_report(items))
            })
        };
        let attempt = |runner: &CleanRunner| {
            execute(ExecuteSpec {
                store: &store,
                job_id: &job_id,
                version,
                key: "exec-empty-unrecorded",
                runner,
                min_age_hours: 0,
            })
        };
        store.inject_outcome_failures(u32::MAX);
        store.inject_complete_failures(u32::MAX);
        let first = attempt(&runner);
        assert_eq!(
            first.err(),
            Some(crate::jobs::DecisionError::ExecutionFailed),
            "no-removal settlement failure stays retryable (round-18)",
        );
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            0,
            "runner must never run when no candidates exist"
        );
        store.inject_outcome_failures(0);
        store.inject_complete_failures(0);
        let retry = attempt(&runner).expect("no-removal retry completes after recovery");
        assert!(retry.results.is_empty());
        assert_eq!(invocations.load(Ordering::SeqCst), 0);
    }

    struct EmptyPlanReplaySpec<'a> {
        retry: &'a crate::jobs::PlanExecution,
        invocations: &'a AtomicUsize,
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
    }

    /// Assert an empty-plan checkpoint replay: recorded replay, no
    /// results, recorded version, runner never ran, one version bump.
    fn assert_empty_plan_replay(spec: EmptyPlanReplaySpec<'_>) {
        assert!(
            spec.retry.replayed,
            "empty checkpoint must replay, not re-execute"
        );
        assert!(spec.retry.results.is_empty());
        assert_eq!(spec.retry.plan_version, spec.version);
        assert_eq!(
            spec.invocations.load(Ordering::SeqCst),
            0,
            "runner must never run for an empty plan"
        );
        assert_eq!(
            spec.store.plan_version(spec.job_id).expect("version after"),
            spec.version + 1,
            "finalizing the empty replay bumps the version once"
        );
    }

    /// Round-16 (#3): a zero-item plan whose EMPTY outcome checkpoint
    /// was recorded before completion failed must replay as
    /// completed-empty on same-key retry. Checkpoint presence (not
    /// result count) is the recorded-result signal; the runner never
    /// runs for an empty plan.
    #[test]
    fn empty_plan_checkpoint_replays_completed_empty_on_same_key_retry() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, "pairing-1", Vec::new());
        let version = store.plan_version(&job_id).expect("version");
        let invocations = Arc::new(AtomicUsize::new(0));
        let runner: CleanRunner = {
            let invocations = Arc::clone(&invocations);
            Arc::new(move |items, _opts| {
                invocations.fetch_add(1, Ordering::SeqCst);
                Ok(deleted_report(items))
            })
        };
        let attempt = |runner: &CleanRunner| {
            execute(ExecuteSpec {
                store: &store,
                job_id: &job_id,
                version,
                key: "exec-empty",
                runner,
                min_age_hours: 0,
            })
        };
        store.inject_complete_failures(u32::MAX);
        let first = attempt(&runner);
        assert!(first.is_err(), "failed completion must surface: {first:?}");
        store.inject_complete_failures(0);
        let retry = attempt(&runner).expect("empty checkpoint replays completed-empty");
        assert_empty_plan_replay(EmptyPlanReplaySpec {
            retry: &retry,
            invocations: &invocations,
            store: &store,
            job_id: &job_id,
            version,
        });
    }

    /// Round-16 (#4): the pre-removal marker write obeys the REQUEST
    /// lock deadline. The hook holds the jobs lock past that deadline;
    /// the marker must fail closed before any deletion (runner never
    /// invoked) instead of taking a fresh lock window and proceeding.
    #[test]
    fn expired_request_deadline_before_removal_marker_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let fixture = sandbox_fixture();
        let approved = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: "user-temp",
            risk: Risk::Safe,
            rule_risk: "Safe",
        });
        let runner = fake_runner(Arc::clone(&approved.calls));
        let lock_held = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_path = path.clone();
        let hook: crate::jobs::BeforeRunHook = {
            let lock_held = Arc::clone(&lock_held);
            Arc::new(move || {
                let holder_path = hook_path.clone();
                let held = Arc::clone(&lock_held);
                std::thread::spawn(move || {
                    let _lock = crate::pairing::acquire_file_lock(&holder_path, true, None)
                        .expect("hook holds jobs lock");
                    held.store(true, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(600));
                });
                for _ in 0..500 {
                    if lock_held.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(120);
        let err = super::execute_plan(
            &store,
            ExecutePlanParams {
                job_id: &approved.job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: approved.version,
                idempotency_key: "exec-deadline",
                now_unix_secs: derived_fixture_now_secs(),
                lock_deadline: Some(deadline),
                settings: SweeperSettings {
                    min_age_hours: 0,
                    ..Default::default()
                },
                settings_read_failed: false,
                runner: &runner,
                journal_base_dir: None,
                before_run_hook: Some(hook),
            },
        )
        .expect_err("expired request deadline must fail the marker write closed");
        assert_eq!(err, crate::jobs::DecisionError::PersistFailed);
        assert_eq!(
            approved.calls.load(Ordering::SeqCst),
            0,
            "runner must not run when the marker write fails closed"
        );
    }

    /// Round-10 #12: reopening the GUI recovers a DEAD GUI-owned claim
    /// without a daemon restart — the GUI execute path sweeps dead-owner
    /// claims before claiming.
    #[test]
    fn gui_execute_reclaims_dead_gui_claim_without_daemon_restart() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        // A GUI claim whose owner then died (legacy dead pid/token 0).
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: None,
                expected_plan_version: version,
                idempotency_key: "gui-dead",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("GUI claim");
        mutate_owner_token(&store, Some(0), Some(0));
        let result = execute_call(ExecuteCallSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: None,
            version,
            key: "gui-fresh",
            settings: SweeperSettings {
                min_age_hours: 0,
                ..Default::default()
            },
            settings_read_failed: false,
            runner: &runner,
            before_run_hook: None,
            now_unix_secs: derived_fixture_now_secs(),
        })
        .expect("dead GUI claim must be reclaimable via the GUI path");
        assert_item_status(&result, "item-1", "deleted");
    }

    /// Round-10 #12 guard: a LIVE GUI claim still blocks GUI execution.
    #[test]
    fn gui_execute_still_blocked_by_live_gui_claim() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &job_id,
                pairing_id: None,
                expected_plan_version: version,
                idempotency_key: "gui-live",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("live GUI claim");
        let err = execute_call(ExecuteCallSpec {
            store: &store,
            job_id: &job_id,
            pairing_id: None,
            version,
            key: "gui-fresh",
            settings: SweeperSettings {
                min_age_hours: 0,
                ..Default::default()
            },
            settings_read_failed: false,
            runner: &runner,
            before_run_hook: None,
            now_unix_secs: derived_fixture_now_secs(),
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::ExecutionInProgress {
                owner_kind: crate::jobs::ClaimOwnerKind::Gui,
            }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
    }

    /// File-backed arrange phase of the deferred-retry test: a daemon
    /// jobs store on disk, a sandbox fixture, and the approved disk job
    /// claimed later under the daemon key.
    struct DaemonClaimArrange {
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        store: JobStore,
        _fixture: SandboxFixture,
        approved: ApprovedDiskJob,
    }

    fn daemon_claim_arrange() -> DaemonClaimArrange {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let store = JobStore::with_path(path.clone());
        let fixture = sandbox_fixture();
        let approved = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: "user-temp",
            risk: Risk::Safe,
            rule_risk: "Safe",
        });
        DaemonClaimArrange {
            _dir: dir,
            path,
            store,
            _fixture: fixture,
            approved,
        }
    }

    /// Claim the daemon execution, rewrite its owner identity to the
    /// dead stand-in, and hold the jobs file lock while the startup
    /// sweep defers. Returns the held lock handle.
    fn claim_daemon_and_hold_jobs_lock(arrange: &DaemonClaimArrange) -> std::fs::File {
        arrange
            .store
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id: &arrange.approved.job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: arrange.approved.version,
                idempotency_key: "mcp-exec",
                now_unix_secs: 2000,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("daemon claim");
        mutate_owner_token(&arrange.store, Some(0), Some(0));
        let held =
            crate::pairing::acquire_file_lock(&arrange.path, true, None).expect("hold jobs lock");
        assert!(
            crate::startup_claim_sweep(&arrange.store).is_err(),
            "startup sweep must defer while the lock is held past its budget"
        );
        held
    }

    /// Run the bounded background retry beside the held lock, then
    /// release the lock so the retry can reclaim the dead claim.
    fn run_deferred_background_retry(store: JobStore, held: std::fs::File) -> Arc<JobStore> {
        let store = Arc::new(store);
        let handle = crate::schedule_deferred_startup_sweep(Arc::clone(&store))
            .expect("background retry thread spawns");
        std::thread::sleep(std::time::Duration::from_millis(700));
        drop(held);
        let recovered = handle
            .join()
            .expect("retry thread finishes within its bound");
        assert!(recovered, "bounded retry reclaims once the lock frees");
        store
    }

    /// Assert the daemon claim record was reclaimed as abandoned.
    fn assert_dead_claim_reclaimed(store: &JobStore) {
        store
            .with_locked_state(
                crate::jobs::store::LockedStateContext {
                    exclusive: true,
                    lock_deadline: None,
                },
                |state| {
                    let record = state
                        .executions
                        .iter()
                        .find(|r| r.idempotency_key == "mcp-exec")
                        .expect("claim record");
                    assert_eq!(
                        record.state,
                        crate::jobs::decisions::ExecutionState::Abandoned,
                        "dead claim reclaimed by the background retry"
                    );
                    (Ok(()), false)
                },
            )
            .expect("read reclaimed record");
    }

    /// Assert the original-key MCP retry executed fresh and deleted
    /// the single item exactly once.
    fn assert_mcp_retry_deleted(result: &crate::jobs::PlanExecution, calls: &AtomicUsize) {
        assert!(!result.replayed);
        assert_item_status(result, "item-1", "deleted");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// Round-16 (#5): with the jobs lock held past the startup sweep's
    /// 250ms budget, the sweep defers — but a bounded background retry
    /// reclaims the confirmed-dead claim once the lock frees, so a
    /// later MCP (daemon) retry with the ORIGINAL key proceeds without
    /// any GUI action. Live claims stay untouched (tri-state sweep).
    #[test]
    fn deferred_startup_sweep_background_retry_reclaims_dead_claim_for_mcp_retry() {
        let arrange = daemon_claim_arrange();
        let runner = fake_runner(Arc::clone(&arrange.approved.calls));
        let held = claim_daemon_and_hold_jobs_lock(&arrange);
        let store = run_deferred_background_retry(arrange.store, held);
        assert_dead_claim_reclaimed(&store);
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &arrange.approved.job_id,
            version: arrange.approved.version,
            key: "mcp-exec",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("MCP original-key retry proceeds after background reclaim");
        assert_mcp_retry_deleted(&result, &arrange.approved.calls);
    }

    /// Round-10 #5: a fresh execution under unfaithful settings must be
    /// refused BEFORE any claim record is committed — no claim may be
    /// left behind for the refusal to release.
    #[test]
    fn settings_failure_refuses_before_any_claim_record_is_created() {
        let SingleApprovedJob {
            fixture: _sandbox,
            store,
            job_id,
            calls,
            version,
        } = single_approved_job("user-temp", Risk::Safe, "Safe");
        let runner = fake_runner(Arc::clone(&calls));
        let err = super::execute_plan(
            &store,
            ExecutePlanParams {
                job_id: &job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: version,
                idempotency_key: "exec-1",
                now_unix_secs: derived_fixture_now_secs(),
                lock_deadline: None,
                settings: SweeperSettings {
                    min_age_hours: 0,
                    ..Default::default()
                },
                settings_read_failed: true,
                runner: &runner,
                journal_base_dir: None,
                before_run_hook: None,
            },
        )
        .unwrap_err();
        assert_settings_refusal(err, &calls);
        assert_eq!(
            execution_record_count(&store, &job_id),
            0,
            "settings refusal must not leave a claim record behind"
        );
    }

    /// Round-10 #7 migration: a LEGACY positional `custom-path-N` stored
    /// category fails closed after the stable-id migration — the old
    /// positional grant must not transfer to whichever root now holds
    /// that position, even when the settings list is unchanged.
    #[test]
    fn legacy_positional_custom_path_category_fails_closed() {
        let fixture = custom_fixture();
        let store = JobStore::new_in_memory();
        let ApprovedDiskJob {
            job_id,
            calls,
            version,
        } = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: "custom-path-2",
            risk: Risk::Caution,
            rule_risk: "Caution",
        });
        let runner = fake_runner(Arc::clone(&calls));
        let root_b = fixture.root.to_string_lossy().into_owned();
        let root_a = fixture
            .root
            .parent()
            .expect("parent")
            .join("RemovedRootA")
            .to_string_lossy()
            .into_owned();
        let result = execute_full(ExecuteFullSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            settings: SweeperSettings {
                custom_paths: vec![root_a, root_b],
                ..Default::default()
            },
            before_run_hook: None,
        })
        .expect("execute legacy-category item");
        assert_item_status(&result, "item-1", "skipped");
        assert_item_reason(&result, "item-1", "category_changed");
        assert_no_runner_and_file_exists(&calls, &fixture.file);
    }

    /// Round-10 #8 preservation: re-executing items that are ALREADY
    /// pending keeps the identical outcomes and notification set (the
    /// single-pass pending path must not duplicate or drop anything).
    #[test]
    fn already_pending_items_keep_identical_outcomes_on_reexecution() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                item_on_disk(ItemOnDiskSpec {
                    id: "item-1",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &fixture.file,
                    root: &fixture.root,
                }),
                item_on_disk(ItemOnDiskSpec {
                    id: "item-2",
                    category: "user-temp",
                    risk: Risk::Safe,
                    path: &fixture.canary,
                    root: &fixture.root,
                }),
            ],
        );
        // No trust rule: agent approvals are insufficient, so both items
        // become (and stay) pending local confirmation.
        decide(
            &store,
            &job_id,
            vec![
                ("item-1", DecisionKind::Approve),
                ("item-2", DecisionKind::Approve),
            ],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let first = execute_key(&store, &job_id, "exec-1", &calls).expect("first execute");
        assert_item_reason(&first, "item-1", "pending_local_confirmation");
        assert_item_reason(&first, "item-2", "pending_local_confirmation");
        let second = execute_key(&store, &job_id, "exec-2", &calls).expect("second execute");
        assert_item_reason(&second, "item-1", "pending_local_confirmation");
        assert_item_reason(&second, "item-2", "pending_local_confirmation");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "runner must not run");
        let pending_count = store
            .list_pending_notifications()
            .expect("pending list")
            .iter()
            .filter(|p| p.job_id == job_id && p.status.label() == "pending")
            .count();
        assert_eq!(pending_count, 2, "exactly one notification per item");
    }

    #[test]
    fn concurrent_duplicate_execute_runs_removal_once() {
        let fixture = sandbox_fixture();
        let store = std::sync::Arc::new(JobStore::new_in_memory());
        let ApprovedDiskJob {
            job_id,
            calls,
            version,
        } = approved_disk_job(ApprovedDiskJobSpec {
            store: &store,
            file: &fixture.file,
            root: &fixture.root,
            category: "user-temp",
            risk: Risk::Safe,
            rule_risk: "Safe",
        });
        let runner: CleanRunner = slow_runner(Arc::clone(&calls));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let store = std::sync::Arc::clone(&store);
            let runner = Arc::clone(&runner);
            let barrier = Arc::clone(&barrier);
            let job_id = job_id.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                super::execute_plan(
                    &store,
                    ExecutePlanParams {
                        job_id: &job_id,
                        pairing_id: Some("pairing-1"),
                        expected_plan_version: version,
                        idempotency_key: "race-exec",
                        now_unix_secs: derived_fixture_now_secs(),
                        lock_deadline: None,
                        settings: SweeperSettings::default(),
                        settings_read_failed: false,
                        runner: &runner,
                        journal_base_dir: None,
                        before_run_hook: None,
                    },
                )
            }));
        }
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect();
        let fresh = results
            .iter()
            .filter(|r| matches!(r, Ok(execution) if !execution.replayed))
            .count();
        assert_eq!(fresh, 1, "exactly one fresh execution: {results:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "removal ran once");
    }

    /// Every distinct reason template emitted by sweeper-core's remover
    /// (revalidation / prechecks / traversal / case_variant /
    /// whole-cache / remover.rs), at its honest fixed code. The
    /// reparse "(cloud/unknown)" string maps to generic link_point:
    /// the same string covers non-cloud reparse tags, and true cloud
    /// placeholders are assigned before the runner ever sees them.
    const CLEAN_REASON_CASES_A: &[(&str, &str)] = &[
            ("Skipped: protected path", "protected_path"),
            ("Skipped: protected container root", "protected_path"),
            ("Skipped: file changed since preview", "identity_changed"),
            ("Skipped: newer than minimum age", "minimum_age"),
            ("Skipped: future mtime (treated as recent)", "minimum_age"),
            ("Skipped: reparse point (cloud/unknown)", "link_point"),
            (
                "Skipped: reparse point (cloud/unknown) on queued directory during contents clean: C:\\some\\path",
                "link_point",
            ),
            (
                "Skipped: queued directory became a link point during contents clean: C:\\some\\path",
                "link_point",
            ),
            ("aborted: target root/ancestor link point detected", "link_point"),
            ("aborted: target root is a link point", "link_point"),
            ("aborted: target root ancestor is a link point", "link_point"),
            (
                "aborted: requested-path ancestor link point detected under target root",
                "link_point",
            ),
            ("Skipped: ancestor reparse check failed: detail", "link_point"),
    ];
    const CLEAN_REASON_CASES_B: &[(&str, &str)] = &[
            ("aborted: handle escaped target root", "escape_detected"),
            ("aborted: target root escaped or changed", "escape_detected"),
            (
                "aborted: escape via case-variant segment count divergence",
                "escape_detected",
            ),
            (
                "aborted: escape via case-variant requested entry open failure: detail",
                "escape_detected",
            ),
            (
                "aborted: escape via case-variant final entry open failure: detail",
                "escape_detected",
            ),
            (
                "aborted: escape via case-distinct sibling swap (link point to case-variant directory)",
                "escape_detected",
            ),
            (
                "aborted: escape via handle final path divergence from confirmed path (link point traversed under target root)",
                "escape_detected",
            ),
            ("Skipped: final path invalid: detail", "escape_detected"),
            ("Skipped: target root final path invalid: detail", "escape_detected"),
            ("Skipped: target root must not be deleted", "target_root"),
            ("Skipped: invalid target root: detail", "target_root"),
            ("Skipped: cannot inspect target root: detail", "target_root"),
            ("Skipped: target root inspection failed: detail", "target_root"),
            ("Skipped: target root ancestor check failed: detail", "target_root"),
            ("Skipped: missing target root (zero deletions; parent untouched)", "target_root"),
            ("Skipped: target root item", "target_root"),
    ];
    const CLEAN_REASON_CASES_C: &[(&str, &str)] = &[
        ("Skipped: requested path invalid: detail", "skipped"),
        (
            "Skipped: requested-path ancestor check failed: detail",
            "skipped",
        ),
        ("Skipped: cannot inspect root identity: detail", "skipped"),
        (
            "Skipped: root identity inspection failed: detail",
            "skipped",
        ),
        ("Skipped: missing path", "skipped"),
        ("Skipped: locked", "locked"),
        ("Skipped: cannot open for delete (os error 32)", "skipped"),
        ("Skipped: cannot open for delete: detail", "skipped"),
        ("Skipped: handle inspection failed: detail", "skipped"),
        ("Skipped: delete failed: detail", "skipped"),
        ("aborted: 120% circuit breaker exceeded", "skipped"),
        (
            "Skipped: whole-cache not fully cleaned (entries remain in cache root)",
            "skipped",
        ),
        (
            "Skipped: cannot inspect queued directory during contents clean: detail",
            "skipped",
        ),
        (
            "Skipped: queued directory inspection failed during contents clean: detail",
            "skipped",
        ),
        (
            "Skipped: unreadable directory during contents clean: detail",
            "skipped",
        ),
        ("", "skipped"),
    ];

    #[test]
    fn clean_reason_mapping_covers_every_remover_reason_string() {
        let cases = CLEAN_REASON_CASES_A
            .iter()
            .chain(CLEAN_REASON_CASES_B)
            .chain(CLEAN_REASON_CASES_C);
        for (reason, expected) in cases {
            let mapped = super::map_clean_reason(reason);
            assert_eq!(mapped, *expected, "reason: {reason}");
            assert!(
                !mapped.contains('\\') && !mapped.contains(':'),
                "mapped code must never carry path/detail: {mapped}"
            );
        }
    }
}
