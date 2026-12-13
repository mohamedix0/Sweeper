//! Decision-submission replay (#195 round 4): prior-submission
//! selection, payload validation, and current-grant outcome filtering
//! for an exact-key retry. Fresh writes and rollback stay in the
//! submission path (`mod.rs`); this module only reads recorded state
//! and decides what (if anything) a replay may return.

use std::collections::HashSet;

use super::super::model::{JobError, StoredJob};
use super::super::store::{JobStore, JobsState};

use super::{DecisionSubmissionResult, ItemDecisionOutcome, SubmitDecisionsParams};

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
pub(super) fn replayed_submission(
    store: &JobStore,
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
    let outcomes = replay_outcomes_in_scope(store, state, params, job, &existing.outcomes)?;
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
///
/// Round 4: the loaded report is validated against the job's
/// committed item count first. A report that parses but is SHORT
/// (rows missing) cannot distinguish "grant filtered out" from
/// "report incomplete", so the replay is rejected fail-closed
/// instead of returning a partial outcome subset. When the counts
/// match, grant-based filtering still returns exactly the in-scope
/// subset.
fn replay_outcomes_in_scope(
    store: &JobStore,
    state: &JobsState,
    params: &SubmitDecisionsParams<'_>,
    job: &StoredJob,
    outcomes: &[ItemDecisionOutcome],
) -> Result<Vec<ItemDecisionOutcome>, JobError> {
    let scope = super::super::coordination::grants_for(state, params.pairing_id);
    if scope.is_unrestricted() {
        return Ok(outcomes.to_vec());
    }
    let items = store.load_all_items_from_state(state, params.job_id)?;
    if !store.report_count_matches(job, &items) {
        return Err(JobError::PersistFailed);
    }
    let visible: HashSet<&str> = items
        .iter()
        .filter(|item| super::super::coordination::item_in_scope(&scope, item))
        .map(|item| item.item_id.as_str())
        .collect();
    Ok(outcomes
        .iter()
        .filter(|outcome| visible.contains(outcome.item_id.as_str()))
        .cloned()
        .collect())
}
