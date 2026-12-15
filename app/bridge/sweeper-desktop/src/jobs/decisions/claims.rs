//! Execution-claim creation and replay identification (#194/#195):
//! fresh-claim stamping with the generalized lease, lease-denial
//! auditing, and recorded-claim replay classification. Extracted
//! from the decisions module to keep each file cohesive.

use super::super::audit::{record_event, AuditEventInput};
use super::super::model::{ClaimOwnerKind, JobError};
use super::super::store::JobsState;

use super::{
    is_live_claim, preserved_outcomes_replayable, ClaimExecutionParams, ExecutionClaim,
    ExecutionRecord, ExecutionState,
};

/// Creation-time token of this process (`0` when unreadable: the legacy
/// no-token sentinel, for which the sweep keeps its pre-instance
/// dead-pid/alive-pid crash-recovery semantics).
fn current_owner_creation_token() -> u64 {
    sweeper_core::elevation::current_process_creation_token()
        .map(|token| token.get())
        .unwrap_or(0)
}

/// Write the fresh claim record for one execution: an abandoned record
/// for this key reactivates in place (same-key retry after recovery,
/// version refreshed to the version actually being claimed), otherwise
/// a new `InProgress` record is pushed. Both paths stamp the #195 lease
/// expiry and owner identity.
pub(super) fn insert_fresh_claim(
    state: &mut JobsState,
    params: &ClaimExecutionParams<'_>,
    owner: &str,
) -> ExecutionClaim {
    let owner_kind = if params.pairing_id.is_none() {
        "gui".to_string()
    } else {
        "daemon".to_string()
    };
    // Round 3: the claim identity is the executing CALLER (the GUI
    // caller keeps the owner identity, its legacy keying). The plan
    // owner stays on `pairing_id` for trust-policy evaluation.
    let caller = params.pairing_id.unwrap_or(owner);
    let expires = params
        .now_unix_secs
        .saturating_add(super::super::coordination::EXECUTION_LEASE_TTL_SECS);
    if let Some(record) = state.executions.iter_mut().find(|record| {
        execution_record_matches_claim(record, params.job_id, caller, params.idempotency_key)
            && record.state == ExecutionState::Abandoned
    }) {
        stamp_fresh_claim(
            record,
            params,
            FreshClaimStamp {
                caller,
                owner_kind,
                expires,
            },
        );
    } else {
        let record = ExecutionRecord {
            job_id: params.job_id.to_string(),
            pairing_id: owner.to_string(),
            caller_pairing_id: caller.to_string(),
            idempotency_key: params.idempotency_key.to_string(),
            plan_version: params.expected_plan_version,
            state: ExecutionState::InProgress,
            results: Vec::new(),
            created_at_unix_secs: params.now_unix_secs,
            owner_pid: std::process::id(),
            owner_creation_token: current_owner_creation_token(),
            owner_kind,
            removal_ran: false,
            outcomes_checkpointed: false,
            lease_expires_at_unix_secs: expires,
            lease_owner_pairing_id: caller.to_string(),
        };
        state.executions.push(record);
    }
    ExecutionClaim::Claimed {
        plan_version: params.expected_plan_version,
        pairing_id: caller.to_string(),
    }
}

/// Caller identity and lease expiry stamped onto a fresh claim record.
struct FreshClaimStamp<'a> {
    caller: &'a str,
    owner_kind: String,
    expires: u64,
}

/// Stamp one record as the fresh in-progress claim for this key.
fn stamp_fresh_claim(
    record: &mut ExecutionRecord,
    params: &ClaimExecutionParams<'_>,
    stamp: FreshClaimStamp<'_>,
) {
    let FreshClaimStamp {
        caller,
        owner_kind,
        expires,
    } = stamp;
    record.state = ExecutionState::InProgress;
    record.plan_version = params.expected_plan_version;
    record.results.clear();
    record.created_at_unix_secs = params.now_unix_secs;
    record.owner_pid = std::process::id();
    record.owner_creation_token = current_owner_creation_token();
    record.owner_kind = owner_kind;
    record.caller_pairing_id = caller.to_string();
    record.removal_ran = false;
    record.outcomes_checkpointed = false;
    record.lease_expires_at_unix_secs = expires;
    record.lease_owner_pairing_id = caller.to_string();
}

/// Audit one generalized-lease denial (#195): the attempting pairing is
/// the plan owner resolved by the claim lookup (`GUI` claims by the
/// local user record the owning pairing so the trail stays aggregable).
pub(super) fn record_lease_denied(
    state: &mut JobsState,
    params: &ClaimExecutionParams<'_>,
    owner: &str,
    scope: super::super::coordination::LeaseScope,
) {
    let label = scope.label();
    record_event(
        state,
        AuditEventInput {
            now: params.now_unix_secs,
            event: "execution_lease_denied",
            job_id: params.job_id,
            pairing_id: params.pairing_id.unwrap_or(owner),
            item_id: None,
            outcome: Some(label),
        },
    );
}

/// The executing principal a record belongs to: its caller identity,
/// or the plan owner on legacy records predating caller tracking.
fn effective_caller(record: &ExecutionRecord) -> &str {
    if record.caller_pairing_id.is_empty() {
        &record.pairing_id
    } else {
        &record.caller_pairing_id
    }
}

/// Whether a record is the execution claim for one job/caller/key (the
/// replay/claim identity shared by every claim lookup): `caller` is
/// the executing principal, matched against the record's effective
/// caller identity.
pub(super) fn execution_record_matches_claim(
    record: &ExecutionRecord,
    job_id: &str,
    caller: &str,
    idempotency_key: &str,
) -> bool {
    (
        record.job_id.as_str(),
        effective_caller(record),
        record.idempotency_key.as_str(),
    ) == (job_id, caller, idempotency_key)
}

/// The recorded execution for one job/caller/key, when one exists.
pub(super) fn find_execution_record<'a>(
    state: &'a JobsState,
    params: &ClaimExecutionParams<'_>,
    caller: &str,
) -> Option<&'a ExecutionRecord> {
    state.executions.iter().find(|record| {
        execution_record_matches_claim(record, params.job_id, caller, params.idempotency_key)
    })
}

/// Reclaim the MATCHING record when it is an expired `InProgress`
/// claim whose owner is provably dead (#195 round 4): ONE liveness
/// probe drives the abandon, its audit (naming the claiming pairing),
/// and the classification that follows in [`prior_execution_claim`] —
/// no second probe can disagree with the first between the retry
/// decision and the reclamation. This covers removal-ran records too
/// (owner died after the removal marker): the record becomes
/// `Abandoned` here, so the classification replays its checkpointed
/// outcomes or returns the terminal `OutcomesUnrecorded` instead of
/// rejecting the original-key retry as merely in-progress until a
/// sweep runs. A plain claim reclaims the same way and reactivates
/// under the SAME key in the claim path. Live or indeterminate owners
/// are never touched (expiry alone is insufficient). Returns whether
/// the record was reclaimed (the caller marks the transaction dirty).
pub(super) fn reclaim_matching_expired_claim(
    state: &mut JobsState,
    params: &ClaimExecutionParams<'_>,
    caller: &str,
) -> bool {
    let Some(index) = state.executions.iter().position(|record| {
        execution_record_matches_claim(record, params.job_id, caller, params.idempotency_key)
    }) else {
        return false;
    };
    let reclaimable = super::super::coordination::lease_reclaimable(
        &state.executions[index],
        super::super::coordination::LeaseContest {
            now: params.now_unix_secs,
            contender_pairing: caller,
        },
    );
    if !reclaimable {
        return false;
    }
    state.executions[index].state = ExecutionState::Abandoned;
    let pairing_id = super::super::coordination::lease_owner_pairing_id(&state.executions[index]);
    record_event(
        state,
        AuditEventInput {
            now: params.now_unix_secs,
            event: "execution_lease_expired",
            job_id: params.job_id,
            pairing_id: &pairing_id,
            item_id: None,
            outcome: Some("reclaimed"),
        },
    );
    true
}

/// Whether a record is an abandoned claim carrying replayable preserved
/// outcomes (checkpointed, possibly empty, or legacy non-empty results).
fn preserved_abandoned_claim(record: &ExecutionRecord) -> bool {
    record.state == ExecutionState::Abandoned && preserved_outcomes_replayable(record)
}

/// Whether a record is an abandoned claim whose removal ran without any
/// recorded outcomes: terminally unreplayable, never reactivatable.
fn unrecorded_abandoned_claim(record: &ExecutionRecord) -> bool {
    record.state == ExecutionState::Abandoned
        && record.removal_ran
        && !preserved_outcomes_replayable(record)
}

/// A previously recorded COMPLETED execution for this caller/key
/// replays (caller + key + job is the replay identity, regardless of
/// the presented plan version); an in-progress one fails closed. The
/// claim path first reclaims a matching expired dead-owner record via
/// [`reclaim_matching_expired_claim`] (one probe), so a dead owner's
/// record reaches the abandoned branches below on this same retry:
/// checkpointed outcomes replay, removal-without-outcomes is the
/// terminal `OutcomesUnrecorded`, and a plain abandoned record is not
/// a prior claim result — the claim path reactivates it after the
/// usual checks (`None` here).
pub(super) fn prior_execution_claim(
    state: &JobsState,
    params: &ClaimExecutionParams<'_>,
    caller: &str,
) -> Option<Result<ExecutionClaim, JobError>> {
    let existing = find_execution_record(state, params, caller)?;
    Some(match existing.state {
        ExecutionState::Completed => Ok(ExecutionClaim::Replay {
            plan_version: existing.plan_version,
            results: existing.results.clone(),
            pairing_id: caller.to_string(),
            finalized: true,
        }),
        ExecutionState::InProgress => Err(JobError::ExecutionInProgress {
            owner_kind: owner_kind_of(existing),
        }),
        // An abandoned record that already durably recorded its outcomes
        // (removal ran, then completion failed) replays them: the retry
        // must never re-run removal or report the deleted file missing.
        // It is NOT finalized: the caller completes the bookkeeping
        // (version bump + audit) before returning success.
        _ if preserved_abandoned_claim(existing) => Ok(ExecutionClaim::Replay {
            plan_version: existing.plan_version,
            results: existing.results.clone(),
            pairing_id: caller.to_string(),
            finalized: false,
        }),
        // Round-15 (#4) + round-16 (#2): removal ran but NO outcome
        // checkpoint was ever recorded (checkpoint and completion both
        // failed before abandonment). This record must never reactivate
        // into a fresh removal, and the original key can never replay
        // it — so the error is the distinct TERMINAL
        // `OutcomesUnrecorded`, never the retryable `ExecutionFailed`:
        // every same-key retry returns it, honestly naming that removal
        // may have occurred and a rescan must precede any new decision.
        _ if unrecorded_abandoned_claim(existing) => Err(JobError::OutcomesUnrecorded),
        _ => return None,
    })
}

/// The claiming surface of one stored record (`gui` claims keep the
/// GUI kind; daemon and legacy records read as daemon-owned).
pub(super) fn owner_kind_of(record: &ExecutionRecord) -> ClaimOwnerKind {
    if record.owner_kind == "gui" {
        ClaimOwnerKind::Gui
    } else {
        ClaimOwnerKind::Daemon
    }
}

/// The claiming surface holding a live claim on `job_id`, when one is.
pub(super) fn live_claim_owner(state: &JobsState, job_id: &str) -> Option<ClaimOwnerKind> {
    state
        .executions
        .iter()
        .find(|record| is_live_claim(record, job_id))
        .map(owner_kind_of)
}
