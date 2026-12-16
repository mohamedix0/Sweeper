//! Pending local-confirmation notifications (#194): the stored shape,
//! creation when agent approval is insufficient, and explicit local
//! resolution over the shared job store. Nothing here deletes a pending
//! item by timeout — suite-owned sibling of `decisions`.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sweeper_core::Risk;

use crate::pairing::random_hex;

use super::audit::{record_event, AuditEventInput};
use super::decisions::{
    bump_version_in_state, ensure_no_execution_in_progress, has_local_approval, DecisionKind,
    DecisionSource, EffectiveDecision, ItemDecisionInput, ItemKey, StoredItemDecision,
    SubmitDecisionsParams, LOCAL_USER_PAIRING_ID,
};
use super::decisions_trust::{agent_approval_sufficient, TrustApprovalQuery};
use super::model::{JobError, StoredJob, StoredReportItem};
use super::store::{find_owned, JobStore, JobsState, LockedStateContext};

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
    /// Creation time (unix seconds). Display/sort only: pending
    /// items are never expired or deleted by timeout (#198 audit).
    pub created_at_unix_secs: u64,
    /// Linked-worktree items (#198): the repository (main worktree)
    /// path snapshotted at creation so the GUI notification center
    /// can present repository, worktree, and branch for the pending
    /// decision. Local store + local GUI only; `None` for ordinary
    /// items and legacy records.
    #[serde(default)]
    pub worktree_repository_path: Option<String>,
    /// Linked-worktree items (#198): the checked-out worktree path
    /// snapshotted at creation. `None` for ordinary items.
    #[serde(default)]
    pub worktree_path: Option<String>,
    /// Linked-worktree items (#198): the branch observed at scan
    /// time (`None` for a detached HEAD). `None` for ordinary items.
    #[serde(default)]
    pub worktree_branch: Option<String>,
    /// Linked-worktree items (#216): the validated scan-time HEAD
    /// oid snapshotted at creation — the exact commit a local
    /// approval binds to, shown in the notification center.
    /// `None` for ordinary items and legacy records.
    #[serde(default)]
    pub worktree_head_oid: Option<String>,
    /// Determining scan-time reason codes snapshotted at creation
    /// (#198): for sensitive worktrees these carry the classifier
    /// evidence (e.g. `patch_equivalent_commits`, `unmerged_commits`,
    /// `detached_head`, `sensitive_confirmation`) the local user is
    /// being asked to confirm. Empty for legacy records.
    #[serde(default)]
    pub reason_codes: Vec<String>,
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

/// Whether a still-pending notification already exists for one job item
/// (staged predicates, one condition per scan, shared by the
/// submission-time push; the execution-time ensure indexes the same
/// scan once instead of rescanning per item).
fn has_pending_notification(state: &JobsState, job_id: &str, item_id: &str) -> bool {
    state
        .pending_notifications
        .iter()
        .filter(|pending| pending.job_id == job_id)
        .filter(|pending| pending.item_id == item_id)
        .any(|pending| pending.status == PendingStatus::Pending)
}

pub(crate) fn push_pending_if_needed(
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
    if has_pending_notification(state, &job.job_id, &item.item_id) {
        return Ok(());
    }
    let notification = make_pending_notification(job, item, now)?;
    state.pending_notifications.push(notification);
    Ok(())
}

/// Build one fresh pending notification record (shared by the
/// submission-time push and the execution-time single-pass ensure).
fn make_pending_notification(
    job: &StoredJob,
    item: &StoredReportItem,
    now: u64,
) -> Result<StoredPendingNotification, JobError> {
    let notification_id = random_hex(16).map_err(|_| JobError::RandomUnavailable)?;
    Ok(StoredPendingNotification {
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
        // Snapshot the determining evidence at creation (#198): the
        // notification center presents repository/worktree/branch
        // and these reason codes for the local decision. Worktree
        // fields ride on the stored item and are `None` for ordinary
        // items, so no category special-casing is needed here.
        worktree_repository_path: item.worktree_repository_path.clone(),
        worktree_path: item
            .worktree_repository_path
            .as_ref()
            .map(|_| item.local_path.clone()),
        worktree_branch: item.worktree_branch.clone(),
        worktree_head_oid: item.worktree_head_oid.clone(),
        reason_codes: item.reason_codes.clone(),
    })
}

/// The approval context of one submitted decision for pending checks:
/// the decided item's effective decision plus the plan context the
/// trust judgment needs.
pub(crate) struct PendingApprovalCheck<'a> {
    pub(crate) job: &'a StoredJob,
    pub(crate) items: &'a [StoredReportItem],
    pub(crate) decision: &'a ItemDecisionInput,
    pub(crate) effective: EffectiveDecision,
}

/// When one submitted decision is an agent approval whose effective
/// decision is a plain approval and the trust policy does not deem it
/// sufficient, ensure its pending notification exists.
pub(crate) fn push_pending_for_insufficient_approval(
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
    // Round 3: trust is judged under the PLAN OWNER's policy — the same
    // identity execution evaluates — not the submitting co-owner's, so
    // an owner-allowed approval never waits on a needless pending.
    let sufficient = agent_approval_sufficient(TrustApprovalQuery {
        rules: &state.trust_rules,
        pairing_id: &check.job.pairing_id,
        item,
        job: check.job,
        allow_delete_unknown: false,
    });
    if !sufficient {
        push_pending_if_needed(state, check.job, item, params.now_unix_secs)?;
    }
    Ok(())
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

/// Locked body of the single-pass ensure (round-10 #8): report items,
/// already-pending ids, and locally-approved ids are each indexed ONCE
/// per transaction instead of rescanning the report and notification
/// list per requested id under the exclusive lock. Only genuinely new
/// notifications are created; `dirty` reports whether any were.
struct EnsurePendingRequest<'a> {
    job: &'a StoredJob,
    items: &'a [StoredReportItem],
    item_ids: &'a [String],
    now: u64,
}

/// The once-per-transaction indexes of the single-pass ensure: report
/// items by id, still-pending item ids, and locally-approved item ids.
struct EnsurePendingIndexes<'a> {
    by_id: HashMap<&'a str, &'a StoredReportItem>,
    existing: HashSet<String>,
    approved: HashSet<String>,
}

/// Build the ensure indexes by scanning each stored list exactly once
/// (one staged predicate per scan instead of a combined condition).
fn build_ensure_indexes<'a>(
    state: &JobsState,
    job: &StoredJob,
    items: &'a [StoredReportItem],
) -> EnsurePendingIndexes<'a> {
    let by_id: HashMap<&str, &StoredReportItem> = items
        .iter()
        .map(|item| (item.item_id.as_str(), item))
        .collect();
    let existing: HashSet<String> = state
        .pending_notifications
        .iter()
        .filter(|pending| pending.job_id == job.job_id)
        .filter(|pending| pending.status == PendingStatus::Pending)
        .map(|pending| pending.item_id.clone())
        .collect();
    let approved: HashSet<String> = state
        .item_decisions
        .iter()
        .filter(|record| record.job_id == job.job_id)
        .filter(|record| record.source == DecisionSource::LocalUser)
        .filter(|record| record.decision == DecisionKind::Approve)
        .map(|record| record.item_id.clone())
        .collect();
    EnsurePendingIndexes {
        by_id,
        existing,
        approved,
    }
}

/// Whether an item needs no new pending notification: it is `Protected`,
/// already locally approved, or already pending. The three blockers are
/// evaluated as a table so no compound conditional carries them.
fn item_pending_blocked(item: &StoredReportItem, indexes: &EnsurePendingIndexes<'_>) -> bool {
    let blockers = [
        item.risk == Risk::Protected,
        indexes.approved.contains(&item.item_id),
        indexes.existing.contains(&item.item_id),
    ];
    blockers.iter().any(|blocked| *blocked)
}

/// Parameters for creating one pending notification in the single-pass
/// ensure: the job and item it belongs to, the operation time, and the
/// already-pending index updated so a repeated id stays a no-op.
struct EnsureOnePendingRequest<'a> {
    job: &'a StoredJob,
    item: &'a StoredReportItem,
    now: u64,
    existing: &'a mut HashSet<String>,
}

/// Create and store the pending notification for one unblocked item,
/// recording its id as existing so a repeated id in the same request
/// stays a no-op. A notification-ID generation failure propagates as
/// `RandomUnavailable` (round-13 #3), matching the submission path —
/// never collapsed to `InvalidInput`, which callers render as their
/// own bad input.
fn ensure_one_pending(
    state: &mut JobsState,
    request: EnsureOnePendingRequest<'_>,
) -> Result<(), JobError> {
    let EnsureOnePendingRequest {
        job,
        item,
        now,
        existing,
    } = request;
    let notification = make_pending_notification(job, item, now)?;
    existing.insert(item.item_id.clone());
    state.pending_notifications.push(notification);
    Ok(())
}

fn ensure_pending_for_items(
    state: &mut JobsState,
    request: EnsurePendingRequest<'_>,
) -> (Result<(), JobError>, bool) {
    let EnsurePendingRequest {
        job,
        items,
        item_ids,
        now,
    } = request;
    let mut indexes = build_ensure_indexes(state, job, items);
    let mut dirty = false;
    for item_id in item_ids {
        let Some(item) = indexes.by_id.get(item_id.as_str()) else {
            continue;
        };
        if item_pending_blocked(item, &indexes) {
            continue;
        }
        match ensure_one_pending(
            state,
            EnsureOnePendingRequest {
                job,
                item,
                now,
                existing: &mut indexes.existing,
            },
        ) {
            Ok(()) => dirty = true,
            Err(error) => return (Err(error), false),
        }
    }
    (Ok(()), dirty)
}

impl JobStore {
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
                ensure_pending_for_items(
                    state,
                    EnsurePendingRequest {
                        job: &job,
                        items: &items,
                        item_ids: &item_ids,
                        now,
                    },
                )
            },
        )?;
        Ok(())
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
