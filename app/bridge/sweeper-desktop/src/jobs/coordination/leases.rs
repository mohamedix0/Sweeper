//! Generalized execution leases (#195): overlap dimensions, live
//! lease listing for a candidate plan, and the expiry rule — expiry
//! is a contention hint, never proof of death; reclamation requires
//! a provably dead/pid-reused owner instance (ADR 0007 probe).

use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::super::audit::{record_event, AuditEventInput};
use super::super::decisions::{ExecutionRecord, ExecutionState};
use super::super::model::{ClaimOwnerKind, JobError, StoredJob, StoredReportItem};
use super::super::store::{JobStore, JobsState, LockedStateContext};
use super::access::job_visible_to;

/// Lifetime of a generalized execution lease (#195): a live claim blocks
/// overlapping plan/item/repository/worktree execution. Expiry after
/// this many seconds does NOT by itself make the lease reclaimable —
/// reclamation additionally requires proof the owner instance is dead
/// (see the module rule above); a live owner's lease blocks until its
/// runner stops, however long that takes.
pub const EXECUTION_LEASE_TTL_SECS: u64 = 1800;

/// The overlap dimension of a generalized execution lease (#195).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseScope {
    /// Same plan (job).
    Plan,
    /// Shared project label (repository).
    Repository,
    /// Same target root (worktree).
    Worktree,
    /// Same item path.
    Item,
}

impl LeaseScope {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Repository => "repository",
            Self::Worktree => "worktree",
            Self::Item => "item",
        }
    }

    /// Deterministic priority rank (plan blocks first, then item, then
    /// repository, then worktree).
    fn rank(self) -> u32 {
        match self {
            Self::Plan => 0,
            Self::Item => 1,
            Self::Repository => 2,
            Self::Worktree => 3,
        }
    }
}

/// One live execution lease overlapping a job (#195).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseInfo {
    /// Overlap dimension.
    pub scope: LeaseScope,
    /// Job holding the lease.
    pub job_id: String,
    /// Pairing owning the lease.
    pub owner_pairing_id: String,
    /// Lease expiry (unix seconds; `0` = legacy non-expiring).
    pub expires_at_unix_secs: u64,
    /// Whether the caller may see the lease-holding job (#195 round 2).
    /// Serializers must redact `job_id`/`owner_pairing_id` for invisible
    /// jobs (anonymous overlap indicator only); the real identifiers
    /// stay on this in-process struct for the claim path's bookkeeping.
    #[serde(default)]
    pub visible: bool,
}

/// The candidate plan and contender evaluated for live leases (#195).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeaseQuery<'a> {
    /// Candidate plan seeking execution.
    pub candidate: &'a StoredJob,
    /// Candidate plan's report items.
    pub candidate_items: &'a [StoredReportItem],
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Pairing contending for the leased work.
    pub contender_pairing: &'a str,
}

/// Parameters for one `job_leases` lookup (#195 round 2): the job, the
/// optional restricting principal, the evaluation instant, and the
/// caller's original absolute lock deadline.
#[derive(Debug, Clone, Copy)]
pub struct LeaseLookupQuery<'a> {
    /// Job whose overlapping leases are listed.
    pub job_id: &'a str,
    /// Restricting principal (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
}

impl LeaseQuery<'_> {
    fn contest(&self) -> LeaseContest<'_> {
        LeaseContest {
            now: self.now,
            contender_pairing: self.contender_pairing,
        }
    }
}

/// Whether an expired lease may be reclaimed (#195 round 2): expiry is
/// a contention hint, never proof of death. Reclamation requires BOTH
/// expiry AND a provably dead/pid-reused owner instance (the ADR 0007
/// tri-state probe shared with the dead-owner sweep), for every
/// contender — a different principal gains nothing by waiting out the
/// TTL while the first removal may still be running in a live process
/// (this one or the GUI's). A live or indeterminate owner blocks until
/// its runner stops; if the owner dies, the sweep (or this rule, once
/// expired) reclaims.
/// The contender and instant evaluated against lease expiry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeaseContest<'a> {
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Pairing contending for the leased work.
    pub contender_pairing: &'a str,
}

fn lease_reclaimable(record: &ExecutionRecord, contest: LeaseContest<'_>) -> bool {
    let _contender = contest.contender_pairing;
    let expired = record.state == ExecutionState::InProgress
        && record.lease_expires_at_unix_secs != 0
        && contest.now >= record.lease_expires_at_unix_secs;
    // Short-circuit: the liveness probe runs only for expired leases.
    expired
        && super::super::lifecycle::claim_abandonable(
            record,
            super::super::lifecycle::owner_check(record),
        )
}

/// Whether a lease still blocks the contesting pairing: unexpired, or
/// expired-but-not-reclaimable by this contender.
fn lease_blocks(record: &ExecutionRecord, contest: LeaseContest<'_>) -> bool {
    record.state == ExecutionState::InProgress && !lease_reclaimable(record, contest)
}

/// Abandon every reclaimable expired lease; `true` when any moved.
pub(crate) fn reclaim_expired_leases(state: &mut JobsState, contest: LeaseContest<'_>) -> bool {
    let expired: Vec<(String, String)> = state
        .executions
        .iter()
        .filter(|record| lease_reclaimable(record, contest))
        .map(|record| (record.job_id.clone(), record.pairing_id.clone()))
        .collect();
    for record in &mut state.executions {
        if lease_reclaimable(record, contest) {
            record.state = ExecutionState::Abandoned;
        }
    }
    for (job_id, pairing_id) in &expired {
        record_event(
            state,
            AuditEventInput {
                now: contest.now,
                event: "execution_lease_expired",
                job_id,
                pairing_id,
                item_id: None,
                outcome: Some("reclaimed"),
            },
        );
    }
    !expired.is_empty()
}

/// Normalized path-ish comparison for lease overlap (trim + lowercase).
fn same_label(left: &str, right: &str) -> bool {
    let (left, right) = (left.trim(), right.trim());
    !left.is_empty() && left.eq_ignore_ascii_case(right)
}

/// The overlap dimension between a candidate plan and a lease-holding
/// plan, highest priority first (plan, item, repository, worktree).
fn classify_overlap(
    candidate: &StoredJob,
    candidate_items: &[StoredReportItem],
    other: &StoredJob,
    other_items: &[StoredReportItem],
) -> Option<LeaseScope> {
    if candidate.job_id == other.job_id {
        return Some(LeaseScope::Plan);
    }
    let same_item = candidate_items.iter().any(|mine| {
        other_items
            .iter()
            .any(|theirs| same_label(&mine.local_path, &theirs.local_path))
    });
    if same_item {
        return Some(LeaseScope::Item);
    }
    let same_project = candidate.project_labels.iter().any(|mine| {
        other
            .project_labels
            .iter()
            .any(|theirs| same_label(mine, theirs))
    });
    if same_project {
        return Some(LeaseScope::Repository);
    }
    let same_root = candidate_items.iter().any(|mine| {
        other_items
            .iter()
            .any(|theirs| same_label(&mine.target_root, &theirs.target_root))
    });
    same_root.then_some(LeaseScope::Worktree)
}

/// The claiming surface of one lease record.
fn lease_owner_kind(record: &ExecutionRecord) -> ClaimOwnerKind {
    if record.owner_kind == "gui" {
        ClaimOwnerKind::Gui
    } else {
        ClaimOwnerKind::Daemon
    }
}

impl JobStore {
    /// Live leases overlapping one job (optionally restricted to a
    /// visible principal), priority-sorted. Visibility is enforced:
    /// an invisible job is `NotFound` like every other handle surface.
    pub fn job_leases(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
        now: u64,
    ) -> Result<Vec<LeaseInfo>, JobError> {
        self.job_leases_with_deadline(LeaseLookupQuery {
            job_id,
            pairing_id,
            now,
            lock_deadline: None,
        })
    }

    /// [`Self::job_leases`] bounded by the caller's original deadline.
    pub fn job_leases_with_deadline(
        &self,
        query: LeaseLookupQuery<'_>,
    ) -> Result<Vec<LeaseInfo>, JobError> {
        let LeaseLookupQuery {
            job_id,
            pairing_id,
            now,
            lock_deadline,
        } = query;
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                let Some(job) = super::super::store::find_owned(state, job_id, pairing_id).cloned()
                else {
                    return (Err(JobError::NotFound), false);
                };
                let items = self
                    .load_all_items_from_state(state, job_id)
                    .unwrap_or_default();
                let contender = pairing_id.unwrap_or("");
                let leases = self.live_leases_locked(
                    state,
                    LeaseQuery {
                        candidate: &job,
                        candidate_items: &items,
                        now,
                        contender_pairing: contender,
                    },
                );
                (leases, false)
            },
        )?;
        Ok(result)
    }

    /// Every live, unexpired lease overlapping `candidate` (including a
    /// plan lease on the candidate itself), priority-sorted.
    pub(crate) fn live_leases_locked(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
    ) -> Result<Vec<LeaseInfo>, JobError> {
        let candidate = query.candidate;
        let candidate_items = query.candidate_items;
        let contender_is_gui = query.contender_pairing.is_empty();
        let mut leases: Vec<LeaseInfo> = Vec::new();
        for record in &state.executions {
            if !lease_blocks(record, query.contest()) {
                continue;
            }
            let Some(other) = state.jobs.iter().find(|job| job.job_id == record.job_id) else {
                continue;
            };
            // A lease whose job vanished classifies only by plan identity.
            let other_items = if other.job_id == candidate.job_id {
                candidate_items.to_vec()
            } else {
                // Fail closed: an unreadable active report must never be
                // classified as item-less and let a colliding claim in.
                self.load_all_items_from_state(state, &other.job_id)?
            };
            let Some(scope) = classify_overlap(candidate, candidate_items, other, &other_items)
            else {
                continue;
            };
            // #195 round 2: mark whether the contender may see the
            // lease-holding job so serializers can redact invisible
            // jobs' identifiers (anonymous overlap only). The candidate
            // job itself was visibility-checked by the caller surface.
            let visible = contender_is_gui
                || other.job_id == candidate.job_id
                || job_visible_to(state, other, Some(query.contender_pairing));
            leases.push(LeaseInfo {
                scope,
                job_id: record.job_id.clone(),
                owner_pairing_id: if record.lease_owner_pairing_id.is_empty() {
                    record.pairing_id.clone()
                } else {
                    record.lease_owner_pairing_id.clone()
                },
                expires_at_unix_secs: record.lease_expires_at_unix_secs,
                visible,
            });
        }
        leases.sort_by(|left, right| {
            (left.scope.rank(), &left.job_id).cmp(&(right.scope.rank(), &right.job_id))
        });
        leases.dedup_by(|left, right| left.scope == right.scope && left.job_id == right.job_id);
        Ok(leases)
    }

    /// The highest-priority live lease blocking a fresh claim on
    /// `candidate`, with the claiming surface of the blocking record.
    pub(crate) fn blocking_lease(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
    ) -> Result<Option<(LeaseInfo, ClaimOwnerKind)>, JobError> {
        let leases = self.live_leases_locked(state, query)?;
        let Some(first) = leases.first() else {
            return Ok(None);
        };
        let Some(record) = state
            .executions
            .iter()
            .find(|record| record.job_id == first.job_id && lease_blocks(record, query.contest()))
        else {
            return Ok(None);
        };
        Ok(Some((first.clone(), lease_owner_kind(record))))
    }
}
