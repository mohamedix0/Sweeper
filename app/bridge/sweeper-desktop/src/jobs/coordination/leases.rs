//! Generalized execution leases (#195): overlap dimensions, live
//! lease listing for a candidate plan, and the expiry rule — expiry
//! is a contention hint, never proof of death; reclamation requires
//! a provably dead/pid-reused owner instance (ADR 0007 probe).

use std::collections::HashSet;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::super::audit::{record_event, AuditEventInput};
use super::super::decisions::{ExecutionRecord, ExecutionState};
use super::super::model::{ClaimOwnerKind, JobError, JobStatus, StoredJob, StoredReportItem};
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
    /// Overlap dimension indeterminate (#195 round 3, read-only lease
    /// lookups only): a live lease exists on the holder job, but its
    /// report (or the candidate's) could not be read, so item/worktree
    /// overlap can be neither confirmed nor ruled out. Claim admission
    /// never sees this scope — it fails closed on the same error.
    Unknown,
}

impl LeaseScope {
    /// Stable wire label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Plan => "plan",
            Self::Repository => "repository",
            Self::Worktree => "worktree",
            Self::Item => "item",
            Self::Unknown => "unknown",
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
            Self::Unknown => 4,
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
    /// Candidate plan's report items when the caller already loaded
    /// them (claim admission, strict); `None` loads lazily only when a
    /// blocking lease actually needs item comparison (read-only lease
    /// lookups), so a lease-free status/report poll never reads the
    /// candidate report at all (#195 round 3).
    pub candidate_items: Option<&'a [StoredReportItem]>,
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Pairing contending for the leased work.
    pub contender_pairing: &'a str,
    /// Fail-closed mode (claim admission): an unreadable candidate or
    /// holder report is an error. Read-only lookups pass `false` and
    /// surface such leases as `LeaseScope::Unknown` instead of failing
    /// the whole status/report response.
    pub strict: bool,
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

pub(crate) fn lease_reclaimable(record: &ExecutionRecord, contest: LeaseContest<'_>) -> bool {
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
/// Each record is probed ONCE (#195 round 3): the single liveness
/// result drives the transition, its audit entry, and the returned
/// dirty flag together — an owner exiting between two probes can no
/// longer yield an abandonment that is neither audited nor persisted.
pub(crate) fn reclaim_expired_leases(state: &mut JobsState, contest: LeaseContest<'_>) -> bool {
    let mut expired: Vec<(String, String)> = Vec::new();
    for record in &mut state.executions {
        if lease_reclaimable(record, contest) {
            record.state = ExecutionState::Abandoned;
            // Round 4: the audit names the CLAIMING pairing (the lease
            // owner), matching `LeaseInfo.owner_pairing_id` — the plan
            // owner on `pairing_id` is a different principal for a
            // co-owner's claim.
            expired.push((record.job_id.clone(), lease_owner_pairing_id(record)));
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

/// Normalized overlap label (trim + ASCII lowercase); empty labels
/// never overlap, matching the previous pairwise comparison exactly.
fn normalized_label(label: &str) -> String {
    label.trim().to_ascii_lowercase()
}

/// Normalized candidate label sets for overlap membership checks
/// (#195 round 3): built once per lookup, so classifying every holder
/// is linear in the report sizes instead of comparing every item pair.
struct OverlapIndex {
    paths: HashSet<String>,
    roots: HashSet<String>,
    projects: HashSet<String>,
}

fn overlap_index(candidate: &StoredJob, candidate_items: &[StoredReportItem]) -> OverlapIndex {
    let collect = |labels: Vec<String>| -> HashSet<String> {
        labels
            .into_iter()
            .map(|label| normalized_label(&label))
            .filter(|label| !label.is_empty())
            .collect()
    };
    OverlapIndex {
        paths: collect(
            candidate_items
                .iter()
                .map(|item| item.local_path.clone())
                .collect(),
        ),
        roots: collect(
            candidate_items
                .iter()
                .map(|item| item.target_root.clone())
                .collect(),
        ),
        projects: collect(candidate.project_labels.clone()),
    }
}

/// Whether any of `labels` (normalized) is a member of `set`.
fn overlaps_any(set: &HashSet<String>, labels: &[String]) -> bool {
    labels
        .iter()
        .any(|label| set.contains(&normalized_label(label)))
}

/// The overlap dimension decidable from metadata alone (no report
/// items): plan identity, then shared project label.
fn metadata_overlap(candidate: &StoredJob, other: &StoredJob) -> Option<LeaseScope> {
    if candidate.job_id == other.job_id {
        return Some(LeaseScope::Plan);
    }
    let candidate_projects: HashSet<String> = candidate
        .project_labels
        .iter()
        .map(|label| normalized_label(label))
        .filter(|label| !label.is_empty())
        .collect();
    overlaps_any(&candidate_projects, &other.project_labels).then_some(LeaseScope::Repository)
}

/// The overlap dimension between a candidate plan and a lease-holding
/// plan, highest priority first (plan, item, repository, worktree),
/// tested against the candidate's prebuilt label index.
fn classify_overlap(
    index: &OverlapIndex,
    candidate_job_id: &str,
    other: &StoredJob,
    other_items: &[StoredReportItem],
) -> Option<LeaseScope> {
    if candidate_job_id == other.job_id {
        return Some(LeaseScope::Plan);
    }
    let same_item = other_items
        .iter()
        .any(|theirs| index.paths.contains(&normalized_label(&theirs.local_path)));
    if same_item {
        return Some(LeaseScope::Item);
    }
    if overlaps_any(&index.projects, &other.project_labels) {
        return Some(LeaseScope::Repository);
    }
    let same_root = other_items
        .iter()
        .any(|theirs| index.roots.contains(&normalized_label(&theirs.target_root)));
    same_root.then_some(LeaseScope::Worktree)
}

/// The pairing owning one lease record: the claiming pairing when the
/// record carries one, otherwise the job's owning pairing.
pub(crate) fn lease_owner_pairing_id(record: &ExecutionRecord) -> String {
    if record.lease_owner_pairing_id.is_empty() {
        record.pairing_id.clone()
    } else {
        record.lease_owner_pairing_id.clone()
    }
}

/// Whether the contender may see the lease-holding job (#195 round 2),
/// so serializers can redact invisible jobs' identifiers (anonymous
/// overlap only). The candidate job itself was visibility-checked by
/// the caller surface, and the GUI contender sees every lease.
fn contender_can_see_lease(state: &JobsState, query: LeaseQuery<'_>, other: &StoredJob) -> bool {
    query.contender_pairing.is_empty()
        || other.job_id == query.candidate.job_id
        || job_visible_to(state, other, Some(query.contender_pairing))
}

/// One blocking lease holder from the metadata phase: its execution
/// record and the holder job it leases.
struct LeaseHolder<'a> {
    record: &'a ExecutionRecord,
    other: &'a StoredJob,
}

/// Metadata-decidable overlap scope, or `Unknown` when even that
/// cannot be decided (read-only fallback for unreadable reports).
fn metadata_or_unknown(candidate: &StoredJob, other: &StoredJob) -> LeaseScope {
    metadata_overlap(candidate, other).unwrap_or(LeaseScope::Unknown)
}

/// Read-only fallback scope when one side's report is unavailable
/// (#195 round 4): a COMPLETED job whose committed report cannot be
/// read (error, or fewer rows than the committed count) keeps the
/// indeterminate `Unknown` scope — overlap can be neither confirmed
/// nor ruled out. An UNFINISHED job legitimately has no retained
/// completion yet (its absent report is not evidence of anything), so
/// only the metadata-decidable dimensions speak: no overlap warning
/// is fabricated for it.
fn unavailable_report_scope(
    unavailable: &StoredJob,
    candidate: &StoredJob,
    other: &StoredJob,
) -> Option<LeaseScope> {
    if unavailable.status == JobStatus::Completed {
        Some(metadata_or_unknown(candidate, other))
    } else {
        metadata_overlap(candidate, other)
    }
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
                // Round 3: candidate items load lazily inside
                // `live_leases_locked` (non-strict read-only mode) —
                // never for a job with no blocking lease to compare,
                // and never as a definitive empty list on failure.
                let contender = pairing_id.unwrap_or("");
                let leases = self.live_leases_locked(
                    state,
                    LeaseQuery {
                        candidate: &job,
                        candidate_items: None,
                        now,
                        contender_pairing: contender,
                        strict: false,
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
        // Phase 1 (metadata only): blocking records whose holder job
        // still exists. No report is read in this phase, so a job with
        // no blocking lease costs no items load at all.
        let mut holders: Vec<LeaseHolder<'_>> = Vec::new();
        for record in &state.executions {
            if !lease_blocks(record, query.contest()) {
                continue;
            }
            let Some(other) = state.jobs.iter().find(|job| job.job_id == record.job_id) else {
                continue;
            };
            holders.push(LeaseHolder { record, other });
        }
        let mut leases = self.classify_holders(state, query, &holders)?;
        leases.sort_by(|left, right| {
            (left.scope.rank(), &left.job_id).cmp(&(right.scope.rank(), &right.job_id))
        });
        leases.dedup_by(|left, right| left.scope == right.scope && left.job_id == right.job_id);
        Ok(leases)
    }

    /// Phase 2: classify each blocking holder. Candidate items are
    /// loaded only when some holder is not the candidate's own plan
    /// lease; from then on one prebuilt index serves every holder.
    fn classify_holders(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
        holders: &[LeaseHolder<'_>],
    ) -> Result<Vec<LeaseInfo>, JobError> {
        let needs_items = holders
            .iter()
            .any(|holder| holder.other.job_id != query.candidate.job_id);
        let candidate_items = self.candidate_items_for_leases(state, query, needs_items)?;
        let index = candidate_items
            .as_deref()
            .map(|items| overlap_index(query.candidate, items));
        let mut leases = Vec::new();
        for holder in holders {
            if let Some(scope) = self.holder_scope(state, query, holder, index.as_ref())? {
                leases.push(LeaseInfo {
                    scope,
                    job_id: holder.record.job_id.clone(),
                    owner_pairing_id: lease_owner_pairing_id(holder.record),
                    expires_at_unix_secs: holder.record.lease_expires_at_unix_secs,
                    visible: contender_can_see_lease(state, query, holder.other),
                });
            }
        }
        Ok(leases)
    }

    /// Candidate items for lease classification: the caller's slice in
    /// strict (claim) mode, a lazy load in read-only mode. A load that
    /// parses but yields fewer rows than the committed count is treated
    /// exactly like an unreadable report (#195 round 4): strict mode
    /// fails closed, read-only mode falls back (`None`) instead of a
    /// definitive empty overlap.
    fn candidate_items_for_leases(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
        needs_items: bool,
    ) -> Result<Option<Vec<StoredReportItem>>, JobError> {
        if !needs_items {
            return Ok(None);
        }
        if let Some(items) = query.candidate_items {
            return self.checked_candidate_items(query, items.to_vec());
        }
        match self.load_all_items_from_state(state, &query.candidate.job_id) {
            Ok(items) => self.checked_candidate_items(query, items),
            Err(error) if query.strict => Err(error),
            Err(_) => Ok(None),
        }
    }

    /// Validate one candidate report load against the committed count:
    /// a mismatch is an unreadable report (strict: `PersistFailed`).
    fn checked_candidate_items(
        &self,
        query: LeaseQuery<'_>,
        items: Vec<StoredReportItem>,
    ) -> Result<Option<Vec<StoredReportItem>>, JobError> {
        if self.report_count_matches(query.candidate, &items) {
            return Ok(Some(items));
        }
        if query.strict {
            return Err(JobError::PersistFailed);
        }
        Ok(None)
    }

    /// Overlap scope of one blocking holder, or `None` when it does
    /// not overlap the candidate. Plan identity needs no items; every
    /// other dimension needs both reports. The candidate side is
    /// decided by the prebuilt `index` alone (`None` = its report is
    /// unavailable). A holder report that parses SHORT of the
    /// committed count is unreadable, exactly like a load error
    /// (#195 round 4). In read-only mode an unavailable report falls
    /// back per [`unavailable_report_scope`]; strict mode propagates
    /// the error so claim admission fails closed.
    fn holder_scope(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
        holder: &LeaseHolder<'_>,
        index: Option<&OverlapIndex>,
    ) -> Result<Option<LeaseScope>, JobError> {
        if holder.other.job_id == query.candidate.job_id {
            return Ok(Some(LeaseScope::Plan));
        }
        let Some(index) = index else {
            return Ok(unavailable_report_scope(
                query.candidate,
                query.candidate,
                holder.other,
            ));
        };
        let other_items = match self.load_all_items_from_state(state, &holder.other.job_id) {
            Ok(items) if self.report_count_matches(holder.other, &items) => items,
            Ok(_) if query.strict => return Err(JobError::PersistFailed),
            Ok(_) => {
                return Ok(unavailable_report_scope(
                    holder.other,
                    query.candidate,
                    holder.other,
                ));
            }
            Err(error) if query.strict => return Err(error),
            Err(_) => {
                return Ok(unavailable_report_scope(
                    holder.other,
                    query.candidate,
                    holder.other,
                ));
            }
        };
        Ok(classify_overlap(
            index,
            &query.candidate.job_id,
            holder.other,
            &other_items,
        ))
    }

    /// The highest-priority live lease blocking a fresh claim on
    /// `candidate`, with the claiming surface of the blocking record.
    /// Every ranked lease is rechecked in order (#195 round 3): proof
    /// that the first holder died clears only that holder — when its
    /// recheck stops blocking, the next still-live blocker wins
    /// instead of the claim silently proceeding.
    pub(crate) fn blocking_lease(
        &self,
        state: &JobsState,
        query: LeaseQuery<'_>,
    ) -> Result<Option<(LeaseInfo, ClaimOwnerKind)>, JobError> {
        let leases = self.live_leases_locked(state, query)?;
        for lease in &leases {
            if let Some(record) = state.executions.iter().find(|record| {
                record.job_id == lease.job_id && lease_blocks(record, query.contest())
            }) {
                return Ok(Some((lease.clone(), lease_owner_kind(record))));
            }
        }
        Ok(None)
    }
}
