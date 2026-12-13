//! Multi-agent coordination (#195): per-principal granted roots/projects,
//! cross-principal scan coalescing, generalized execution leases, and
//! decision-conflict summaries over the shared job store. Semantics are
//! specified in ADR 0008; this module is the single implementation home so
//! transport layers (MCP, daemon service, GUI) never re-derive them.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::pairing::{hash_hex, normalize_grant_labels};

#[cfg(test)]
use super::audit::JobAuditEvent;
use super::audit::{record_event, AuditEventInput};
use super::decisions::{
    effective_decision, DecisionKind, DecisionSource, ExecutionRecord, ExecutionState,
    StoredItemDecision,
};
use super::model::{ClaimOwnerKind, JobError, StoredJob, StoredReportItem};
use super::store::{JobStore, JobsState, LockedStateContext};

/// Lifetime of a generalized execution lease (#195): a live claim blocks
/// overlapping plan/item/repository/worktree execution until this many
/// seconds after it was claimed, then becomes reclaimable.
pub const EXECUTION_LEASE_TTL_SECS: u64 = 1800;

/// One principal's granted root/project labels (#195). Empty lists mean
/// unrestricted by label (the legacy pre-#195 meaning); owner/co-owner
/// binding always applies regardless.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalScope {
    /// Owning pairing id.
    pub pairing_id: String,
    /// Granted root labels (profile names, scope labels, category ids, or
    /// target-root labels; `*` grants all).
    pub granted_roots: Vec<String>,
    /// Granted project labels (`*` grants all).
    pub granted_projects: Vec<String>,
}

impl PrincipalScope {
    /// Whether this scope imposes no label restriction.
    pub fn is_unrestricted(&self) -> bool {
        self.granted_roots.is_empty() && self.granted_projects.is_empty()
    }

    fn normalized(&self) -> Self {
        Self {
            pairing_id: self.pairing_id.clone(),
            granted_roots: normalize_grant_labels(&self.granted_roots),
            granted_projects: normalize_grant_labels(&self.granted_projects),
        }
    }
}

/// Whether any grant covers `label` (exact, trimmed, case-insensitive;
/// `*` covers everything).
fn grant_covers(grants: &[String], label: &str) -> bool {
    let label = label.trim();
    grants
        .iter()
        .any(|grant| grant.trim() == "*" || grant.trim().eq_ignore_ascii_case(label))
}

/// Whether `grants` has a wildcard entry.
fn grants_wildcard(grants: &[String]) -> bool {
    grants.iter().any(|grant| grant.trim() == "*")
}

/// Whether a principal scope covers a job's profile roots: every scope
/// label granted, the profile name itself granted, or a wildcard. Project
/// grants must cover every snapshot project label (and a job carrying no
/// project labels is outside a project-restricted scope).
pub fn scope_covers_job(scope: &PrincipalScope, job: &StoredJob) -> bool {
    if scope.is_unrestricted() {
        return true;
    }
    let roots_ok = scope.granted_roots.is_empty()
        || grant_covers(&scope.granted_roots, &job.profile)
        || job
            .scope_labels
            .iter()
            .all(|label| grant_covers(&scope.granted_roots, label));
    let projects_ok = scope.granted_projects.is_empty()
        || (!job.project_labels.is_empty()
            && job
                .project_labels
                .iter()
                .all(|label| grant_covers(&scope.granted_projects, label)));
    roots_ok && projects_ok
}

/// Whether a principal scope covers starting `profile` (same root rule as
/// [`scope_covers_job`], evaluated before the job exists).
pub fn scope_covers_profile(scope: &PrincipalScope, profile: &super::profile::ScanProfile) -> bool {
    if scope.is_unrestricted() || scope.granted_roots.is_empty() {
        return true;
    }
    grant_covers(&scope.granted_roots, profile.name)
        || profile
            .scope_labels
            .iter()
            .all(|label| grant_covers(&scope.granted_roots, label))
}

/// Whether one report item sits inside a principal scope: its category or
/// target-root label must be granted in every non-empty namespace.
pub fn item_in_scope(scope: &PrincipalScope, item: &StoredReportItem) -> bool {
    if scope.is_unrestricted() {
        return true;
    }
    let labels = [&item.category, &item.target_root];
    let namespace_ok = |grants: &[String]| {
        grants.is_empty()
            || grants_wildcard(grants)
            || labels
                .iter()
                .any(|label| !label.trim().is_empty() && grant_covers(grants, label))
    };
    namespace_ok(&scope.granted_roots) && namespace_ok(&scope.granted_projects)
}

/// Inputs identifying a scan-coalescing candidate (#195).
#[derive(Debug, Clone, Copy)]
pub(crate) struct CoalesceQuery<'a> {
    /// Starting principal.
    pub caller_pairing: &'a str,
    /// Profile name of the candidate scan.
    pub profile_name: &'a str,
    /// Candidate scope labels.
    pub scope_labels: &'a [String],
    /// Candidate configuration fingerprint.
    pub fingerprint: &'a str,
    /// Jobs retained after a failed terminal write (never coalesced).
    pub retained: &'a HashSet<String>,
}

/// Deterministic scan-coalescing key (#195): profile + sorted scope labels
/// + configuration fingerprint. Order-insensitive in the labels.
pub fn scan_coalesce_key(profile: &str, scope_labels: &[String], fingerprint: &str) -> String {
    let mut labels = normalize_grant_labels(scope_labels);
    labels.sort();
    hash_hex(&format!("{profile}|{}|{fingerprint}", labels.join(",")))
}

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

impl LeaseQuery<'_> {
    fn contest(&self) -> LeaseContest<'_> {
        LeaseContest {
            now: self.now,
            contender_pairing: self.contender_pairing,
        }
    }
}

/// One visible cross-principal decision conflict (#195).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemConflict {
    /// Item whose decisions disagree.
    pub item_id: String,
    /// Effective decision after precedence (the winner).
    pub effective: String,
    /// Distinct decision kinds present (`approve`/`reject`/`defer`/`hold`).
    pub kinds: Vec<String>,
    /// Distinct deciding pairings, sorted.
    pub pairings: Vec<String>,
}

/// The registered scope for one pairing (empty/unrestricted when none was
/// ever registered — the legacy meaning).
pub(crate) fn grants_for(state: &JobsState, pairing_id: &str) -> PrincipalScope {
    state
        .principal_scopes
        .iter()
        .find(|scope| scope.pairing_id == pairing_id)
        .cloned()
        .unwrap_or_else(|| PrincipalScope {
            pairing_id: pairing_id.to_string(),
            granted_roots: Vec::new(),
            granted_projects: Vec::new(),
        })
}

/// Whether `pairing_id` may see this job: owner or coalesced co-owner,
/// and the pairing's granted scope covers the job. `None` is the local
/// GUI user, who may reach every job.
pub(crate) fn job_visible_to(state: &JobsState, job: &StoredJob, pairing_id: Option<&str>) -> bool {
    let Some(pairing) = pairing_id else {
        return true;
    };
    let is_party =
        job.pairing_id == pairing || job.shared_pairings.iter().any(|shared| shared == pairing);
    is_party && scope_covers_job(&grants_for(state, pairing), job)
}

/// Audit event name for one access denial against an existing job, or
/// `None` when the job does not exist or is visible (nothing to audit).
fn denial_event(state: &JobsState, job: &StoredJob, pairing_id: &str) -> Option<&'static str> {
    if job_visible_to(state, job, Some(pairing_id)) {
        return None;
    }
    let is_party = job.pairing_id == pairing_id
        || job
            .shared_pairings
            .iter()
            .any(|shared| shared == pairing_id);
    Some(if is_party {
        "scope_access_denied"
    } else {
        "cross_principal_access_denied"
    })
}

/// The handle and caller probed by [`record_denial`], plus the audit
/// timestamp for the recorded event.
pub(crate) struct DenialQuery<'a> {
    /// Job handle being probed.
    pub job_id: &'a str,
    /// Caller pairing denied access.
    pub pairing_id: &'a str,
    /// Audit timestamp (unix seconds).
    pub now: u64,
}

/// Record (inside the caller's transaction) one access-denial audit event
/// when the job exists but is not visible to the caller. Returns whether
/// an event was recorded (the caller marks the transaction dirty then).
pub(crate) fn record_denial(state: &mut JobsState, query: DenialQuery<'_>) -> bool {
    let DenialQuery {
        job_id,
        pairing_id,
        now,
    } = query;
    let Some(job) = state.jobs.iter().find(|job| job.job_id == job_id) else {
        return false;
    };
    let Some(event) = denial_event(state, job, pairing_id) else {
        return false;
    };
    record_event(
        state,
        AuditEventInput {
            now,
            event,
            job_id,
            pairing_id,
            item_id: None,
            outcome: Some("denied"),
        },
    );
    true
}

/// Whether a lease record's owner is this very process instance
/// (pid match, and creation-token match when one was recorded).
fn owner_is_current_instance(record: &ExecutionRecord) -> bool {
    if record.owner_pid != std::process::id() {
        return false;
    }
    if record.owner_creation_token == 0 {
        return true;
    }
    let current = sweeper_core::elevation::current_process_creation_token()
        .map(|token| token.get())
        .unwrap_or(0);
    current == 0 || current == record.owner_creation_token
}

/// The pairing identity recorded as lease owner (legacy records fall
/// back to the claim's pairing).
fn lease_owner_of(record: &ExecutionRecord) -> &str {
    if record.lease_owner_pairing_id.is_empty() {
        &record.pairing_id
    } else {
        &record.lease_owner_pairing_id
    }
}

/// Whether an expired lease may be reclaimed by `contender_pairing`
/// (#195): time expiry alone never reclaims a lease whose owner
/// instance is still this live process AND contends for itself — the
/// dead-owner sweep governs that case (ADR 0007). A different
/// principal, or a restarted process, may reclaim on expiry.
/// The contender and instant evaluated against lease expiry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LeaseContest<'a> {
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Pairing contending for the leased work.
    pub contender_pairing: &'a str,
}

fn lease_reclaimable(record: &ExecutionRecord, contest: LeaseContest<'_>) -> bool {
    let LeaseContest {
        now,
        contender_pairing,
    } = contest;
    let expired = record.state == ExecutionState::InProgress
        && record.lease_expires_at_unix_secs != 0
        && now >= record.lease_expires_at_unix_secs;
    expired && (!owner_is_current_instance(record) || lease_owner_of(record) != contender_pairing)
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
    /// Register (upsert) one principal's granted scope (#195). Audited.
    pub fn set_principal_scope(&self, scope: PrincipalScope, now: u64) -> Result<(), JobError> {
        let scope = scope.normalized();
        let pairing_id = scope.pairing_id.clone();
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                match state
                    .principal_scopes
                    .iter_mut()
                    .find(|existing| existing.pairing_id == pairing_id)
                {
                    Some(existing) => *existing = scope.clone(),
                    None => state.principal_scopes.push(scope),
                }
                record_event(
                    state,
                    AuditEventInput {
                        now,
                        event: "principal_scope_updated",
                        job_id: "",
                        pairing_id: &pairing_id,
                        item_id: None,
                        outcome: None,
                    },
                );
                (Ok(()), true)
            },
        )
    }

    /// The registered scope for one pairing, when one was ever set.
    pub fn principal_scope(&self, pairing_id: &str) -> Result<Option<PrincipalScope>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                let found = state
                    .principal_scopes
                    .iter()
                    .find(|scope| scope.pairing_id == pairing_id)
                    .cloned();
                (Ok(found), false)
            },
        )?;
        Ok(result)
    }

    /// Every audit event in the store (shared read; tests only today).
    #[cfg(test)]
    pub(crate) fn audit_trail(&self) -> Result<Vec<JobAuditEvent>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(state.audit.clone()), false),
        )?;
        Ok(result)
    }

    /// Append one cross-principal/scope denial audit event in its own
    /// exclusive transaction (read surfaces carry no timestamp or write
    /// mode, so the denial is recorded after the failed read released
    /// its lock). No-op when the job is absent or visible.
    pub(crate) fn record_cross_principal_denial(&self, job_id: &str, pairing_id: &str) {
        let now = super::audit::wall_now_unix_secs();
        let _ = self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let recorded = record_denial(
                    state,
                    DenialQuery {
                        job_id,
                        pairing_id,
                        now,
                    },
                );
                (Ok(()), recorded)
            },
        );
    }

    /// The deterministic coalesce candidate for a new scan start (#195):
    /// an active, non-retained, non-cancelling job with the same coalesce
    /// key whose scope the caller covers, oldest (then smallest handle)
    /// first.
    pub(crate) fn coalesce_candidate(
        &self,
        state: &JobsState,
        query: CoalesceQuery<'_>,
    ) -> Option<StoredJob> {
        let CoalesceQuery {
            caller_pairing,
            profile_name,
            scope_labels,
            fingerprint,
            retained,
        } = query;
        let key = scan_coalesce_key(profile_name, scope_labels, fingerprint);
        let caller_scope = grants_for(state, caller_pairing);
        let mut candidates: Vec<&StoredJob> = state
            .jobs
            .iter()
            .filter(|job| {
                job.status.is_active()
                    && !job.cancel_requested
                    && !retained.contains(&job.job_id)
                    && scan_coalesce_key(&job.profile, &job.scope_labels, &job.config_fingerprint)
                        == key
                    && scope_covers_job(&caller_scope, job)
            })
            .collect();
        candidates.sort_by(|left, right| {
            (left.created_at_unix_secs, &left.job_id)
                .cmp(&(right.created_at_unix_secs, &right.job_id))
        });
        candidates.first().map(|job| (*job).clone())
    }

    /// Live leases overlapping one job (optionally restricted to a
    /// visible principal), priority-sorted. Visibility is enforced:
    /// an invisible job is `NotFound` like every other handle surface.
    pub fn job_leases(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
        now: u64,
    ) -> Result<Vec<LeaseInfo>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                let Some(job) = super::store::find_owned(state, job_id, pairing_id).cloned() else {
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
            leases.push(LeaseInfo {
                scope,
                job_id: record.job_id.clone(),
                owner_pairing_id: if record.lease_owner_pairing_id.is_empty() {
                    record.pairing_id.clone()
                } else {
                    record.lease_owner_pairing_id.clone()
                },
                expires_at_unix_secs: record.lease_expires_at_unix_secs,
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

    /// Visible decision conflicts for one job (#195): items carrying both
    /// an approval and a reject/defer/hold, with the precedence winner.
    /// Restricted callers see only conflicts on in-scope items.
    pub fn job_conflicts(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
    ) -> Result<Vec<ItemConflict>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                let Some(job) = super::store::find_owned(state, job_id, pairing_id).cloned() else {
                    return (Err(JobError::NotFound), false);
                };
                let records: Vec<StoredItemDecision> = state
                    .item_decisions
                    .iter()
                    .filter(|record| record.job_id == job_id)
                    .cloned()
                    .collect();
                if records.is_empty() {
                    return (Ok(Vec::new()), false);
                }
                let caller_scope = pairing_id.map(|pairing| grants_for(state, pairing));
                let conflicts = build_conflicts(
                    self,
                    state,
                    ConflictQuery {
                        job: &job,
                        records: &records,
                        caller_scope: caller_scope.as_ref(),
                    },
                );
                (conflicts, false)
            },
        )?;
        Ok(result)
    }
}

/// Conflict kinds present for one item's records, labels sorted-stable in
/// decision order (approve, reject, defer, hold).
fn conflict_kinds(records: &[StoredItemDecision]) -> Vec<String> {
    let has = |kind: DecisionKind| records.iter().any(|record| record.decision == kind);
    let hold = records.iter().any(|record| {
        record.source == DecisionSource::LocalUser && record.decision == DecisionKind::Reject
    });
    let mut kinds = Vec::new();
    if has(DecisionKind::Approve) {
        kinds.push("approve".to_string());
    }
    if has(DecisionKind::Reject) {
        kinds.push("reject".to_string());
    }
    if has(DecisionKind::Defer) {
        kinds.push("defer".to_string());
    }
    if hold {
        kinds.push("hold".to_string());
    }
    kinds
}

/// Whether these kinds disagree (an approval against any block).
fn kinds_conflict(kinds: &[String]) -> bool {
    kinds.iter().any(|kind| kind == "approve")
        && kinds
            .iter()
            .any(|kind| kind == "reject" || kind == "defer" || kind == "hold")
}

/// One item's conflict summary when its kinds disagree.
fn conflict_for_item(item_id: &str, records: &[StoredItemDecision]) -> Option<ItemConflict> {
    let kinds = conflict_kinds(records);
    if !kinds_conflict(&kinds) {
        return None;
    }
    let mut pairings: Vec<&str> = records
        .iter()
        .map(|record| record.pairing_id.as_str())
        .collect();
    pairings.sort();
    pairings.dedup();
    Some(ItemConflict {
        item_id: item_id.to_string(),
        effective: effective_decision(records).label().to_string(),
        kinds,
        pairings: pairings.iter().map(|pairing| pairing.to_string()).collect(),
    })
}

/// The job, its decision records, and the caller's scope considered by
/// [`build_conflicts`].
#[derive(Debug, Clone, Copy)]
struct ConflictQuery<'a> {
    job: &'a StoredJob,
    records: &'a [StoredItemDecision],
    caller_scope: Option<&'a PrincipalScope>,
}

/// Load the job's items only when the caller scope restricts visibility.
fn restricted_items(
    store: &JobStore,
    state: &JobsState,
    query: ConflictQuery<'_>,
    restricted: bool,
) -> Result<Vec<StoredReportItem>, JobError> {
    if restricted {
        store.load_all_items_from_state(state, &query.job.job_id)
    } else {
        Ok(Vec::new())
    }
}

/// Whether `item_id` is visible under the caller scope (`items` is empty
/// for unrestricted callers, who see every item).
fn item_visible(
    query: ConflictQuery<'_>,
    restricted: bool,
    items: &[StoredReportItem],
    item_id: &str,
) -> bool {
    if !restricted {
        return true;
    }
    let scope = query.caller_scope.expect("checked restricted");
    items
        .iter()
        .find(|item| item.item_id == item_id)
        .is_some_and(|item| item_in_scope(scope, item))
}

/// Owned decision records grouped by item id (one pass over `records`).
fn records_by_item(records: &[StoredItemDecision]) -> HashMap<&str, Vec<StoredItemDecision>> {
    let mut grouped: HashMap<&str, Vec<StoredItemDecision>> = HashMap::new();
    for record in records {
        grouped
            .entry(record.item_id.as_str())
            .or_default()
            .push(record.clone());
    }
    grouped
}

/// Build the conflict list for one job, restricting to in-scope items for
/// a restricted caller (items are loaded only when a scope restricts).
fn build_conflicts(
    store: &JobStore,
    state: &JobsState,
    query: ConflictQuery<'_>,
) -> Result<Vec<ItemConflict>, JobError> {
    let restricted = query
        .caller_scope
        .is_some_and(|scope| !scope.is_unrestricted());
    let items = restricted_items(store, state, query, restricted)?;
    let grouped = records_by_item(query.records);
    let mut item_ids: Vec<&str> = grouped.keys().copied().collect();
    item_ids.sort();
    let mut conflicts = Vec::new();
    for item_id in item_ids {
        if !item_visible(query, restricted, &items, item_id) {
            continue;
        }
        if let Some(conflict) = conflict_for_item(item_id, &grouped[item_id]) {
            conflicts.push(conflict);
        }
    }
    Ok(conflicts)
}

#[cfg(test)]
#[path = "coordination_tests.rs"]
mod tests;
