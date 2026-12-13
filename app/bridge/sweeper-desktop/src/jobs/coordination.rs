//! Multi-agent coordination (#195): per-principal granted roots/projects,
//! cross-principal scan coalescing, generalized execution leases, and
//! decision-conflict summaries over the shared job store. Semantics are
//! specified in ADR 0008; this module is the single implementation home so
//! transport layers (MCP, daemon service, GUI) never re-derive them.

use std::collections::HashSet;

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

/// Record (inside the caller's transaction) one access-denial audit event
/// when the job exists but is not visible to the caller. Returns whether
/// an event was recorded (the caller marks the transaction dirty then).
pub(crate) fn record_denial(
    state: &mut JobsState,
    job_id: &str,
    pairing_id: &str,
    now: u64,
) -> bool {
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
fn lease_reclaimable(record: &ExecutionRecord, now: u64, contender_pairing: &str) -> bool {
    let expired = record.state == ExecutionState::InProgress
        && record.lease_expires_at_unix_secs != 0
        && now >= record.lease_expires_at_unix_secs;
    expired && (!owner_is_current_instance(record) || lease_owner_of(record) != contender_pairing)
}

/// Whether a lease still blocks `contender_pairing`: unexpired, or
/// expired-but-not-reclaimable by this contender.
fn lease_blocks(record: &ExecutionRecord, now: u64, contender_pairing: &str) -> bool {
    record.state == ExecutionState::InProgress && !lease_reclaimable(record, now, contender_pairing)
}

/// Abandon every reclaimable expired lease; `true` when any moved.
pub(crate) fn reclaim_expired_leases(
    state: &mut JobsState,
    now: u64,
    contender_pairing: &str,
) -> bool {
    let expired: Vec<(String, String)> = state
        .executions
        .iter()
        .filter(|record| lease_reclaimable(record, now, contender_pairing))
        .map(|record| (record.job_id.clone(), record.pairing_id.clone()))
        .collect();
    for record in &mut state.executions {
        if lease_reclaimable(record, now, contender_pairing) {
            record.state = ExecutionState::Abandoned;
        }
    }
    for (job_id, pairing_id) in &expired {
        record_event(
            state,
            AuditEventInput {
                now,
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
                let recorded = record_denial(state, job_id, pairing_id, now);
                (Ok(()), recorded)
            },
        );
    }

    /// The deterministic coalesce candidate for a new scan start (#195):
    /// an active, non-retained job with the same coalesce key whose scope
    /// the caller covers, oldest (then smallest handle) first.
    pub(crate) fn coalesce_candidate(
        &self,
        state: &JobsState,
        caller_pairing: &str,
        profile_name: &str,
        scope_labels: &[String],
        fingerprint: &str,
        retained: &HashSet<String>,
    ) -> Option<StoredJob> {
        let key = scan_coalesce_key(profile_name, scope_labels, fingerprint);
        let caller_scope = grants_for(state, caller_pairing);
        let mut candidates: Vec<&StoredJob> = state
            .jobs
            .iter()
            .filter(|job| {
                job.status.is_active()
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
                let leases = self.live_leases_locked(state, &job, &items, now, contender);
                (Ok(leases), false)
            },
        )?;
        Ok(result)
    }

    /// Every live, unexpired lease overlapping `candidate` (including a
    /// plan lease on the candidate itself), priority-sorted.
    pub(crate) fn live_leases_locked(
        &self,
        state: &JobsState,
        candidate: &StoredJob,
        candidate_items: &[StoredReportItem],
        now: u64,
        contender_pairing: &str,
    ) -> Vec<LeaseInfo> {
        let mut leases: Vec<LeaseInfo> = Vec::new();
        for record in &state.executions {
            if !lease_blocks(record, now, contender_pairing) {
                continue;
            }
            let Some(other) = state.jobs.iter().find(|job| job.job_id == record.job_id) else {
                continue;
            };
            // A lease whose job vanished classifies only by plan identity.
            let other_items = if other.job_id == candidate.job_id {
                candidate_items.to_vec()
            } else {
                self.load_all_items_from_state(state, &other.job_id)
                    .unwrap_or_default()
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
        leases
    }

    /// The highest-priority live lease blocking a fresh claim on
    /// `candidate`, with the claiming surface of the blocking record.
    pub(crate) fn blocking_lease(
        &self,
        state: &JobsState,
        candidate: &StoredJob,
        candidate_items: &[StoredReportItem],
        now: u64,
        contender_pairing: &str,
    ) -> Option<(LeaseInfo, ClaimOwnerKind)> {
        let leases =
            self.live_leases_locked(state, candidate, candidate_items, now, contender_pairing);
        let first = leases.first()?;
        let record = state.executions.iter().find(|record| {
            record.job_id == first.job_id && lease_blocks(record, now, contender_pairing)
        })?;
        Some((first.clone(), lease_owner_kind(record)))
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
                let conflicts = build_conflicts(&job, &records, caller_scope.as_ref(), self, state);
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

/// Build the conflict list for one job, restricting to in-scope items for
/// a restricted caller (items are loaded only when a scope restricts).
fn build_conflicts(
    job: &StoredJob,
    records: &[StoredItemDecision],
    caller_scope: Option<&PrincipalScope>,
    store: &JobStore,
    state: &JobsState,
) -> Result<Vec<ItemConflict>, JobError> {
    let restricted = caller_scope.is_some_and(|scope| !scope.is_unrestricted());
    let items = if restricted {
        store.load_all_items_from_state(state, &job.job_id)?
    } else {
        Vec::new()
    };
    let in_scope = |item_id: &str| {
        !restricted
            || items
                .iter()
                .find(|item| item.item_id == item_id)
                .is_some_and(|item| item_in_scope(caller_scope.expect("checked"), item))
    };
    let mut item_ids: Vec<&str> = Vec::new();
    for record in records {
        if !item_ids.contains(&record.item_id.as_str()) {
            item_ids.push(&record.item_id);
        }
    }
    item_ids.sort();
    let mut conflicts = Vec::new();
    for item_id in item_ids {
        if !in_scope(item_id) {
            continue;
        }
        let mine: Vec<&StoredItemDecision> = records
            .iter()
            .filter(|record| record.item_id == item_id)
            .collect();
        let owned: Vec<StoredItemDecision> = mine.iter().map(|record| (*record).clone()).collect();
        if let Some(conflict) = conflict_for_item(item_id, &owned) {
            conflicts.push(conflict);
        }
    }
    Ok(conflicts)
}

#[cfg(test)]
mod tests {
    use super::super::decisions::{ClaimExecutionParams, DecisionKind, ItemDecisionInput};
    use super::super::model::{JobError, JobOutcome, JobProgress, StoredReportItem};
    use super::super::profile::profile_by_name;
    use super::super::store::JobStore;
    use super::{
        item_in_scope, scan_coalesce_key, scope_covers_job, LeaseScope, PrincipalScope,
        EXECUTION_LEASE_TTL_SECS,
    };
    use crate::jobs::{config_fingerprint, CreateJobParams, FinishJobParams, ReportPageQuery};
    use sweeper_core::settings::SweeperSettings;
    use sweeper_core::Risk;

    fn scope(pairing: &str, roots: &[&str], projects: &[&str]) -> PrincipalScope {
        PrincipalScope {
            pairing_id: pairing.to_string(),
            granted_roots: roots.iter().map(|s| s.to_string()).collect(),
            granted_projects: projects.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn item(id: &str, category: &str, path: &str, root: &str) -> StoredReportItem {
        StoredReportItem {
            item_id: id.to_string(),
            category: category.to_string(),
            label: "Label".to_string(),
            risk: Risk::Safe,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: path.to_string(),
            target_root: root.to_string(),
            mtime_unix_secs: None,
            file_identity: None,
        }
    }

    fn fingerprint() -> String {
        config_fingerprint("full", &SweeperSettings::default())
    }

    fn create_active(store: &JobStore, pairing: &str, fingerprint: &str, now: u64) -> String {
        let (job, _) = store
            .create_or_existing(CreateJobParams {
                pairing_id: pairing.to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: fingerprint.to_string(),
                now_unix_secs: now,
            })
            .expect("create job");
        store.mark_running(&job.job_id, now).expect("mark running");
        job.job_id
    }

    fn finish_completed(store: &JobStore, job_id: &str, items: Vec<StoredReportItem>) {
        store
            .finish(FinishJobParams {
                job_id,
                outcome: JobOutcome::Completed {
                    categories: Vec::new(),
                    items,
                },
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
    }

    fn completed_job(
        store: &JobStore,
        pairing: &str,
        fingerprint: &str,
        items: Vec<StoredReportItem>,
    ) -> String {
        let job_id = create_active(store, pairing, fingerprint, 1000);
        finish_completed(store, &job_id, items);
        job_id
    }

    fn submit(
        store: &JobStore,
        job_id: &str,
        pairing: &str,
        version: u64,
        key: &str,
        decisions: Vec<ItemDecisionInput>,
    ) -> Result<crate::jobs::DecisionSubmissionResult, JobError> {
        store.submit_decisions(crate::jobs::SubmitDecisionsParams {
            job_id,
            pairing_id: pairing,
            principal_name: "Host",
            expected_plan_version: version,
            idempotency_key: key,
            decisions,
            now_unix_secs: 2000,
            lock_deadline: None,
        })
    }

    fn decide(id: &str, kind: DecisionKind) -> ItemDecisionInput {
        ItemDecisionInput {
            item_id: id.to_string(),
            decision: kind,
        }
    }

    fn claim(
        store: &JobStore,
        job_id: &str,
        pairing: &str,
        key: &str,
        now: u64,
    ) -> Result<crate::jobs::ExecutionClaim, JobError> {
        store.claim_execution(ClaimExecutionParams {
            job_id,
            pairing_id: Some(pairing),
            expected_plan_version: 1,
            idempotency_key: key,
            now_unix_secs: now,
            lock_deadline: None,
            settings_read_failed: false,
        })
    }

    fn audit_events(store: &JobStore, event: &str, pairing: &str) -> usize {
        store
            .audit_trail()
            .expect("audit trail")
            .iter()
            .filter(|record| record.event == event && record.pairing_id == pairing)
            .count()
    }

    #[test]
    fn scope_coverage_empty_is_unrestricted_and_wildcard_covers_all() {
        let store = JobStore::new_in_memory();
        let job_id = create_active(&store, "pairing-a", &fingerprint(), 1000);
        let job = store.get(&job_id, None).expect("job");
        assert!(scope_covers_job(&scope("pairing-a", &[], &[]), &job));
        assert!(scope_covers_job(&scope("pairing-a", &["*"], &[]), &job));
        assert!(scope_covers_job(&scope("pairing-a", &["full"], &[]), &job));
        assert!(!scope_covers_job(
            &scope("pairing-a", &["developer-caches"], &[]),
            &job
        ));
        let temp = item("i", "user-temp", "a.tmp", "root-a");
        assert!(item_in_scope(&scope("p", &[], &[]), &temp));
        assert!(item_in_scope(&scope("p", &["root-a"], &[]), &temp));
        assert!(!item_in_scope(&scope("p", &["root-b"], &[]), &temp));
    }

    #[test]
    fn coalesce_key_is_deterministic_and_scope_sensitive() {
        let labels = vec!["C:".to_string(), "configured-locations".to_string()];
        let mut reversed = labels.clone();
        reversed.reverse();
        assert_eq!(
            scan_coalesce_key("full", &labels, "fp"),
            scan_coalesce_key("full", &reversed, "fp"),
            "scope label order must not split the key"
        );
        assert_ne!(
            scan_coalesce_key("full", &labels, "fp"),
            scan_coalesce_key("full", &labels, "other-fp")
        );
        assert_ne!(
            scan_coalesce_key("full", &labels, "fp"),
            scan_coalesce_key("developer-caches", &labels, "fp")
        );
    }

    #[test]
    fn cross_principal_coalesce_shares_active_job_and_completed_job_is_not_coalesced() {
        let store = JobStore::new_in_memory();
        store
            .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
            .expect("scope a");
        store
            .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
            .expect("scope b");
        let first = create_active(&store, "pairing-a", &fingerprint(), 1000);
        let (again, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-b".to_string(),
                principal_name: "Host B".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: fingerprint(),
                now_unix_secs: 1002,
            })
            .expect("coalesced start");
        assert!(
            deduped,
            "identical active scan must coalesce across principals"
        );
        assert_eq!(again.job_id, first);
        // The co-principal can now read the shared job.
        store
            .get(&first, Some("pairing-b"))
            .expect("co-owner reads shared job");

        finish_completed(
            &store,
            &first,
            vec![item("i1", "user-temp", "a.tmp", "root-a")],
        );
        let (fresh, deduped_after) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-b".to_string(),
                principal_name: "Host B".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: fingerprint(),
                now_unix_secs: 1003,
            })
            .expect("post-completion start");
        assert!(!deduped_after, "completed scans are never coalesced");
        assert_ne!(fresh.job_id, first);
    }

    #[test]
    fn differing_fingerprint_and_disjoint_scope_do_not_coalesce() {
        let store = JobStore::new_in_memory();
        store
            .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
            .expect("scope a");
        store
            .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
            .expect("scope b");
        store
            .set_principal_scope(scope("pairing-c", &["developer-caches"], &[]), 900)
            .expect("scope c");
        let first = create_active(&store, "pairing-a", &fingerprint(), 1000);
        let (other_fp, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-b".to_string(),
                principal_name: "Host B".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: "different-fingerprint".to_string(),
                now_unix_secs: 1001,
            })
            .expect("different fingerprint start");
        assert!(!deduped);
        assert_ne!(other_fp.job_id, first);
        let (disjoint, deduped_disjoint) = store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-c".to_string(),
                principal_name: "Host C".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: fingerprint(),
                now_unix_secs: 1002,
            })
            .expect("disjoint scope start");
        assert!(!deduped_disjoint, "out-of-scope starts must not coalesce");
        assert_ne!(disjoint.job_id, first);
    }

    #[test]
    fn out_of_scope_and_cross_principal_handles_are_denied_and_audited() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-a",
            &fingerprint(),
            vec![item("i1", "user-temp", "a.tmp", "root-a")],
        );
        // pairing-c is neither owner nor co-owner: every handle surface denies.
        assert_eq!(
            store.get(&job_id, Some("pairing-c")).err(),
            Some(JobError::NotFound)
        );
        assert_eq!(
            store
                .report_page_query(ReportPageQuery {
                    job_id: &job_id,
                    pairing_id: Some("pairing-c"),
                    offset: 0,
                    limit: 50,
                    lock_deadline: None,
                })
                .err(),
            Some(JobError::NotFound)
        );
        assert_eq!(
            submit(
                &store,
                &job_id,
                "pairing-c",
                1,
                "k-c",
                vec![decide("i1", DecisionKind::Reject)],
            )
            .err(),
            Some(JobError::NotFound)
        );
        assert_eq!(
            claim(&store, &job_id, "pairing-c", "exec-c", 1500).err(),
            Some(JobError::NotFound)
        );
        assert_eq!(
            audit_events(&store, "cross_principal_access_denied", "pairing-c"),
            4
        );

        // The owner whose grants no longer cover the job scope is denied too.
        store
            .set_principal_scope(scope("pairing-a", &["developer-caches"], &[]), 1600)
            .expect("restrict owner");
        assert_eq!(
            store.get(&job_id, Some("pairing-a")).err(),
            Some(JobError::NotFound)
        );
        assert_eq!(audit_events(&store, "scope_access_denied", "pairing-a"), 1);
        // The local GUI user (no principal) still sees the job.
        store.get(&job_id, None).expect("local user reads any job");
    }

    /// Arrange: pairing-a starts a scan, pairing-b (grants `full` +
    /// `user-temp`) coalesces onto it as co-owner, and the job completes
    /// with one in-scope and one out-of-scope item for B.
    fn coalesced_two_item_job(store: &JobStore) -> String {
        store
            .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
            .expect("scope a");
        store
            .set_principal_scope(scope("pairing-b", &["full", "user-temp"], &[]), 900)
            .expect("scope b");
        let job_id = create_active(store, "pairing-a", &fingerprint(), 1000);
        store
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-b".to_string(),
                principal_name: "Host B".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: fingerprint(),
                now_unix_secs: 1002,
            })
            .expect("coalesce as co-owner");
        finish_completed(
            store,
            &job_id,
            vec![
                item("i1", "user-temp", "a.tmp", "root-a"),
                item("i2", "gradle-cache", "b.tmp", "root-b"),
            ],
        );
        job_id
    }

    #[test]
    fn co_owner_decides_only_in_scope_items_and_reject_wins_across_principals() {
        let store = JobStore::new_in_memory();
        let job_id = coalesced_two_item_job(&store);
        // B's report is filtered to its granted category.
        let page = store
            .report_page_query(ReportPageQuery {
                job_id: &job_id,
                pairing_id: Some("pairing-b"),
                offset: 0,
                limit: 50,
                lock_deadline: None,
            })
            .expect("co-owner report");
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].item_id, "i1");
        assert_eq!(page.total_item_count, 1);
        // A approves i1; B rejects i1 (in scope) -> reject wins.
        let approved = submit(
            &store,
            &job_id,
            "pairing-a",
            1,
            "k-a",
            vec![decide("i1", DecisionKind::Approve)],
        )
        .expect("owner approve");
        assert_eq!(approved.outcomes[0].effective, "approve");
        let rejected = submit(
            &store,
            &job_id,
            "pairing-b",
            2,
            "k-b",
            vec![decide("i1", DecisionKind::Reject)],
        )
        .expect("co-owner reject");
        assert_eq!(rejected.outcomes[0].effective, "reject");
        // B deciding the out-of-scope item is denied and audited.
        let denied = submit(
            &store,
            &job_id,
            "pairing-b",
            3,
            "k-b2",
            vec![decide("i2", DecisionKind::Approve)],
        );
        assert_eq!(denied.err(), Some(JobError::InvalidInput));
        assert_eq!(
            audit_events(&store, "decision_denied_out_of_scope", "pairing-b"),
            1
        );
        // The conflict is visible to both principals and the local user.
        let conflicts = store.job_conflicts(&job_id, None).expect("conflicts");
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].item_id, "i1");
        assert_eq!(conflicts[0].effective, "reject");
        assert!(conflicts[0].kinds.iter().any(|k| k == "approve"));
        assert!(conflicts[0].kinds.iter().any(|k| k == "reject"));
        assert_eq!(conflicts[0].pairings.len(), 2);
    }

    #[test]
    fn precedence_matrix_reject_defer_and_local_hold_win_over_approval() {
        use crate::jobs::{effective_decision, DecisionSource, StoredItemDecision};
        let record =
            |pairing: &str, source: DecisionSource, kind: DecisionKind| StoredItemDecision {
                job_id: "job".to_string(),
                item_id: "item-1".to_string(),
                pairing_id: pairing.to_string(),
                source,
                decision: kind,
                idempotency_key: "k".to_string(),
                submitted_at_unix_secs: 1,
            };
        let approve_a = record("pairing-a", DecisionSource::Agent, DecisionKind::Approve);
        let reject_b = record("pairing-b", DecisionSource::Agent, DecisionKind::Reject);
        let defer_b = record("pairing-b", DecisionSource::Agent, DecisionKind::Defer);
        let local_hold = record(
            "local-user",
            DecisionSource::LocalUser,
            DecisionKind::Reject,
        );
        let local_approve = record(
            "local-user",
            DecisionSource::LocalUser,
            DecisionKind::Approve,
        );
        assert_eq!(
            effective_decision(&[approve_a.clone(), reject_b]).label(),
            "reject"
        );
        assert_eq!(
            effective_decision(&[approve_a.clone(), defer_b]).label(),
            "defer"
        );
        assert_eq!(
            effective_decision(&[approve_a.clone(), local_hold.clone()]).label(),
            "reject",
            "local hold wins over agent approval"
        );
        assert_eq!(
            effective_decision(&[local_approve.clone(), local_hold]).label(),
            "reject",
            "local hold wins even over a local approval"
        );
        // Documented ADR 0007 exception: a local approval beats an agent defer.
        // (Rebuilt here because defer_b was moved above.)
        let defer_b2 = record("pairing-b", DecisionSource::Agent, DecisionKind::Defer);
        assert_eq!(
            effective_decision(&[defer_b2, local_approve]).label(),
            "approve_local"
        );
    }

    #[test]
    fn lease_expires_and_expired_lease_is_reclaimable_by_another_plan() {
        let store = JobStore::new_in_memory();
        let job1 = completed_job(
            &store,
            "pairing-a",
            &fingerprint(),
            vec![item("i1", "user-temp", "a.tmp", "shared-root")],
        );
        let job2 = completed_job(
            &store,
            "pairing-b",
            "fp-other",
            vec![item("i2", "user-temp", "b.tmp", "shared-root")],
        );
        claim(&store, &job1, "pairing-a", "exec-1", 1000).expect("first claim");
        let blocked = claim(&store, &job2, "pairing-b", "exec-2", 1001);
        assert!(
            matches!(blocked, Err(JobError::ExecutionInProgress { .. })),
            "overlapping worktree lease must block: {blocked:?}"
        );
        assert_eq!(
            audit_events(&store, "execution_lease_denied", "pairing-b"),
            1
        );
        let leases = store
            .job_leases(&job2, Some("pairing-b"), 1001)
            .expect("leases");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].scope, LeaseScope::Worktree);
        assert_eq!(leases[0].owner_pairing_id, "pairing-a");
        assert_eq!(
            leases[0].expires_at_unix_secs,
            1000 + EXECUTION_LEASE_TTL_SECS
        );
        // After expiry the first lease no longer blocks.
        let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
        claim(&store, &job2, "pairing-b", "exec-2", late).expect("expired lease reclaimed");
    }

    #[test]
    fn lease_scopes_cover_item_and_repository_overlaps() {
        let store = JobStore::new_in_memory();
        store
            .set_principal_scope(scope("pairing-a", &["*"], &["proj-x"]), 900)
            .expect("scope a");
        let job1 = completed_job(
            &store,
            "pairing-a",
            &fingerprint(),
            vec![item("i1", "user-temp", "a.tmp", "root-1")],
        );
        claim(&store, &job1, "pairing-a", "exec-1", 1000).expect("first claim");
        // Same item path under a different root: Item scope blocks.
        store
            .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
            .expect("scope b");
        let item_job = completed_job(
            &store,
            "pairing-b",
            "fp-item",
            vec![item("i2", "user-temp", "a.tmp", "root-2")],
        );
        assert!(
            matches!(
                claim(&store, &item_job, "pairing-b", "exec-2", 1001),
                Err(JobError::ExecutionInProgress { .. })
            ),
            "same item path must block"
        );
        let item_leases = store
            .job_leases(&item_job, Some("pairing-b"), 1001)
            .expect("item leases");
        assert_eq!(item_leases[0].scope, LeaseScope::Item);
        // Shared project label: Repository scope blocks even with disjoint roots.
        store
            .set_principal_scope(scope("pairing-c", &["*"], &["proj-x"]), 900)
            .expect("scope c");
        let repo_job = completed_job(
            &store,
            "pairing-c",
            "fp-repo",
            vec![item("i3", "user-temp", "c.tmp", "root-3")],
        );
        // pairing-c's job snapshot carries proj-x; claim must be denied.
        let denied = claim(&store, &repo_job, "pairing-c", "exec-3", 1001);
        assert!(
            matches!(denied, Err(JobError::ExecutionInProgress { .. })),
            "shared project must block: {denied:?}"
        );
        let repo_leases = store
            .job_leases(&repo_job, Some("pairing-c"), 1001)
            .expect("repo leases");
        assert_eq!(repo_leases[0].scope, LeaseScope::Repository);
    }
}
