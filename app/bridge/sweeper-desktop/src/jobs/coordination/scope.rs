//! Granted-scope definitions (#195): the per-principal label scope,
//! coverage rules, the deterministic coalesce key, and the audited
//! scope-mirror registration in the job store.

use std::collections::HashSet;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::pairing::{hash_hex, normalize_grant_labels};

use super::super::audit::{record_event, AuditEventInput};
use super::super::model::{JobError, StoredJob, StoredReportItem};
use super::super::store::{JobStore, JobsState, LockedStateContext};
use super::access::grants_for;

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
    /// Monotonic grant revision (#195 round 2): the pairing store bumps
    /// it on every grants write. The mirror refuses a registration
    /// carrying an older revision, so a request authenticated before a
    /// narrowing can never restore wider grants over the newer scope.
    /// Legacy records read as revision 0.
    #[serde(default)]
    pub revision: u64,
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
            revision: self.revision,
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
pub fn scope_covers_profile(
    scope: &PrincipalScope,
    profile: &super::super::profile::ScanProfile,
) -> bool {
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

/// Parameters for registering one principal scope mirror (#195 round
/// 2): the scope (with its grant revision), the audit timestamp, and
/// the caller's original absolute lock deadline.
#[derive(Debug, Clone)]
pub struct SetPrincipalScopeParams {
    /// Scope mirror to register for its pairing.
    pub scope: PrincipalScope,
    /// Audit timestamp (unix seconds).
    pub now: u64,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
}

impl JobStore {
    /// Register (upsert) one principal's granted scope (#195). Audited.
    pub fn set_principal_scope(&self, scope: PrincipalScope, now: u64) -> Result<(), JobError> {
        self.set_principal_scope_with_deadline(SetPrincipalScopeParams {
            scope,
            now,
            lock_deadline: None,
        })
    }

    /// [`Self::set_principal_scope`] with the caller's original absolute
    /// deadline carried into the lock wait instead of a fresh budget.
    /// A registration carrying an older grant revision than the stored
    /// mirror is rejected (`NotFound`, fail-closed) without touching
    /// the newer scope: callers must not continue under either snapshot
    /// after a stale write (see `DaemonService::register_principal_scope`).
    pub fn set_principal_scope_with_deadline(
        &self,
        params: SetPrincipalScopeParams,
    ) -> Result<(), JobError> {
        let SetPrincipalScopeParams {
            scope,
            now,
            lock_deadline,
        } = params;
        let scope = scope.normalized();
        let pairing_id = scope.pairing_id.clone();
        let revision = scope.revision;
        self.with_locked_state(
            LockedStateContext {
                exclusive: true,
                lock_deadline,
            },
            |state| {
                match state
                    .principal_scopes
                    .iter_mut()
                    .find(|existing| existing.pairing_id == pairing_id)
                {
                    Some(existing) if revision < existing.revision => {
                        return (Err(JobError::NotFound), false);
                    }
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
        self.principal_scope_with_deadline(pairing_id, None)
    }

    /// [`Self::principal_scope`] with the caller's original deadline.
    pub fn principal_scope_with_deadline(
        &self,
        pairing_id: &str,
        lock_deadline: Option<Instant>,
    ) -> Result<Option<PrincipalScope>, JobError> {
        let result = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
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
}

impl JobStore {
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
}
