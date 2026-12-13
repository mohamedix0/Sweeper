//! Decision-conflict summaries (#195): items carrying both an
//! approval and a reject/defer/hold, with the precedence winner,
//! filtered to the caller's item scope for restricted callers.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::super::decisions::{
    current_version_in_state, effective_decision, DecisionKind, DecisionSource, StoredItemDecision,
};
use super::super::model::{JobError, StoredJob, StoredReportItem};
use super::super::store::{JobStore, LockedStateContext};
use super::access::{capture_denial, grants_for};
use super::scope::{item_in_scope, PrincipalScope};

/// Parameters for one `job_conflicts` lookup (#195 round 2).
#[derive(Debug, Clone, Copy)]
pub struct ConflictsLookupQuery<'a> {
    /// Job whose decision conflicts are listed.
    pub job_id: &'a str,
    /// Restricting principal (`None` is the local GUI user).
    pub pairing_id: Option<&'a str>,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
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

impl JobStore {
    /// Visible decision conflicts for one job (#195): items carrying both
    /// an approval and a reject/defer/hold, with the precedence winner.
    /// Restricted callers see only conflicts on in-scope items.
    pub fn job_conflicts(
        &self,
        job_id: &str,
        pairing_id: Option<&str>,
    ) -> Result<Vec<ItemConflict>, JobError> {
        self.job_conflicts_with_deadline(ConflictsLookupQuery {
            job_id,
            pairing_id,
            lock_deadline: None,
        })
    }

    /// [`Self::job_conflicts`] bounded by the caller's original deadline.
    pub fn job_conflicts_with_deadline(
        &self,
        query: ConflictsLookupQuery<'_>,
    ) -> Result<Vec<ItemConflict>, JobError> {
        let (_, conflicts) = self.job_conflicts_and_version_with_deadline(query)?;
        Ok(conflicts)
    }

    /// [`Self::job_conflicts_with_deadline`] plus the plan version,
    /// captured in ONE locked snapshot (#195 round 3): the version and
    /// the conflict inputs can never straddle a concurrent submission,
    /// so a caller never receives new conflicts with a stale version
    /// (which its next submit would reject as stale). Report items for
    /// restricted callers stream outside the metadata lock afterwards.
    /// A denial against the existing job is classified in this same
    /// locked section and audited after release (the earlier status
    /// lookup's capture cannot cover a scope change landing between
    /// the two reads); the caller-visible answer stays `NotFound`.
    pub fn job_conflicts_and_version_with_deadline(
        &self,
        query: ConflictsLookupQuery<'_>,
    ) -> Result<(u64, Vec<ItemConflict>), JobError> {
        let ConflictsLookupQuery {
            job_id,
            pairing_id,
            lock_deadline,
        } = query;
        let locked = self.with_locked_state(
            LockedStateContext {
                exclusive: false,
                lock_deadline,
            },
            |state| {
                let denial = pairing_id.and_then(|pairing| capture_denial(state, job_id, pairing));
                let Some(job) = super::super::store::find_owned(state, job_id, pairing_id).cloned()
                else {
                    return (Ok((None, denial)), false);
                };
                let version = current_version_in_state(state, &job);
                let records: Vec<StoredItemDecision> = state
                    .item_decisions
                    .iter()
                    .filter(|record| record.job_id == job_id)
                    .cloned()
                    .collect();
                let caller_scope = pairing_id.map(|pairing| grants_for(state, pairing));
                (
                    Ok((Some((version, job, records, caller_scope)), None)),
                    false,
                )
            },
        )?;
        let (snapshot, denial) = locked;
        let Some((version, job, records, caller_scope)) = snapshot else {
            if let Some(denial) = denial {
                self.audit_captured_denial(&denial, lock_deadline);
            }
            return Err(JobError::NotFound);
        };
        if records.is_empty() {
            return Ok((version, Vec::new()));
        }
        let conflicts = build_conflicts(
            self,
            ConflictQuery {
                job: &job,
                records: &records,
                caller_scope: caller_scope.as_ref(),
            },
            lock_deadline,
        )?;
        Ok((version, conflicts))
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

/// Load the job's items only when the caller scope restricts visibility,
/// streaming outside the metadata lock (the snapshot's records/scope
/// were already captured inside it).
fn restricted_items(
    store: &JobStore,
    query: ConflictQuery<'_>,
    restricted: bool,
    lock_deadline: Option<Instant>,
) -> Result<Vec<StoredReportItem>, JobError> {
    if restricted {
        store.load_all_items_outside_lock(&query.job.job_id, lock_deadline)
    } else {
        Ok(Vec::new())
    }
}

/// In-scope item IDs as a set, built once (#195 round 3): membership
/// checks replace the per-decided-item linear scan. An item missing
/// from the report is absent from the set and stays invisible
/// (fail-closed, as before).
fn visible_item_ids(scope: &PrincipalScope, items: &[StoredReportItem]) -> HashSet<String> {
    items
        .iter()
        .filter(|item| item_in_scope(scope, item))
        .map(|item| item.item_id.clone())
        .collect()
}

/// Whether `item_id` is visible under the caller scope (unrestricted
/// callers see every item).
fn item_visible(restricted: bool, visible_ids: &HashSet<String>, item_id: &str) -> bool {
    !restricted || visible_ids.contains(item_id)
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
    query: ConflictQuery<'_>,
    lock_deadline: Option<Instant>,
) -> Result<Vec<ItemConflict>, JobError> {
    let restricted = query
        .caller_scope
        .is_some_and(|scope| !scope.is_unrestricted());
    let items = restricted_items(store, query, restricted, lock_deadline)?;
    let visible_ids = match query.caller_scope {
        Some(scope) if restricted => visible_item_ids(scope, &items),
        _ => HashSet::new(),
    };
    let grouped = records_by_item(query.records);
    let mut item_ids: Vec<&str> = grouped.keys().copied().collect();
    item_ids.sort();
    let mut conflicts = Vec::new();
    for item_id in item_ids {
        if !item_visible(restricted, &visible_ids, item_id) {
            continue;
        }
        if let Some(conflict) = conflict_for_item(item_id, &grouped[item_id]) {
            conflicts.push(conflict);
        }
    }
    Ok(conflicts)
}
