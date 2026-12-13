//! Decision-conflict summaries (#195): items carrying both an
//! approval and a reject/defer/hold, with the precedence winner,
//! filtered to the caller's item scope for restricted callers.

use std::collections::HashMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::super::decisions::{
    effective_decision, DecisionKind, DecisionSource, StoredItemDecision,
};
use super::super::model::{JobError, StoredJob, StoredReportItem};
use super::super::store::{JobStore, JobsState, LockedStateContext};
use super::access::grants_for;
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
        let ConflictsLookupQuery {
            job_id,
            pairing_id,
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
