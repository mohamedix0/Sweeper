//! Safe Merged worktree execution helpers (#197): classification and
//! candidate construction revalidate Git state immediately before
//! removal, and the checked-out tree is removed only by the
//! handle-based remover, followed by scoped Git metadata cleanup of
//! the derived admin registration through the same remover.
//!
//! Split out of `execution` so the worktree-specific sequencing
//! (tree first, registration second, branch refs untouched) lives in
//! one auditable place beside the generic plan runner.

use std::collections::HashMap;

use sweeper_core::git_worktrees::{
    revalidate_worktree_cleanup, sensitive_key_from_codes, GitInspectionConfig,
    WorktreeCleanupTarget, SAFE_MERGED_KEY,
};
use sweeper_core::remover::{
    capture_file_identity, FileIdentity, GitWorktreeAdminRootInput, GitWorktreeRootInput,
    ValidatedItem,
};
use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

use super::decisions::{ItemExecutionResult, ItemOutcomeStatus};
use super::execution::{run_candidates, ExecutePlanParams};
use super::model::{
    is_worktree_category, JobError, StoredReportItem, GIT_WORKTREE_CATEGORY,
    GIT_WORKTREE_SENSITIVE_CATEGORY, SENSITIVE_CONFIRMATION_CODE,
};

fn has_item_code(item: &StoredReportItem, code: &str) -> bool {
    item.reason_codes.iter().any(|existing| existing == code)
}

/// Inspection config for revalidation (#215): the execution-time
/// settings threshold and the injected execution clock, so fresh
/// discovery classifies activity exactly as the scan-time pass did
/// (a changed knob or clock can therefore only drift a stale item
/// to a skip, never silently re-approve it).
fn inspection_config(settings: &SweeperSettings, now_unix_secs: u64) -> GitInspectionConfig {
    GitInspectionConfig {
        worktree_inactivity_days: settings.worktree_inactivity_days,
        activity_now_unix_secs: Some(now_unix_secs),
        ..GitInspectionConfig::default()
    }
}

/// The exact classification key this stored item must still carry at
/// execution time, derived from its scan-time reason codes alone:
/// sensitive items derive through the shared core mapping, automatic
/// items (current #215 proven-inactive records and legacy #197
/// records) require the `safe_merged` evidence without a detached
/// head. Fresh discovery re-derives the same key from fresh
/// evidence; legacy automatic items whose worktree is no longer
/// proven inactive fail closed at revalidation — intended.
/// Anything else fails closed.
fn expected_worktree_key(item: &StoredReportItem) -> Result<&'static str, &'static str> {
    if has_item_code(item, SENSITIVE_CONFIRMATION_CODE) {
        return sensitive_key_from_codes(&item.reason_codes).ok_or("worktree_changed");
    }
    if has_item_code(item, "safe_merged") && !has_item_code(item, "detached_head") {
        return Ok(SAFE_MERGED_KEY);
    }
    Err("worktree_changed")
}

/// Scoped metadata cleanup captured at candidate-build time: the
/// admin registration derived and verified by core revalidation,
/// plus its measured size for the remover estimate. Captured BEFORE
/// the tree is removed because the derivation reads the tree's
/// `.git` pointer file, which removal deletes.
#[derive(Debug, Clone)]
pub struct WorktreeAdminCleanup {
    /// Derived `<common-dir>/worktrees/<id>` path (plain spelling).
    pub admin_dir: String,
    /// Measured registration size in bytes.
    pub size_bytes: u64,
    /// Fresh-Git-state target, revalidated again at this item's
    /// deletion boundary (not only at batch candidate build).
    pub target: WorktreeCleanupTarget,
    /// Filesystem identity of the verified registration directory,
    /// bound into the admin candidate so a replacement registration
    /// at the same path is never deleted in its place.
    pub admin_identity: Option<FileIdentity>,
    /// Scan-time classification key this item must still carry at
    /// its deletion boundary (#198 stale reclassification): any
    /// drift from it skips with zero deletions for the item.
    pub expected_key: &'static str,
}

/// Classification revalidation for a worktree item (#197, #198):
/// automatic items are stored `Safe` under `git-worktree`, sensitive
/// items `Caution` under `git-worktree-sensitive`; both must carry
/// their repository path. The fresh Git revalidation itself runs at
/// candidate build and again at the deletion boundary.
pub fn check_worktree_classification(item: &StoredReportItem) -> Result<(), &'static str> {
    if !is_worktree_category(&item.category) {
        return Err("classification_changed");
    }
    let valid_pairings = [
        (item.category == GIT_WORKTREE_CATEGORY && item.risk == Risk::Safe),
        (item.category == GIT_WORKTREE_SENSITIVE_CATEGORY && item.risk == Risk::Caution),
    ];
    if !valid_pairings.iter().any(|valid| *valid) {
        return Err("classification_changed");
    }
    match item.worktree_repository_path.as_deref() {
        Some(repository) if !repository.is_empty() => Ok(()),
        _ => Err("worktree_changed"),
    }
}

/// Build the remover candidate for one approved worktree item: core
/// revalidation must still classify it Safe Merged (else the fixed
/// skip code propagates), then the tree constructor enforces the
/// filesystem shape. Identity binding is applied by the caller,
/// exactly like every other validated item.
pub fn build_worktree_candidate(
    item: &StoredReportItem,
    settings: &SweeperSettings,
    now_unix_secs: u64,
) -> Result<(ValidatedItem, WorktreeAdminCleanup), &'static str> {
    let target = WorktreeCleanupTarget {
        repository_path: item
            .worktree_repository_path
            .clone()
            .filter(|path| !path.is_empty())
            .ok_or("worktree_changed")?,
        worktree_path: item.local_path.clone(),
        branch: item.worktree_branch.clone(),
        head_oid: item.worktree_head_oid.clone(),
    };
    let expected_key = expected_worktree_key(item)?;
    let ready = revalidate_worktree_cleanup(
        &target,
        expected_key,
        &inspection_config(settings, now_unix_secs),
    )?;
    let validated = ValidatedItem::from_git_worktree_root(GitWorktreeRootInput {
        id: item.item_id.clone(),
        path: item.local_path.clone(),
        size_bytes: item.size_bytes,
        mtime_unix_secs: item.mtime_unix_secs,
    })
    .map_err(|_| "validation_failed")?;
    let admin = WorktreeAdminCleanup {
        admin_dir: ready.admin_dir.to_string_lossy().into_owned(),
        size_bytes: ready.admin_size_bytes,
        admin_identity: capture_file_identity(&ready.admin_dir),
        expected_key,
        target,
    };
    Ok((validated, admin))
}

/// Run worktree candidates end to end: remove each checked-out tree
/// through the runner, then — only for trees actually deleted —
/// remove its scoped admin registration through the same runner.
/// A tree that was not deleted keeps its tree outcome (registration
/// stays valid); a deleted tree whose registration cleanup did not
/// complete reports `Failed`/`metadata_cleanup_failed` honestly.
pub fn run_worktree_candidates(
    candidates: Vec<ValidatedItem>,
    admins: &HashMap<String, WorktreeAdminCleanup>,
    params: &ExecutePlanParams<'_>,
) -> Result<Vec<(String, ItemExecutionResult)>, JobError> {
    let mut results: Vec<(String, ItemExecutionResult)> = Vec::new();
    for candidate in candidates {
        let item_id = candidate.id().to_string();
        let Some(captured) = admins.get(&item_id) else {
            // No captured registration means this candidate was not
            // built through the worktree path; run it generically.
            let outcomes = run_candidates(vec![candidate], params)?;
            results.extend(
                outcomes
                    .into_iter()
                    .map(|(id, outcome)| (id, mapped_tree_outcome(outcome))),
            );
            continue;
        };
        // Deletion-boundary revalidation: candidate build already ran
        // fresh Git discovery, but ordinary candidates and earlier
        // worktree items may have run since. Re-check Git state for
        // THIS item immediately before its tree is handed to the
        // remover, refreshing the scoped registration (and its
        // identity) from that fresh pass. Drift skips with the fixed
        // code and zero deletions for this item.
        let ready = match revalidate_worktree_cleanup(
            &captured.target,
            captured.expected_key,
            &inspection_config(&params.settings, params.now_unix_secs),
        ) {
            Ok(ready) => ready,
            Err(code) => {
                results.push((
                    item_id.clone(),
                    ItemExecutionResult {
                        item_id,
                        status: ItemOutcomeStatus::Skipped,
                        reason: Some(code.to_string()),
                    },
                ));
                continue;
            }
        };
        let mut admin = captured.clone();
        admin.admin_dir = ready.admin_dir.to_string_lossy().into_owned();
        admin.size_bytes = ready.admin_size_bytes;
        admin.admin_identity = capture_file_identity(&ready.admin_dir);
        let mut local_admins: HashMap<String, WorktreeAdminCleanup> = HashMap::new();
        local_admins.insert(item_id.clone(), admin);
        let tree_outcomes = run_candidates(vec![candidate], params)?;
        for (tree_id, outcome) in tree_outcomes {
            match outcome.status {
                ItemOutcomeStatus::Deleted => {
                    let pending = vec![AdminPending {
                        admin_item_id: admin_item_id_for(&tree_id),
                        item_id: tree_id,
                    }];
                    results.extend(finish_admin_cleanups(pending, &local_admins, params)?);
                }
                _ => results.push((tree_id, mapped_tree_outcome(outcome))),
            }
        }
    }
    Ok(results)
}

/// One deleted tree awaiting its scoped registration cleanup.
struct AdminPending {
    /// Worktree report item id.
    item_id: String,
    /// Remover item id for the registration candidate.
    admin_item_id: String,
}

/// The remover item id paired with a worktree item id.
fn admin_item_id_for(item_id: &str) -> String {
    format!("{item_id}-admin")
}

/// Build and run the registration candidates for deleted trees and
/// fold their outcomes back onto the tree items.
fn finish_admin_cleanups(
    pending: Vec<AdminPending>,
    admins: &HashMap<String, WorktreeAdminCleanup>,
    params: &ExecutePlanParams<'_>,
) -> Result<Vec<(String, ItemExecutionResult)>, JobError> {
    let mut candidates: Vec<ValidatedItem> = Vec::new();
    let mut queued: Vec<&AdminPending> = Vec::new();
    for entry in &pending {
        match admins.get(&entry.item_id) {
            Some(admin) => match build_admin_candidate(entry, admin) {
                Ok(candidate) => {
                    candidates.push(candidate);
                    queued.push(entry);
                }
                Err(()) => queued.push(entry),
            },
            None => queued.push(entry),
        }
    }
    let admin_outcomes = run_candidates(candidates, params)?;
    let by_admin_id: HashMap<String, ItemExecutionResult> = admin_outcomes.into_iter().collect();
    Ok(queued
        .into_iter()
        .map(|entry| {
            (
                entry.item_id.clone(),
                admin_final_outcome(entry, &by_admin_id),
            )
        })
        .collect())
}

/// Build the remover candidate for one scoped registration.
fn build_admin_candidate(
    entry: &AdminPending,
    admin: &WorktreeAdminCleanup,
) -> Result<ValidatedItem, ()> {
    ValidatedItem::from_git_worktree_admin_root(GitWorktreeAdminRootInput {
        id: entry.admin_item_id.clone(),
        path: admin.admin_dir.clone(),
        size_bytes: admin.size_bytes,
    })
    // Bind the verified registration's identity: moment-of-deletion
    // revalidation then fails closed (zero deletions) if a different
    // registration now sits at this path. `None` binds required-but-
    // missing, which also fails closed rather than deleting blind.
    .map(|item| item.with_identity_binding(admin.admin_identity))
    .map_err(|_| ())
}

/// Final outcome for a deleted tree: `Deleted` only when its
/// registration cleanup also deleted; anything else is the honest
/// partial failure (tree gone, metadata remains).
fn admin_final_outcome(
    entry: &AdminPending,
    by_admin_id: &HashMap<String, ItemExecutionResult>,
) -> ItemExecutionResult {
    match by_admin_id.get(&entry.admin_item_id) {
        Some(outcome) if outcome.status == ItemOutcomeStatus::Deleted => ItemExecutionResult {
            item_id: entry.item_id.clone(),
            status: ItemOutcomeStatus::Deleted,
            reason: None,
        },
        _ => ItemExecutionResult {
            item_id: entry.item_id.clone(),
            status: ItemOutcomeStatus::Failed,
            reason: Some("metadata_cleanup_failed".to_string()),
        },
    }
}

/// Map a non-deleted tree outcome for worktree items (#197): an
/// access-denied delete attempt is `Skipped` with `access_denied`
/// (never an elevation prompt, never forced); every other outcome
/// keeps the generic plan mapping.
fn mapped_tree_outcome(outcome: ItemExecutionResult) -> ItemExecutionResult {
    let access_denied = outcome.status == ItemOutcomeStatus::Failed
        && outcome.reason.as_deref() == Some("delete_failed");
    if access_denied {
        return ItemExecutionResult {
            item_id: outcome.item_id,
            status: ItemOutcomeStatus::Skipped,
            reason: Some("access_denied".to_string()),
        };
    }
    outcome
}
