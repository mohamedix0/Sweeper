//! Worktrees Only scan-job report projection (#197): Safe Merged
//! linked worktrees from core discovery become stored report items
//! in the existing job/plan machinery. Only Safe Merged records are
//! emitted in this slice — every other classification stays visible
//! in the GUI discovery view and enters agent plans with the
//! sensitive-confirmation slice (#198). Labels are non-sensitive
//! (branch or worktree directory name); local paths and the
//! repository path stay in the local store only, exactly like every
//! other report item.

use sha2::{Digest, Sha256};

use sweeper_core::git_worktrees::{WorktreeClassification, WorktreeDiscovery, WorktreeRecord};
use sweeper_core::Risk;

use crate::jobs::{StoredFileIdentity, StoredReportItem, GIT_WORKTREE_CATEGORY};

use super::target_roots::CompletedReport;

/// Project one discovery pass into job categories/items: one
/// `git-worktree` category holding every Safe Merged record.
pub fn completed_worktree_report(discovery: &WorktreeDiscovery) -> CompletedReport {
    let items: Vec<StoredReportItem> = discovery
        .worktrees
        .iter()
        .filter(|record| record.classification == WorktreeClassification::SafeMerged)
        .map(worktree_item)
        .collect();
    let total: u64 = items.iter().map(|item| item.size_bytes).sum();
    let skipped = discovery.worktrees.len().saturating_sub(items.len());
    CompletedReport {
        categories: vec![category_summary(
            total,
            items.len(),
            skipped,
            &discovery.warnings,
        )],
        items,
    }
}

/// The single worktree category summary for a completed report.
fn category_summary(
    total_bytes: u64,
    item_count: usize,
    skipped: usize,
    warnings: &[String],
) -> crate::jobs::CategorySummary {
    // Discovery warnings (already path-free codes such as
    // `discovery_incomplete`) ride in the category reason codes so an
    // incomplete scan never looks like a successful empty one; valid
    // items found during the incomplete pass are preserved above.
    let mut skip_reason_codes: Vec<String> = warnings.to_vec();
    if skipped > 0 {
        skip_reason_codes.push("worktree_not_safe_merged".to_string());
    }
    skip_reason_codes.sort();
    skip_reason_codes.dedup();
    crate::jobs::CategorySummary {
        category: GIT_WORKTREE_CATEGORY.to_string(),
        label: "Git worktree".to_string(),
        risk: Risk::Safe,
        size_bytes: total_bytes,
        item_count: item_count as u64,
        skipped_count: skipped as u64,
        skip_reason_codes,
    }
}

/// Project one Safe Merged record into a stored report item. The
/// worktree root is its own target root (root-style item), the scan
/// filesystem identity is captured for execution revalidation, and
/// the repository path + branch ride along for the fresh Git
/// revalidation at execution time.
fn worktree_item(record: &WorktreeRecord) -> StoredReportItem {
    StoredReportItem {
        item_id: worktree_item_id(record),
        category: GIT_WORKTREE_CATEGORY.to_string(),
        label: worktree_label(record),
        risk: Risk::Safe,
        // The remover's 120% circuit-breaker estimate must cover
        // every byte deletion will account, including the `.git`
        // pointer file (discovery sizes exclude `.git` entries).
        size_bytes: record
            .size_bytes
            .saturating_add(dotgit_pointer_len(&record.worktree_path)),
        reason_codes: worktree_reason_codes(record),
        eligible: true,
        local_path: record.worktree_path.clone(),
        target_root: record.worktree_path.clone(),
        mtime_unix_secs: directory_mtime_secs(&record.worktree_path),
        file_identity: capture_identity(&record.worktree_path),
        worktree_repository_path: Some(record.repository_path.clone()),
        worktree_branch: record.branch.clone(),
    }
}

/// Stable opaque item id for one worktree record (same shape as the
/// scanner projection: `item-<32 hex>` over a category-bound digest).
fn worktree_item_id(record: &WorktreeRecord) -> String {
    let branch = record.branch.as_deref().unwrap_or("");
    let digest = Sha256::digest(
        format!(
            "{}|{}|{}|{}",
            GIT_WORKTREE_CATEGORY, record.repository_path, record.worktree_path, branch
        )
        .as_bytes(),
    );
    format!("item-{}", &hex::encode(digest)[..32])
}

/// Non-sensitive label: the branch name when attached, else the
/// worktree directory name, else a fixed word.
fn worktree_label(record: &WorktreeRecord) -> String {
    if let Some(branch) = record.branch.as_deref().filter(|b| !b.is_empty()) {
        return branch.to_string();
    }
    std::path::Path::new(&record.worktree_path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("worktree")
        .to_string()
}

/// Reason codes for a Safe Merged item: classifier evidence plus the
/// stable `safe_merged` classification code.
fn worktree_reason_codes(record: &WorktreeRecord) -> Vec<String> {
    let mut codes = record.reason_codes.clone();
    codes.push("safe_merged".to_string());
    // A capped measurement stays explicitly partial in the report:
    // `size_bytes` is then a lower bound, and the GUI marker keys
    // off this fixed code (complete measurements are unchanged).
    if !record.size_complete {
        codes.push("size_incomplete".to_string());
    }
    codes.sort();
    codes.dedup();
    codes
}

/// Length of the linked checkout's `.git` pointer file (0 when it
/// is not a readable regular file).
fn dotgit_pointer_len(worktree_path: &str) -> u64 {
    let pointer = std::path::Path::new(worktree_path).join(".git");
    match std::fs::symlink_metadata(pointer) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => meta.len(),
        _ => 0,
    }
}

/// Directory mtime as unix seconds, when observable.
fn directory_mtime_secs(path: &str) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|age| age.as_secs())
}

/// Scan-time filesystem identity of the worktree root directory.
fn capture_identity(path: &str) -> Option<StoredFileIdentity> {
    sweeper_core::remover::capture_file_identity(std::path::Path::new(path)).map(|identity| {
        StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sweeper_core::git_worktrees::WorktreeDiscovery;

    fn record(classification: WorktreeClassification, branch: Option<&str>) -> WorktreeRecord {
        WorktreeRecord {
            repository_path: "repo-path".to_string(),
            worktree_path: "wt-path".to_string(),
            branch: branch.map(str::to_string),
            classification,
            reason_codes: vec!["evidence".to_string()],
            size_bytes: 42,
            prunable_residue_bytes: 0,
            size_complete: true,
            prunable_residue_complete: true,
        }
    }

    #[test]
    fn only_safe_merged_records_become_items() {
        let discovery = WorktreeDiscovery {
            worktrees: vec![
                record(WorktreeClassification::SafeMerged, Some("feat")),
                record(WorktreeClassification::Dirty, Some("feat")),
            ],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert_eq!(report.items.len(), 1);
        let item = &report.items[0];
        assert_eq!(item.category, GIT_WORKTREE_CATEGORY);
        assert_eq!(item.label, "feat");
        assert_eq!(item.worktree_repository_path.as_deref(), Some("repo-path"));
        assert_eq!(report.categories[0].skipped_count, 1);
    }

    #[test]
    fn discovery_warnings_reach_category_skip_reasons() {
        let discovery = WorktreeDiscovery {
            worktrees: Vec::new(),
            warnings: vec!["discovery_incomplete".to_string()],
        };
        let report = completed_worktree_report(&discovery);
        assert!(report.items.is_empty());
        assert_eq!(
            report.categories[0].skip_reason_codes,
            vec!["discovery_incomplete".to_string()]
        );
    }

    #[test]
    fn incomplete_size_is_marked_in_item_reason_codes() {
        let mut partial = record(WorktreeClassification::SafeMerged, Some("feat"));
        partial.size_complete = false;
        let discovery = WorktreeDiscovery {
            worktrees: vec![partial],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert!(
            report.items[0]
                .reason_codes
                .iter()
                .any(|code| code == "size_incomplete"),
            "partial size must be marked: {:?}",
            report.items[0].reason_codes
        );
    }

    #[test]
    fn detached_safe_merged_label_falls_back_to_directory_name() {
        let mut detached = record(WorktreeClassification::SafeMerged, None);
        detached.worktree_path = "some/where/linked-wt".to_string();
        let discovery = WorktreeDiscovery {
            worktrees: vec![detached],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert_eq!(report.items[0].label, "linked-wt");
    }
}
