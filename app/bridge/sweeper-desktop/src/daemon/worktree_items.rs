//! Worktrees Only scan-job report projection (#197, #198, #214,
//! #215): core discovery dispositions become stored report items
//! in the existing job/plan machinery. Attached Safe Merged is
//! automatic ONLY with both pushed evidence proven and inactivity
//! proven (`inactivity_proven`); every other projected record is
//! sensitive — attached Safe Merged included (pushed-evidence
//! states `unpushed_commits` / `upstream_unverified`, activity
//! states `recently_active` / `inactivity_unproven`) — under
//! `git-worktree-sensitive`, following the #194 confirmation path
//! unless the trust matrix explicitly allows that category for
//! the principal. The automatic `git-worktree` category summary
//! is always present (zero items when nothing is proven
//! inactive). Every blocked record (dirty, locked, broken,
//! prunable, main, bare, submodule, cleanliness unproven) is never
//! projected and is counted as skipped with its determining
//! reason codes. Labels are non-sensitive (branch or worktree
//! directory name); local paths and the repository path stay in
//! the local store only, exactly like every other item.

use sha2::{Digest, Sha256};

use sweeper_core::git_worktrees::{
    worktree_disposition, WorktreeDiscovery, WorktreeDisposition, WorktreeRecord,
};
use sweeper_core::Risk;

use crate::jobs::{
    StoredFileIdentity, StoredReportItem, GIT_WORKTREE_CATEGORY, GIT_WORKTREE_SENSITIVE_CATEGORY,
    SENSITIVE_CONFIRMATION_CODE,
};

use super::target_roots::CompletedReport;

/// Project one discovery pass into job categories/items.
pub fn completed_worktree_report(discovery: &WorktreeDiscovery) -> CompletedReport {
    let projected: Vec<(&WorktreeRecord, WorktreeDisposition)> = discovery
        .worktrees
        .iter()
        .map(|record| (record, worktree_disposition(record)))
        .filter(|(_, disposition)| *disposition != WorktreeDisposition::Blocked)
        .collect();
    let items: Vec<StoredReportItem> = projected
        .iter()
        .map(|&(record, disposition)| worktree_item(record, disposition))
        .collect();
    CompletedReport {
        categories: worktree_category_summaries(discovery, &items),
        items,
    }
}

/// Category summaries for a completed report: the automatic
/// category always first, the sensitive category whenever sensitive
/// items exist or blocked records were skipped.
fn worktree_category_summaries(
    discovery: &WorktreeDiscovery,
    items: &[StoredReportItem],
) -> Vec<crate::jobs::CategorySummary> {
    let automatic: Vec<&StoredReportItem> = items
        .iter()
        .filter(|item| item.category == GIT_WORKTREE_CATEGORY)
        .collect();
    let sensitive: Vec<&StoredReportItem> = items
        .iter()
        .filter(|item| item.category == GIT_WORKTREE_SENSITIVE_CATEGORY)
        .collect();
    let blocked: Vec<&WorktreeRecord> = discovery
        .worktrees
        .iter()
        .filter(|record| worktree_disposition(record) == WorktreeDisposition::Blocked)
        .collect();
    let mut categories = vec![category_summary(CategorySummaryInput {
        category: GIT_WORKTREE_CATEGORY,
        label: "Git worktree",
        risk: Risk::Safe,
        total_bytes: sum_sizes(&automatic),
        item_count: automatic.len(),
        skipped: 0,
        skip_reason_codes: sorted_codes(discovery.warnings.iter().cloned()),
    })];
    if !sensitive.is_empty() || !blocked.is_empty() {
        categories.push(category_summary(CategorySummaryInput {
            category: GIT_WORKTREE_SENSITIVE_CATEGORY,
            label: "Git worktree (sensitive)",
            risk: Risk::Caution,
            total_bytes: sum_sizes(&sensitive),
            item_count: sensitive.len(),
            skipped: blocked.len(),
            skip_reason_codes: blocked_skip_codes(&blocked),
        }));
    }
    categories
}

fn sum_sizes(items: &[&StoredReportItem]) -> u64 {
    items.iter().map(|item| item.size_bytes).sum()
}

fn sorted_codes(codes: impl Iterator<Item = String>) -> Vec<String> {
    let mut sorted: Vec<String> = codes.collect();
    sorted.sort();
    sorted.dedup();
    sorted
}

/// Determining reason codes of blocked records, carried on the
/// sensitive category summary so a skipped dirty/locked/broken
/// worktree never reads as a silent absence.
fn blocked_skip_codes(blocked: &[&WorktreeRecord]) -> Vec<String> {
    sorted_codes(
        blocked
            .iter()
            .flat_map(|record| record.reason_codes.iter().cloned()),
    )
}

/// Bundled inputs for one worktree category summary.
struct CategorySummaryInput {
    category: &'static str,
    label: &'static str,
    risk: Risk,
    total_bytes: u64,
    item_count: usize,
    skipped: usize,
    skip_reason_codes: Vec<String>,
}

/// One worktree category summary for a completed report.
fn category_summary(input: CategorySummaryInput) -> crate::jobs::CategorySummary {
    crate::jobs::CategorySummary {
        category: input.category.to_string(),
        label: input.label.to_string(),
        risk: input.risk,
        size_bytes: input.total_bytes,
        item_count: input.item_count as u64,
        skipped_count: input.skipped as u64,
        skip_reason_codes: input.skip_reason_codes,
    }
}

/// Category of one projected record: automatic records keep the
/// #197 category; sensitive records get their own trust category.
fn disposition_category(disposition: WorktreeDisposition) -> &'static str {
    match disposition {
        WorktreeDisposition::Automatic => GIT_WORKTREE_CATEGORY,
        WorktreeDisposition::SensitiveConfirmation => GIT_WORKTREE_SENSITIVE_CATEGORY,
        WorktreeDisposition::Blocked => GIT_WORKTREE_SENSITIVE_CATEGORY,
    }
}

/// Risk of one projected record: automatic worktrees are `Safe`;
/// sensitive worktrees are `Caution` so trust rules must name the
/// sensitive class explicitly (category + risk), never inherit the
/// automatic allowance.
fn disposition_risk(disposition: WorktreeDisposition) -> Risk {
    match disposition {
        WorktreeDisposition::Automatic => Risk::Safe,
        WorktreeDisposition::SensitiveConfirmation | WorktreeDisposition::Blocked => Risk::Caution,
    }
}

/// Project one automatic or sensitive record into a stored report
/// item. The worktree root is its own target root (root-style item),
/// the scan filesystem identity is captured for execution
/// revalidation, and the repository path + branch ride along for the
/// fresh Git revalidation at execution time.
fn worktree_item(record: &WorktreeRecord, disposition: WorktreeDisposition) -> StoredReportItem {
    let category = disposition_category(disposition);
    StoredReportItem {
        item_id: worktree_item_id(record, category),
        category: category.to_string(),
        label: worktree_label(record),
        risk: disposition_risk(disposition),
        // The remover's 120% circuit-breaker estimate must cover
        // every byte deletion will account, including the `.git`
        // pointer file (discovery sizes exclude `.git` entries).
        size_bytes: record
            .size_bytes
            .saturating_add(dotgit_pointer_len(&record.worktree_path)),
        reason_codes: worktree_reason_codes(record, disposition),
        eligible: true,
        local_path: record.worktree_path.clone(),
        target_root: record.worktree_path.clone(),
        mtime_unix_secs: directory_mtime_secs(&record.worktree_path),
        file_identity: capture_identity(&record.worktree_path),
        worktree_repository_path: Some(record.repository_path.clone()),
        worktree_branch: record.branch.clone(),
        worktree_head_oid: record.head_oid.clone(),
    }
}

/// Stable opaque item id for one worktree record (same shape as the
/// scanner projection: `item-<32 hex>` over a category-bound digest).
fn worktree_item_id(record: &WorktreeRecord, category: &str) -> String {
    let branch = record.branch.as_deref().unwrap_or("");
    let digest = Sha256::digest(
        format!(
            "{}|{}|{}|{}",
            category, record.repository_path, record.worktree_path, branch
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

/// Reason codes for a projected item: classifier evidence plus the
/// stable classification code (`safe_merged` / `likely_merged` /
/// `uncertain`), plus the `sensitive_confirmation` marker for
/// sensitive items so execution revalidation can derive the exact
/// expected classification key from stored evidence alone.
fn worktree_reason_codes(record: &WorktreeRecord, disposition: WorktreeDisposition) -> Vec<String> {
    let mut codes = record.reason_codes.clone();
    codes.push(record.classification.as_str().to_string());
    if disposition == WorktreeDisposition::SensitiveConfirmation {
        codes.push(SENSITIVE_CONFIRMATION_CODE.to_string());
    }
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
    use sweeper_core::git_worktrees::{WorktreeClassification, WorktreeDiscovery};

    fn record(classification: WorktreeClassification, branch: Option<&str>) -> WorktreeRecord {
        record_with_codes(classification, branch, &["evidence"])
    }

    fn record_with_codes(
        classification: WorktreeClassification,
        branch: Option<&str>,
        codes: &[&str],
    ) -> WorktreeRecord {
        WorktreeRecord {
            repository_path: "repo-path".to_string(),
            worktree_path: "wt-path".to_string(),
            branch: branch.map(str::to_string),
            head_oid: None,
            classification,
            reason_codes: codes.iter().map(|code| code.to_string()).collect(),
            size_bytes: 42,
            prunable_residue_bytes: 0,
            size_complete: true,
            prunable_residue_complete: true,
        }
    }

    #[test]
    fn attached_safe_merged_records_become_sensitive_items() {
        // No determining evidence codes: unknown upstream state
        // fails closed to a sensitive item, never automatic.
        let discovery = WorktreeDiscovery {
            worktrees: vec![
                record(WorktreeClassification::SafeMerged, Some("feat")),
                record_with_codes(
                    WorktreeClassification::Dirty,
                    Some("feat"),
                    &["dirty_worktree"],
                ),
            ],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert_eq!(report.items.len(), 1);
        assert_sensitive_item(&report.items[0]);
        assert_eq!(report.items[0].label, "feat");
        assert_eq!(
            report.items[0].worktree_repository_path.as_deref(),
            Some("repo-path")
        );
        assert_eq!(report.categories[0].item_count, 0);
        let sensitive = &report.categories[1];
        assert_eq!(sensitive.category, GIT_WORKTREE_SENSITIVE_CATEGORY);
        assert_eq!(sensitive.skipped_count, 1);
        assert_eq!(sensitive.skip_reason_codes, vec!["dirty_worktree"]);
    }

    /// Bounded sensitive-item assertions shared by projection tests.
    fn assert_sensitive_item(item: &StoredReportItem) {
        assert_eq!(item.category, GIT_WORKTREE_SENSITIVE_CATEGORY);
        assert_eq!(item.risk, Risk::Caution);
        assert!(item
            .reason_codes
            .iter()
            .any(|c| c == SENSITIVE_CONFIRMATION_CODE));
    }

    #[test]
    fn likely_merged_unmerged_and_detached_records_become_sensitive_items() {
        let discovery = WorktreeDiscovery {
            worktrees: vec![
                record_with_codes(
                    WorktreeClassification::LikelyMerged,
                    Some("squashed"),
                    &["patch_equivalent_commits"],
                ),
                record_with_codes(
                    WorktreeClassification::Uncertain,
                    Some("unmerged"),
                    &["unmerged_commits"],
                ),
                record_with_codes(
                    WorktreeClassification::SafeMerged,
                    None,
                    &["branch_merged_into_default", "detached_head"],
                ),
            ],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert_eq!(report.items.len(), 3);
        for item in &report.items {
            assert_eq!(item.category, GIT_WORKTREE_SENSITIVE_CATEGORY);
            assert_eq!(item.risk, Risk::Caution);
            assert!(
                item.reason_codes
                    .iter()
                    .any(|c| c == SENSITIVE_CONFIRMATION_CODE),
                "sensitive marker required: {:?}",
                item.reason_codes
            );
        }
        assert_eq!(report.categories[0].item_count, 0);
        assert_eq!(report.categories[1].item_count, 3);
    }

    #[test]
    fn blocked_classifications_never_become_items() {
        let blocked: Vec<WorktreeClassification> = vec![
            WorktreeClassification::Locked,
            WorktreeClassification::Broken,
            WorktreeClassification::Prunable,
            WorktreeClassification::Main,
            WorktreeClassification::Bare,
            WorktreeClassification::SubmoduleNested,
        ];
        let worktrees: Vec<WorktreeRecord> = blocked
            .iter()
            .map(|classification| record(*classification, Some("feat")))
            .collect();
        let discovery = WorktreeDiscovery {
            worktrees,
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert!(report.items.is_empty(), "blocked records project nothing");
        assert_eq!(report.categories[1].skipped_count, 6);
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

    /// #216: the validated scan-time HEAD oid rides the stored item
    /// for attached AND detached sensitive records alike; a record
    /// without one (legacy/blocked shapes) stores `None`.
    #[test]
    fn projected_items_carry_scan_time_head_oid() {
        let oid = "a".repeat(40);
        let mut attached = record_with_codes(
            WorktreeClassification::SafeMerged,
            Some("feat"),
            &["branch_merged_into_default", "upstream_unverified"],
        );
        attached.head_oid = Some(oid.clone());
        let mut detached = record_with_codes(
            WorktreeClassification::SafeMerged,
            None,
            &["branch_merged_into_default", "detached_head"],
        );
        detached.head_oid = Some("b".repeat(40));
        let legacy = record(WorktreeClassification::LikelyMerged, Some("old"));
        let discovery = WorktreeDiscovery {
            worktrees: vec![attached, detached, legacy],
            warnings: Vec::new(),
        };
        let report = completed_worktree_report(&discovery);
        assert_eq!(
            report.items[0].worktree_head_oid.as_deref(),
            Some(oid.as_str())
        );
        assert_eq!(
            report.items[1].worktree_head_oid.as_deref(),
            Some("b".repeat(40).as_str())
        );
        assert_eq!(report.items[2].worktree_head_oid, None);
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
