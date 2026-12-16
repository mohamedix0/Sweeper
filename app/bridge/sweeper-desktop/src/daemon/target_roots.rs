//! Completed-scan report projection: per-target distinct-root indexing
//! and the stored-item projection of a finished `ScanReport`. Split
//! out of `service` so root-indexing lives with report shaping only.

use std::collections::{HashMap, HashSet};

use sweeper_core::scanner::ScanReport;

use crate::jobs::{CategorySummary, StoredFileIdentity, StoredReportItem};

pub(crate) struct CompletedReport {
    pub(crate) categories: Vec<CategorySummary>,
    pub(crate) items: Vec<StoredReportItem>,
}

pub(crate) fn completed_report(report: &ScanReport) -> CompletedReport {
    let mut categories = Vec::new();
    let mut items = Vec::new();
    for target in &report.targets {
        let mut skip_codes: Vec<String> = target.skipped_reasons.keys().cloned().collect();
        // An unscanned target (e.g. a Custom Path that vanished after
        // settings loaded) carries a diagnostic but no skip code; project
        // the fixed `target_not_scanned` reason so report consumers can
        // distinguish it from a successful empty scan. The scanner
        // diagnostic itself is never propagated — it can contain the path.
        if !target.scanned && skip_codes.is_empty() {
            skip_codes.push("target_not_scanned".to_string());
        }
        skip_codes.sort();
        categories.push(CategorySummary {
            category: target.target_id.clone(),
            label: target.target_name.clone(),
            risk: target.risk,
            size_bytes: target.eligible_bytes,
            item_count: target.items.len() as u64,
            skipped_count: target.skipped_count,
            skip_reason_codes: skip_codes,
        });
        // Index the target's resolved roots ONCE (distinct roots parsed
        // a single time): stale-project scans emit one root per item, so
        // re-parsing every root for every item is quadratic.
        let root_index = TargetRootIndex::build(target);
        for item in &target.items {
            items.push(StoredReportItem {
                item_id: opaque_item_id(target, item),
                category: target.target_id.clone(),
                label: target.target_name.clone(),
                risk: target.risk,
                size_bytes: item.size,
                reason_codes: item_reason_codes(item.age_eligible),
                eligible: item.age_eligible,
                local_path: item.path.clone(),
                target_root: root_index.containing_root(&item.path),
                mtime_unix_secs: Some(item.mtime_unix_secs),
                file_identity: item.file_identity.map(|identity| StoredFileIdentity {
                    volume_serial: identity.volume_serial,
                    file_index: identity.file_index,
                }),
                worktree_repository_path: None,
                worktree_branch: None,
                worktree_head_oid: None,
            });
        }
    }
    CompletedReport { categories, items }
}

/// Per-target index over the scanner's resolved roots: each DISTINCT
/// root is parsed once at build time (duplicates deduped), exact
/// root==item matches resolve through a hash index, and items below a
/// root fall back to deepest-ancestor selection over the parsed roots.
/// Outcomes are identical to the former per-item re-parse.
pub(crate) struct TargetRootIndex {
    /// Exact root string -> itself (the root==item fast path).
    exact: HashMap<String, String>,
    /// (depth, parsed root, original root string) per distinct root.
    parsed: Vec<(usize, sweeper_core::paths::CanonicalPath, String)>,
}

impl TargetRootIndex {
    pub(crate) fn build(target: &sweeper_core::scanner::TargetScanResult) -> Self {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut exact = HashMap::new();
        let mut parsed = Vec::new();
        for root_str in &target.resolved_paths {
            if !seen.insert(root_str.as_str()) {
                continue;
            }
            exact.insert(root_str.clone(), root_str.clone());
            if let Ok(root) = sweeper_core::paths::CanonicalPath::parse_lexical(root_str) {
                let depth = root.segment_count();
                parsed.push((depth, root, root_str.clone()));
            }
        }
        Self { exact, parsed }
    }

    /// Distinct parsed roots (test observability for the once-per-target
    /// build).
    #[cfg(test)]
    pub(crate) fn parsed_roots(&self) -> &[(usize, sweeper_core::paths::CanonicalPath, String)] {
        &self.parsed
    }

    /// Distinct exact-index entries.
    #[cfg(test)]
    pub(crate) fn exact_roots(&self) -> usize {
        self.exact.len()
    }

    /// Deepest resolved target root containing `item_path` (segment-aware,
    /// case-insensitive via `CanonicalPath`); empty when none contains it, in
    /// which case execution later skips the item fail-closed.
    pub(crate) fn containing_root(&self, item_path: &str) -> String {
        if let Some(root) = self.exact.get(item_path) {
            return root.clone();
        }
        let Ok(item) = sweeper_core::paths::CanonicalPath::parse_lexical(item_path) else {
            return String::new();
        };
        let mut best: Option<&(usize, sweeper_core::paths::CanonicalPath, String)> = None;
        for candidate in &self.parsed {
            let (depth, root, _) = candidate;
            if root.is_self_or_ancestor_of(&item)
                && best.is_none_or(|(best_depth, _, _)| *depth > *best_depth)
            {
                best = Some(candidate);
            }
        }
        best.map(|(_, _, root)| root.clone()).unwrap_or_default()
    }
}

fn opaque_item_id(
    target: &sweeper_core::scanner::TargetScanResult,
    item: &sweeper_core::scanner::ScanItem,
) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{}|{}", target.target_id, item.id).as_bytes());
    format!("item-{}", &hex::encode(digest)[..32])
}

fn item_reason_codes(age_eligible: bool) -> Vec<String> {
    if age_eligible {
        vec!["eligible".to_string()]
    } else {
        vec!["minimum_age".to_string()]
    }
}
