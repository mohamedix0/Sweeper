//! Discovery walk + per-repository inspection (see the module docs in
//! `mod.rs` for the classification semantics this implements).
//!
//! Split by responsibility (#196 round 9, behavior unchanged):
//! `walks` candidate collection, `metadata` bounded pointer reads,
//! `admin` administrative-directory scanning, `size` byte measurement,
//! `default_branch` default-branch resolution, `inspect` repository
//! gating/enumeration, and `classify` per-entry classification.

use std::collections::HashSet;
use std::path::Path;

mod activity;
mod admin;
mod classify;
mod default_branch;
mod inspect;
pub(crate) mod metadata;
mod size;
mod walks;

use super::runner::GitRunner;
use super::WorktreeDiscovery;
use inspect::{inspect_candidate, InspectSink};
use walks::collect_candidates;

/// Discover and classify every Git worktree reachable from `roots`.
///
/// Roots are validated with [`validate_worktree_root`]; invalid roots
/// are skipped with a path-free warning code. Repositories are deduped
/// by their common dir, and linked worktrees are enumerated from
/// repository metadata (`worktree list --porcelain`), so linked
/// worktrees outside the configured roots are still reported.
pub fn discover_worktrees_in_roots(
    roots: &[String],
    config: &super::GitInspectionConfig,
) -> WorktreeDiscovery {
    discover_worktrees_in_roots_cancellable(
        roots,
        config,
        &std::sync::atomic::AtomicBool::new(false),
    )
}

/// Cancellable form of [`discover_worktrees_in_roots`]: `cancel` is
/// checked during the candidate walk and between per-repository Git
/// inspections, so a cancelled scan stops promptly instead of
/// walking every remaining root. On cancellation the walk stops,
/// records gathered so far are returned with a path-free
/// `discovery_cancelled` warning, and callers must discard the
/// partial result (the scan worker maps it to `Cancelled`).
pub fn discover_worktrees_in_roots_cancellable(
    roots: &[String],
    config: &super::GitInspectionConfig,
    cancel: &std::sync::atomic::AtomicBool,
) -> WorktreeDiscovery {
    let mut warnings: Vec<String> = Vec::new();
    let candidates = collect_candidates(roots, &mut warnings, cancel);
    let runner = GitRunner::new(config);
    let mut records = Vec::new();
    let mut processed_commons: HashSet<String> = HashSet::new();
    let mut sink = InspectSink {
        records: &mut records,
        warnings: &mut warnings,
    };
    for candidate in candidates {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            warnings.push("discovery_cancelled".to_string());
            break;
        }
        inspect_candidate(&runner, &candidate, &mut processed_commons, &mut sink);
    }
    records.sort_by(|a, b| {
        norm(&a.repository_path)
            .cmp(&norm(&b.repository_path))
            .then(norm(&a.worktree_path).cmp(&norm(&b.worktree_path)))
    });
    warnings.sort();
    warnings.dedup();
    WorktreeDiscovery {
        worktrees: records,
        warnings,
    }
}

/// Normalized comparison key: case-insensitive, slash-insensitive,
/// trailing separators ignored (Windows path semantics).
fn norm(text: &str) -> String {
    text.trim_end_matches(['\\', '/'])
        .replace('\\', "/")
        .to_ascii_lowercase()
}

/// Parsed `rev-parse` facts for one candidate repository.
pub(super) struct RepoInfo {
    pub(super) common_dir: String,
    pub(super) is_bare: bool,
}

/// Why a candidate could not be inspected (fail-closed mapping lives in
/// `inspect_candidate`).
pub(super) enum InspectFailure {
    GitUnavailable,
    GitTimeout,
    DubiousOwnership,
    Rejected,
    Incomplete,
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
