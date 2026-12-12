//! Per-entry classification: precedence application, live dirty/lock
//! evidence, and merge-evidence queries (ancestor / patch-equivalence).
//! Split from `discover.rs` (#196 round 9); behavior unchanged.

use std::path::{Path, PathBuf};

use super::super::parse::{cherry_all_equivalent, PorcelainWorktree};
use super::super::runner::GitRunner;
use super::super::{WorktreeClassification, WorktreeRecord};
use super::admin::residue_for_prunable;
use super::default_branch::fresh_head;
use super::inspect::{output_failure, RepoCtx};
use super::metadata::dot_git_gitdir;
use super::size::measure_size;

/// Evidence about merge state of one linked worktree HEAD.
enum MergeEvidence {
    Ancestor,
    PatchEquivalent,
    Unmerged,
    Incomplete,
}

/// Classify one porcelain entry. Precedence (see module docs): Broken
/// (handled earlier) > Bare > Prunable > SubmoduleNested > Main >
/// Locked > Dirty > SafeMerged > LikelyMerged > Uncertain.
pub(super) fn classify_entry(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    is_main: bool,
) -> WorktreeRecord {
    let base = WorktreeRecord {
        repository_path: ctx.repository_path.to_string(),
        worktree_path: entry.path.clone(),
        branch: entry.branch.clone(),
        classification: WorktreeClassification::Uncertain,
        reason_codes: Vec::new(),
        size_bytes: 0,
        prunable_residue_bytes: 0,
        size_complete: true,
        prunable_residue_complete: true,
    };
    if entry.bare {
        return WorktreeRecord {
            classification: WorktreeClassification::Bare,
            reason_codes: vec!["bare_repository".to_string()],
            ..base
        };
    }
    if entry.prunable.is_some() {
        return prunable_record(ctx, entry, base);
    }
    if is_submodule_entry(entry, is_main, ctx.common_dir) {
        return submodule_record(entry, base);
    }
    classify_live_entry(
        runner,
        ctx,
        LiveEntry {
            entry,
            is_main,
            base,
        },
    )
}

fn submodule_record(entry: &PorcelainWorktree, base: WorktreeRecord) -> WorktreeRecord {
    let measured = measure_size(Path::new(&entry.path));
    WorktreeRecord {
        classification: WorktreeClassification::SubmoduleNested,
        reason_codes: vec!["submodule_gitdir".to_string()],
        size_bytes: measured.bytes,
        size_complete: measured.complete,
        ..base
    }
}

fn prunable_record(
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    mut base: WorktreeRecord,
) -> WorktreeRecord {
    base.classification = WorktreeClassification::Prunable;
    base.reason_codes = vec!["worktree_missing".to_string()];
    base.size_bytes = 0;
    // Checked-out zero is complete (the directory is gone); residue
    // completeness is reported separately via the admin interface,
    // so an unknown-target admin marks only the residue incomplete.
    base.size_complete = true;
    let residue = residue_for_prunable(&entry.path, ctx.admins);
    base.prunable_residue_bytes = residue.bytes;
    base.prunable_residue_complete = residue.complete;
    base
}

/// One checked-out porcelain entry awaiting live classification.
struct LiveEntry<'a> {
    entry: &'a PorcelainWorktree,
    is_main: bool,
    base: WorktreeRecord,
}

/// Classify a checked-out (non-prunable, non-submodule) entry: Main and
/// Locked outrank Dirty, which outranks merge evidence; any incomplete
/// evidence falls through to Uncertain.
fn classify_live_entry(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    mut live: LiveEntry<'_>,
) -> WorktreeRecord {
    let measured = measure_size(Path::new(&live.entry.path));
    live.base.size_bytes = measured.bytes;
    live.base.size_complete = measured.complete;
    if apply_main_or_locked(runner, ctx, &mut live) {
        return live.base;
    }
    let entry = live.entry;
    // HEAD is re-resolved immediately before status and again after it:
    // a commit landing between the porcelain capture and status would
    // otherwise pair a clean status of the NEW head with merge evidence
    // tested on the recorded OLD head (a false SafeMerged).
    let head_before = fresh_head(runner, Path::new(&entry.path), ctx.safe);
    match status_dirty(runner, Path::new(&entry.path), ctx.safe) {
        None => {
            live.base.classification = WorktreeClassification::Uncertain;
            live.base.reason_codes = vec!["status_evidence_incomplete".to_string()];
        }
        Some(true) => {
            live.base.classification = WorktreeClassification::Dirty;
            live.base.reason_codes = vec!["dirty_worktree".to_string()];
        }
        Some(false) => classify_clean(
            CleanCheck {
                runner,
                ctx,
                entry,
                head_before: head_before.as_deref(),
            },
            &mut live.base,
        ),
    }
    live.base
}

/// Main and Locked outrank the live-evidence flow: stamp `live.base`
/// in place and return true when either applies.
fn apply_main_or_locked(runner: &GitRunner, ctx: &RepoCtx<'_>, live: &mut LiveEntry<'_>) -> bool {
    if live.is_main {
        let dirty = status_dirty(runner, Path::new(&live.entry.path), ctx.safe);
        live.base.classification = WorktreeClassification::Main;
        live.base.reason_codes = vec!["main_worktree".to_string()];
        push_state_codes(&mut live.base, live.entry, dirty);
        return true;
    }
    if live.entry.locked.is_some() {
        let dirty = status_dirty(runner, Path::new(&live.entry.path), ctx.safe);
        live.base.classification = WorktreeClassification::Locked;
        live.base.reason_codes = vec!["locked".to_string()];
        if dirty == Some(true) {
            live.base.reason_codes.push("dirty_worktree".to_string());
        }
        return true;
    }
    false
}

/// Bundled inputs for classifying one clean linked entry.
struct CleanCheck<'a> {
    runner: &'a GitRunner,
    ctx: &'a RepoCtx<'a>,
    entry: &'a PorcelainWorktree,
    head_before: Option<&'a str>,
}

/// Clean linked entry: only combine status with merge evidence when the
/// porcelain HEAD, the pre-status HEAD, and the post-status HEAD all
/// agree â€” any drift is incomplete evidence (`Uncertain`).
fn classify_clean(check: CleanCheck<'_>, base: &mut WorktreeRecord) {
    let head_after = fresh_head(check.runner, Path::new(&check.entry.path), check.ctx.safe);
    let evidence = HeadEvidence {
        recorded: check.entry.head.as_deref(),
        before_status: check.head_before,
        after_status: head_after.as_deref(),
    };
    if !head_evidence_consistent(evidence) {
        base.classification = WorktreeClassification::Uncertain;
        base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        return;
    }
    apply_merge_evidence(check.runner, check.ctx, check.entry, base);
}

/// The three HEAD observations that must agree before merge evidence
/// may be combined with a clean status.
struct HeadEvidence<'a> {
    recorded: Option<&'a str>,
    before_status: Option<&'a str>,
    after_status: Option<&'a str>,
}

fn head_evidence_consistent(evidence: HeadEvidence<'_>) -> bool {
    let HeadEvidence {
        recorded,
        before_status,
        after_status,
    } = evidence;
    matches!(
        (recorded, before_status, after_status),
        (Some(a), Some(b), Some(c)) if a == b && b == c
    )
}

fn push_state_codes(base: &mut WorktreeRecord, entry: &PorcelainWorktree, dirty: Option<bool>) {
    if entry.locked.is_some() {
        base.reason_codes.push("locked".to_string());
    }
    if dirty == Some(true) {
        base.reason_codes.push("dirty_worktree".to_string());
    }
}

/// Clean linked entry: decide SafeMerged / LikelyMerged / Uncertain
/// from ancestor + patch-equivalence evidence. Never guesses Safe.
fn apply_merge_evidence(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    base: &mut WorktreeRecord,
) {
    let (Some(head), Some(default_head)) = (entry.head.as_deref(), ctx.default_head) else {
        base.classification = WorktreeClassification::Uncertain;
        base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        return;
    };
    let query = MergeQuery {
        cwd: Path::new(&entry.path),
        safe: ctx.safe,
        head,
        default_head,
    };
    match merge_evidence(runner, &query) {
        MergeEvidence::Ancestor => {
            base.classification = WorktreeClassification::SafeMerged;
            base.reason_codes = vec!["branch_merged_into_default".to_string()];
            if entry.detached {
                base.reason_codes.push("detached_head".to_string());
            }
        }
        MergeEvidence::PatchEquivalent => {
            base.classification = WorktreeClassification::LikelyMerged;
            base.reason_codes = vec!["patch_equivalent_commits".to_string()];
        }
        MergeEvidence::Unmerged => {
            base.classification = WorktreeClassification::Uncertain;
            base.reason_codes = vec!["unmerged_commits".to_string()];
        }
        MergeEvidence::Incomplete => {
            base.classification = WorktreeClassification::Uncertain;
            base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        }
    }
}

/// Bundled inputs for the merge-evidence Git queries.
struct MergeQuery<'a> {
    cwd: &'a Path,
    safe: &'a [&'a Path],
    head: &'a str,
    default_head: &'a str,
}

/// `merge-base --is-ancestor` then, only on a definite "not ancestor",
/// `cherry` patch-equivalence. Both object ids were validated as
/// hex-only by the parser before reaching argv.
fn merge_evidence(runner: &GitRunner, query: &MergeQuery<'_>) -> MergeEvidence {
    let ancestor = runner.run(
        query.cwd,
        query.safe,
        &[
            "merge-base",
            "--is-ancestor",
            query.head,
            query.default_head,
        ],
    );
    if ancestor.spawn_failed {
        return MergeEvidence::Incomplete;
    }
    if ancestor.timed_out {
        return MergeEvidence::Incomplete;
    }
    match ancestor.status {
        Some(0) => MergeEvidence::Ancestor,
        Some(1) => cherry_evidence(runner, query),
        _ => MergeEvidence::Incomplete,
    }
}

fn cherry_evidence(runner: &GitRunner, query: &MergeQuery<'_>) -> MergeEvidence {
    let out = runner.run(
        query.cwd,
        query.safe,
        &["cherry", query.default_head, query.head],
    );
    if output_failure(&out).is_some() {
        return MergeEvidence::Incomplete;
    }
    if cherry_all_equivalent(&out.stdout) {
        MergeEvidence::PatchEquivalent
    } else {
        MergeEvidence::Unmerged
    }
}

/// `status --porcelain=v1 -z` dirtiness: `Some(true)` dirty,
/// `Some(false)` clean, `None` when the query itself failed.
/// `--ignore-submodules=none` overrides repository ignore-all config
/// (`submodule.<name>.ignore=all` / `diff.ignoreSubmodules=all`) that
/// would otherwise hide dirty submodule content behind a clean status.
fn status_dirty(runner: &GitRunner, cwd: &Path, safe: &[&Path]) -> Option<bool> {
    let out = runner.run(
        cwd,
        safe,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
    );
    if output_failure(&out).is_some() {
        return None;
    }
    Some(!out.stdout.iter().all(|b| *b == 0))
}

/// Whether this entry's gitdir lives under `.git/modules/`. The main
/// entry's gitdir is the common dir itself; linked entries resolve
/// their `.git` file.
fn is_submodule_entry(entry: &PorcelainWorktree, is_main: bool, common_dir: &str) -> bool {
    let gitdir = if is_main {
        PathBuf::from(common_dir)
    } else {
        match dot_git_gitdir(&Path::new(&entry.path).join(".git")) {
            Some(p) => p,
            None => return false,
        }
    };
    gitdir_is_submodule(&gitdir)
}

/// True when a gitdir path contains a `.git` segment immediately
/// followed by `modules` (the submodule gitdir layout).
fn gitdir_is_submodule(gitdir: &Path) -> bool {
    let segments: Vec<String> = gitdir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    segments
        .windows(2)
        .any(|w| w[0] == ".git" && w[1] == "modules")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn head_evidence<'a>(
        recorded: Option<&'a str>,
        before_status: Option<&'a str>,
        after_status: Option<&'a str>,
    ) -> HeadEvidence<'a> {
        HeadEvidence {
            recorded,
            before_status,
            after_status,
        }
    }

    #[test]

    fn head_evidence_requires_all_three_heads_to_agree() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        assert!(head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&a),
            Some(&a)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&b),
            Some(&b)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&a),
            Some(&b)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            None,
            Some(&a)
        )));
        assert!(!head_evidence_consistent(head_evidence(None, None, None)));
    }
}
