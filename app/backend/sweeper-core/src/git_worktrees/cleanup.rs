//! Safe Merged worktree cleanup revalidation and scoped metadata
//! derivation (issue #197, ADR 0010).
//!
//! This module owns the moment-of-approval-to-removal safety bridge
//! between discovery classification and the handle-based remover:
//! immediately before a linked worktree may be removed, the target is
//! re-discovered from its repository and must STILL classify
//! `SafeMerged` (linked, clean, unlocked, directly merged) with the
//! same branch. Any drift — dirty, locked, new commits, a replaced
//! checkout, broken linkage — fails closed with a fixed skip code and
//! nothing is removed.
//!
//! The scoped Git metadata cleanup target is DERIVED, never taken
//! from caller input as a path: the worktree's `.git` pointer file
//! names its administrative registration directory, and that
//! derivation is accepted only when (a) the registration sits exactly
//! at `<common-dir>/worktrees/<id>` for the repository's own common
//! dir (read back via the hardened runner) and that common dir is
//! named `.git` — the only shape the admin constructor accepts, so a
//! `--separate-git-dir` registration skips HERE, before deletion,
//! instead of orphaning it afterwards — (b) the registration's
//! `gitdir` back-pointer names this worktree's `.git` file, and
//! (c) its `commondir` pointer resolves to that same common dir.
//! Only then may the bridge hand the registration to the remover's
//! shape-validated admin source. Branch references live in the
//! shared repository and are never touched by this module.

use std::path::{Path, PathBuf};

use super::discover::metadata::{dot_git_gitdir, normalize_dots, read_bounded_text};
use super::runner::{GitOutput, GitRunner};
use super::{
    discover_worktrees_in_roots, GitInspectionConfig, WorktreeClassification, WorktreeRecord,
};

/// Revalidation input for one approved worktree item: the repository
/// and worktree paths plus the branch observed at scan time. All
/// three come from Sweeper's own stored report item, never from a
/// paired host at execution time.
#[derive(Debug, Clone)]
pub struct WorktreeCleanupTarget {
    /// Repository (main worktree) path from the stored report item.
    pub repository_path: String,
    /// Checked-out linked worktree path from the stored report item.
    pub worktree_path: String,
    /// Branch observed at scan time (`None` for a detached HEAD).
    pub branch: Option<String>,
}

/// A worktree that revalidated as still Safe Merged, with its scoped
/// administrative registration derived and measured.
#[derive(Debug, Clone)]
pub struct RevalidatedWorktree {
    /// The branch that revalidated (echoed for outcome reporting).
    pub branch: Option<String>,
    /// Derived `<common-dir>/worktrees/<id>` registration directory.
    pub admin_dir: PathBuf,
    /// Measured size of the registration directory (remover estimate).
    pub admin_size_bytes: u64,
}

/// Fixed skip codes for every revalidation failure. Changed Git or
/// filesystem state is `worktree_changed`; locked and dirty keep
/// their own codes so reports can distinguish them.
const CHANGED: &str = "worktree_changed";

fn changed<T>() -> Result<T, &'static str> {
    Err(CHANGED)
}

/// Revalidate one approved worktree immediately before removal:
/// fresh discovery from the stored repository must still report the
/// same worktree (same path, same branch) as `SafeMerged`, and the
/// scoped admin registration must derive and verify. `Err` carries a
/// fixed skip code; the caller records `Skipped` and removes nothing.
pub fn revalidate_safe_merged_worktree(
    target: &WorktreeCleanupTarget,
    config: &GitInspectionConfig,
) -> Result<RevalidatedWorktree, &'static str> {
    let record = fresh_safe_merged_record(target, config)?;
    let admin_dir = derive_verified_admin_dir(target, config)?;
    let admin_size_bytes = measure_admin_dir(&admin_dir).ok_or(CHANGED)?;
    Ok(RevalidatedWorktree {
        branch: record.branch.clone(),
        admin_dir,
        admin_size_bytes,
    })
}

/// Fresh-discover from the stored repository path and return the
/// record for this worktree only when it is still the same branch
/// classified `SafeMerged`.
fn fresh_safe_merged_record(
    target: &WorktreeCleanupTarget,
    config: &GitInspectionConfig,
) -> Result<WorktreeRecord, &'static str> {
    if !is_real_dir(&target.worktree_path) {
        return changed();
    }
    let discovery =
        discover_worktrees_in_roots(std::slice::from_ref(&target.repository_path), config);
    let record = discovery
        .worktrees
        .iter()
        .find(|record| same_path(&record.worktree_path, &target.worktree_path))
        .ok_or(CHANGED)?;
    if record.branch != target.branch {
        return changed();
    }
    match record.classification {
        WorktreeClassification::SafeMerged => Ok(record.clone()),
        WorktreeClassification::Locked => Err("worktree_locked"),
        WorktreeClassification::Dirty => Err("worktree_dirty"),
        _ => changed(),
    }
}

/// Whether `path` is an existing directory that is not itself a link.
fn is_real_dir(path: &str) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_dir() && !meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

/// Derive the admin registration from the worktree's `.git` pointer
/// file and verify all three scope bindings (common-dir location,
/// `gitdir` back-pointer, `commondir` pointer) before returning it.
fn derive_verified_admin_dir(
    target: &WorktreeCleanupTarget,
    config: &GitInspectionConfig,
) -> Result<PathBuf, &'static str> {
    let worktree = Path::new(&target.worktree_path);
    let dot_git = worktree.join(".git");
    if !is_pointer_file(&dot_git) {
        return changed();
    }
    let candidate = dot_git_gitdir(&dot_git).ok_or(CHANGED)?;
    let admin_dir = std::fs::canonicalize(&candidate).map_err(|_| CHANGED)?;
    let common_dir = repository_common_dir(target, config)?;
    verify_admin_scope(target, &admin_dir, &common_dir)?;
    // Hand back the plain (non-extended) spelling: downstream path
    // policy parsing rejects `\\?\` prefixes, and the scope was
    // already proven on the canonical form above.
    Ok(strip_extended_prefix(&admin_dir))
}

/// Strip a Windows extended-length prefix (`\\?\`) from a canonical
/// path, keeping the plain absolute spelling.
fn strip_extended_prefix(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest.to_string()),
        None => path.to_path_buf(),
    }
}

/// Whether `path` is a regular file that is not a link.
fn is_pointer_file(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.is_file() && !meta.file_type().is_symlink(),
        Err(_) => false,
    }
}

/// Whether a runner invocation failed to produce complete, successful
/// evidence: it never spawned, timed out, was truncated, or exited
/// with a non-zero (or missing) status.
fn runner_outcome_failed(out: &GitOutput) -> bool {
    if out.spawn_failed {
        return true;
    }
    if out.timed_out {
        return true;
    }
    if out.truncated {
        return true;
    }
    out.status != Some(0)
}

/// The repository's canonical common dir via the hardened runner
/// (`rev-parse --git-common-dir` in the stored repository path).
fn repository_common_dir(
    target: &WorktreeCleanupTarget,
    config: &GitInspectionConfig,
) -> Result<PathBuf, &'static str> {
    let repo = Path::new(&target.repository_path);
    let runner = GitRunner::new(config);
    let out = runner.run(repo, &[repo], &["rev-parse", "--git-common-dir"]);
    if runner_outcome_failed(&out) {
        return changed();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().map(str::trim).filter(|s| !s.is_empty());
    let line = line.ok_or(CHANGED)?;
    let candidate = {
        let path = PathBuf::from(line);
        if path.is_absolute() {
            path
        } else {
            repo.join(path)
        }
    };
    std::fs::canonicalize(&candidate).map_err(|_| CHANGED)
}

/// Verify the derived registration is scoped to this worktree: it
/// sits directly under `<common-dir>/worktrees/`, its `gitdir`
/// back-pointer names this worktree's `.git` file, and its
/// `commondir` pointer resolves to the same common dir.
fn verify_admin_scope(
    target: &WorktreeCleanupTarget,
    admin_dir: &Path,
    common_dir: &Path,
) -> Result<(), &'static str> {
    // The admin constructor accepts ONLY the `.../.git/worktrees/<id>`
    // shape (ADR 0010): a registration under any other common dir
    // (a `--separate-git-dir` layout, a bare `<name>.git` dir) could
    // never be cleaned up, so fail here — before any deletion —
    // instead of deleting the checkout and orphaning registration.
    let common_name = common_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    if !common_name.eq_ignore_ascii_case(".git") {
        return changed();
    }
    let expected_parent = common_dir.join("worktrees");
    if admin_dir.parent() != Some(expected_parent.as_path()) {
        return changed();
    }
    verify_gitdir_back_pointer(target, admin_dir)?;
    verify_commondir_pointer(admin_dir, common_dir)
}

/// The registration's `gitdir` file must resolve (relative to the
/// registration dir) to this worktree's `.git` pointer file.
fn verify_gitdir_back_pointer(
    target: &WorktreeCleanupTarget,
    admin_dir: &Path,
) -> Result<(), &'static str> {
    let text = read_first_line(&admin_dir.join("gitdir")).ok_or(CHANGED)?;
    let resolved = resolve_against(&text, admin_dir);
    let worktree_dotgit = Path::new(&target.worktree_path).join(".git");
    let canonical = std::fs::canonicalize(&worktree_dotgit).map_err(|_| CHANGED)?;
    if same_path_str(&resolved, &canonical) {
        Ok(())
    } else {
        changed()
    }
}

/// The registration's `commondir` file must resolve (relative to the
/// registration dir) to the repository's canonical common dir.
fn verify_commondir_pointer(admin_dir: &Path, common_dir: &Path) -> Result<(), &'static str> {
    let text = read_first_line(&admin_dir.join("commondir")).ok_or(CHANGED)?;
    let resolved = resolve_against(&text, admin_dir);
    let canonical = std::fs::canonicalize(&resolved).map_err(|_| CHANGED)?;
    if canonical == common_dir {
        Ok(())
    } else {
        changed()
    }
}

/// Read a metadata file's first line under the shared bounded read.
fn read_first_line(path: &Path) -> Option<String> {
    let text = read_bounded_text(path, super::discover::metadata::MAX_METADATA_FILE_BYTES)?;
    text.lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Resolve a possibly-relative pointer value against its containing
/// directory, collapsing `.`/`..` lexically.
fn resolve_against(value: &str, base: &Path) -> PathBuf {
    let path = PathBuf::from(value);
    let joined = if path.is_absolute() {
        path
    } else {
        base.join(path)
    };
    normalize_dots(&joined)
}

/// Bounded recursive size of the admin registration (regular files
/// only; links are never followed). `None` when the walk cannot be
/// proven complete within the entry cap — fail closed.
fn measure_admin_dir(root: &Path) -> Option<u64> {
    const MAX_ENTRIES: usize = 10_000;
    let mut total: u64 = 0;
    let mut seen: usize = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).ok()? {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            total = total.checked_add(entry_size(&entry.ok()?, &mut stack)?)?;
        }
    }
    Some(total)
}

/// Size contribution of one directory entry; directories are queued
/// for traversal, symlinks contribute nothing and are never followed.
fn entry_size(entry: &std::fs::DirEntry, stack: &mut Vec<PathBuf>) -> Option<u64> {
    let meta = entry.metadata().ok()?;
    if meta.file_type().is_symlink() {
        return Some(0);
    }
    if meta.is_dir() {
        stack.push(entry.path());
        return Some(0);
    }
    Some(meta.len())
}

/// Windows-semantics path equality (case/slash-insensitive, trailing
/// separators ignored), matching discovery's comparison key.
fn same_path(left: &str, right: &str) -> bool {
    norm_path(left) == norm_path(right)
}

fn same_path_str(left: &Path, right: &Path) -> bool {
    norm_path(&left.to_string_lossy()) == norm_path(&right.to_string_lossy())
}

fn norm_path(text: &str) -> String {
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(text);
    stripped
        .trim_end_matches(['\\', '/'])
        .replace('\\', "/")
        .to_ascii_lowercase()
}
