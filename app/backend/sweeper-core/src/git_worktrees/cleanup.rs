//! Worktree cleanup revalidation and scoped metadata derivation
//! (issue #197, ADR 0010; sensitive paths issue #198, ADR 0011).
//!
//! This module owns the moment-of-approval-to-removal safety bridge
//! between discovery classification and the handle-based remover:
//! immediately before a linked worktree may be removed, the target is
//! re-discovered from its repository and must STILL carry exactly its
//! scan-time classification key (the automatic `safe_merged` key
//! for attached Safe Merged worktrees with BOTH pushed evidence
//! and proven inactivity (#215), a sensitive key for
//! likely-merged/detached/unmerged/merge-uncertain clean worktrees
//! and for attached Safe Merged worktrees by evidence state —
//! `safe_merged_unpushed` / `safe_merged_upstream_unverified` /
//! `safe_merged_recently_active` /
//! `safe_merged_inactivity_unproven`) with the same branch and,
//! since #216, the same validated scan-time HEAD oid. Any
//! drift — dirty, locked, new commits, a replaced checkout, broken
//! linkage, a change between sensitive states, pushed<->unpushed
//! drift, activity drift (recent<->inactive), or HEAD-oid drift
//! alone (`head_changed`, checked last so prior codes keep
//! precedence) — fails closed with a fixed skip code and nothing
//! is removed.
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
use super::head_binding::check_head_binding;
use super::runner::{GitOutput, GitRunner};
use super::{
    discover_worktrees_in_roots, GitInspectionConfig, WorktreeClassification, WorktreeRecord,
};

/// Revalidation key for a clean, unlocked linked worktree that is
/// directly merged and attached to a branch (#197 automatic path).
pub const SAFE_MERGED_KEY: &str = "safe_merged";
/// Revalidation key for a clean, unlocked linked worktree that is
/// directly merged but detached (#198 sensitive path).
pub const SAFE_MERGED_DETACHED_KEY: &str = "safe_merged_detached";
/// Revalidation key for a patch-equivalent (likely squash/rebase
/// merged) clean linked worktree (#198 sensitive path).
pub const LIKELY_MERGED_KEY: &str = "likely_merged";
/// Revalidation key for a clean linked worktree with unique commits
/// not on the default branch (unmerged or unpushed) (#198 sensitive).
pub const UNCERTAIN_UNMERGED_KEY: &str = "uncertain_unmerged";
/// Revalidation key for a clean linked worktree whose merge evidence
/// could not be established (#198 sensitive path).
pub const UNCERTAIN_MERGE_INCOMPLETE_KEY: &str = "uncertain_merge_evidence_incomplete";
/// Revalidation key for an attached Safe Merged worktree whose HEAD
/// has unique commits not on its upstream (#214: the unpushed hole).
pub const SAFE_MERGED_UNPUSHED_KEY: &str = "safe_merged_unpushed";
/// Revalidation key for an attached Safe Merged worktree whose
/// upstream state could not be verified (none configured, gone, or
/// any resolution/query incompleteness) (#214, fail-closed).
pub const SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY: &str = "safe_merged_upstream_unverified";
/// Revalidation key for an attached Safe Merged worktree with proven
/// pushed evidence but unproven inactivity (#214 interim posture;
/// retained for missing/incomplete activity evidence under #215).
pub const SAFE_MERGED_INACTIVITY_UNPROVEN_KEY: &str = "safe_merged_inactivity_unproven";
/// Revalidation key for an attached Safe Merged worktree with proven
/// pushed evidence but complete activity evidence inside the
/// inactivity threshold (#215: recently active).
pub const SAFE_MERGED_RECENTLY_ACTIVE_KEY: &str = "safe_merged_recently_active";

/// Activity state of one attached Safe Merged worktree (#215),
/// evaluated against an injected clock — never the wall clock
/// inside this logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorktreeActivity {
    /// Complete evidence proves the last activity is at least the
    /// threshold in the past.
    ProvenInactive,
    /// Complete evidence places the last activity inside the
    /// threshold (or in the future — clock skew reads as recent,
    /// never as inactive).
    RecentlyActive,
    /// Evidence missing/incomplete, or the threshold itself is
    /// unusable (0 or overflow): inactivity is NOT proven.
    Unproven,
}

/// Evaluate activity from the last-activity timestamp and the
/// injected `now`. Fail-closed in every doubtful case: missing
/// evidence, a zero/overflow threshold, and future-dated evidence
/// can never read as proven inactive. Exactly-at-threshold counts
/// as proven inactive (`now - last >= threshold`).
pub fn worktree_activity_state(
    last_activity_unix_secs: Option<u64>,
    now_unix_secs: u64,
    threshold_days: u32,
) -> WorktreeActivity {
    let Some(last) = last_activity_unix_secs else {
        return WorktreeActivity::Unproven;
    };
    if threshold_days == 0 {
        // A zero threshold would make every timestamp "inactive";
        // inactivity is a safety proof with no disabling value.
        return WorktreeActivity::Unproven;
    }
    let Some(threshold_secs) = u64::from(threshold_days).checked_mul(86_400) else {
        return WorktreeActivity::Unproven;
    };
    if last > now_unix_secs {
        return WorktreeActivity::RecentlyActive;
    }
    match now_unix_secs.checked_sub(last) {
        Some(age) if age >= threshold_secs => WorktreeActivity::ProvenInactive,
        Some(_) => WorktreeActivity::RecentlyActive,
        None => WorktreeActivity::Unproven,
    }
}

/// The determining reason code discovery emits for one activity
/// state (#215). Codes are the scan-time evidence the exact
/// revalidation keys derive from, exactly like pushed evidence.
pub fn activity_reason_code(state: WorktreeActivity) -> &'static str {
    match state {
        WorktreeActivity::ProvenInactive => "inactivity_proven",
        WorktreeActivity::RecentlyActive => "recently_active",
        WorktreeActivity::Unproven => "inactivity_unproven",
    }
}

/// How a discovered worktree may enter cleanup (#198, ADR 0011):
/// directly merged attached worktrees were automatic (#197);
/// #214 suspended that (pushed evidence proven fail-closed, but
/// inactivity unprovable); #215 re-enables `Automatic` for the
/// subset with BOTH pushed evidence proven AND inactivity proven
/// beyond the policy threshold — neither alone suffices. Likely
/// merged, detached, unmerged/unpushed, recently active,
/// inactivity-unproven, and otherwise merge-uncertain clean linked
/// worktrees are sensitive and require confirmation; every other
/// state is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorktreeDisposition {
    /// Clean, unlocked, attached, directly merged, pushed-proven,
    /// and proven inactive (#215): the #197 path, re-enabled for
    /// that subset only.
    Automatic,
    /// Clean and unlocked, but the merge evidence is heuristic,
    /// absent, or detached: GUI confirmation unless the trust
    /// matrix explicitly allows the sensitive category.
    SensitiveConfirmation,
    /// Dirty, locked, broken, prunable, main, bare, submodule, or
    /// evidence too incomplete to prove even cleanliness. Never
    /// projected into a plan and never forced.
    Blocked,
}

fn has_code(codes: &[String], code: &str) -> bool {
    codes.iter().any(|existing| existing == code)
}

/// The sensitive revalidation key implied by scan-time reason codes,
/// or `None` when the codes prove no sensitive-clean state. Shared by
/// the record key below and the bridge's stored-item derivation so
/// both sides read the same evidence with the same semantics.
pub fn sensitive_key_from_codes(codes: &[String]) -> Option<&'static str> {
    // Defence-in-depth: inconsistent HEAD evidence is blocked-only
    // (cleanliness unproven). Deny before any sensitive mapping so a
    // hypothetical record carrying it alongside a sensitive code
    // can never be projected as sensitive.
    if has_code(codes, "head_evidence_inconsistent") {
        return None;
    }
    if has_code(codes, "patch_equivalent_commits") || has_code(codes, "likely_merged") {
        return Some(LIKELY_MERGED_KEY);
    }
    // Single-code states in precedence order. Attached Safe Merged
    // pushed-evidence states (#214) are each their own exact key, so
    // a scan-time approval never executes after drift between
    // pushed / unpushed / unverified / inactivity states.
    let single_code_keys = [
        ("unmerged_commits", UNCERTAIN_UNMERGED_KEY),
        ("merge_evidence_incomplete", UNCERTAIN_MERGE_INCOMPLETE_KEY),
        ("unpushed_commits", SAFE_MERGED_UNPUSHED_KEY),
        ("upstream_unverified", SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY),
        ("recently_active", SAFE_MERGED_RECENTLY_ACTIVE_KEY),
        ("inactivity_unproven", SAFE_MERGED_INACTIVITY_UNPROVEN_KEY),
    ];
    for (code, key) in single_code_keys {
        if has_code(codes, code) {
            return Some(key);
        }
    }
    if has_code(codes, "safe_merged") && has_code(codes, "detached_head") {
        return Some(SAFE_MERGED_DETACHED_KEY);
    }
    None
}

fn is_detached(record: &WorktreeRecord) -> bool {
    record.branch.is_none() || has_code(&record.reason_codes, "detached_head")
}

/// The exact revalidation key of one record, or `None` for blocked
/// states. Execution requires the fresh record's key to equal the
/// scan-time key exactly: any drift is a stale decision and skips.
pub fn worktree_classification_key(record: &WorktreeRecord) -> Option<&'static str> {
    match record.classification {
        WorktreeClassification::SafeMerged if is_detached(record) => Some(SAFE_MERGED_DETACHED_KEY),
        WorktreeClassification::SafeMerged => Some(attached_safe_merged_key(&record.reason_codes)),
        WorktreeClassification::LikelyMerged => Some(LIKELY_MERGED_KEY),
        WorktreeClassification::Uncertain => sensitive_key_from_codes(&record.reason_codes),
        _ => None,
    }
}

/// Exact key for an attached Safe Merged record (#214 pushed
/// evidence, #215 activity evidence). Discovery emits exactly one
/// determining code: `unpushed_commits` / `upstream_unverified`
/// (sensitive), or — only when pushed evidence is proven — one
/// activity code: `inactivity_proven` (automatic), `recently_active`
/// or `inactivity_unproven` (sensitive). Precedence is fail-safe:
/// any unpushed/unverified/recent/unproven code outranks a proven
/// code, so fabricated combinations can never read automatic. A
/// record carrying none of them (legacy/fabricated evidence) has
/// unknown upstream state and fails closed to the unverified key.
fn attached_safe_merged_key(codes: &[String]) -> &'static str {
    if has_code(codes, "unpushed_commits") {
        return SAFE_MERGED_UNPUSHED_KEY;
    }
    if has_code(codes, "upstream_unverified") {
        return SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY;
    }
    if has_code(codes, "recently_active") {
        return SAFE_MERGED_RECENTLY_ACTIVE_KEY;
    }
    if has_code(codes, "inactivity_unproven") {
        return SAFE_MERGED_INACTIVITY_UNPROVEN_KEY;
    }
    if has_code(codes, "inactivity_proven") {
        return SAFE_MERGED_KEY;
    }
    SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY
}

/// Whether the record describes a linked checkout (its path differs
/// from the repository/main path). Candidate-only failure records
/// describe the candidate itself and are never linked worktrees.
fn is_linked(record: &WorktreeRecord) -> bool {
    !same_path(&record.repository_path, &record.worktree_path)
}

/// Disposition of one discovered record (#198). Only keyed records
/// describing linked checkouts can be automatic or sensitive; every
/// blocked state stays blocked regardless of reason-code shape.
pub fn worktree_disposition(record: &WorktreeRecord) -> WorktreeDisposition {
    let key = worktree_classification_key(record);
    if !is_linked(record) {
        return WorktreeDisposition::Blocked;
    }
    match key {
        // Only pushed-proven + inactivity-proven records produce
        // SAFE_MERGED_KEY (#215, by construction in
        // `attached_safe_merged_key`); every other evidence state
        // is its own sensitive key.
        Some(SAFE_MERGED_KEY) => WorktreeDisposition::Automatic,
        Some(_) => WorktreeDisposition::SensitiveConfirmation,
        None => WorktreeDisposition::Blocked,
    }
}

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
    /// Scan-time validated HEAD oid the approval binds to (#216;
    /// detached HEADs bind identically). `None` only on legacy
    /// records persisted before the binding existed: sensitive keys
    /// then fail closed (`head_changed`, rescan to rebind) while the
    /// legacy automatic `safe_merged` key keeps its prior path.
    pub head_oid: Option<String>,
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
    revalidate_worktree_cleanup(target, SAFE_MERGED_KEY, config)
}

/// Revalidate one approved worktree against its scan-time
/// classification key (#198): fresh discovery must report the same
/// worktree (same path, same branch) with exactly that key — the
/// automatic `safe_merged` key or one of the sensitive keys. Any
/// drift, including a change between sensitive states, is a stale
/// approval: `worktree_changed` (or the specific dirty/locked code)
/// and zero deletions, never execution on the stale decision.
pub fn revalidate_worktree_cleanup(
    target: &WorktreeCleanupTarget,
    expected_key: &str,
    config: &GitInspectionConfig,
) -> Result<RevalidatedWorktree, &'static str> {
    let record = fresh_keyed_record(target, expected_key, config)?;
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
/// carrying exactly the expected classification key.
fn fresh_keyed_record(
    target: &WorktreeCleanupTarget,
    expected_key: &str,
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
        WorktreeClassification::Locked => return Err("worktree_locked"),
        WorktreeClassification::Dirty => return Err("worktree_dirty"),
        _ => {}
    }
    if worktree_classification_key(record) != Some(expected_key) {
        return changed();
    }
    check_head_binding(record, target, expected_key)?;
    Ok(record.clone())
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

#[cfg(test)]
mod tests {
    use super::super::head_binding::HEAD_CHANGED_CODE;
    use super::*;

    fn record(
        classification: WorktreeClassification,
        branch: Option<&str>,
        reason_codes: &[&str],
    ) -> WorktreeRecord {
        WorktreeRecord {
            repository_path: "repo".to_string(),
            worktree_path: "wt".to_string(),
            branch: branch.map(str::to_string),
            head_oid: None,
            classification,
            reason_codes: reason_codes.iter().map(|code| code.to_string()).collect(),
            size_bytes: 1,
            prunable_residue_bytes: 0,
            size_complete: true,
            prunable_residue_complete: true,
        }
    }

    #[test]
    fn attached_safe_merged_pushed_is_sensitive_inactivity_unproven() {
        // #214 interim posture: pushed evidence is proven, but
        // inactivity cannot be proven yet, so attached Safe Merged
        // is never Automatic in this slice.
        let rec = record(
            WorktreeClassification::SafeMerged,
            Some("feat"),
            &["branch_merged_into_default", "inactivity_unproven"],
        );
        assert_eq!(
            worktree_disposition(&rec),
            WorktreeDisposition::SensitiveConfirmation
        );
        assert_eq!(
            worktree_classification_key(&rec),
            Some(SAFE_MERGED_INACTIVITY_UNPROVEN_KEY)
        );
    }

    #[test]
    fn attached_safe_merged_proven_inactive_is_automatic() {
        // #215: pushed-proven + inactivity-proven is the ONLY
        // automatic attached state.
        let rec = record(
            WorktreeClassification::SafeMerged,
            Some("feat"),
            &["branch_merged_into_default", "inactivity_proven"],
        );
        assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Automatic);
        assert_eq!(worktree_classification_key(&rec), Some(SAFE_MERGED_KEY));
    }

    #[test]
    fn attached_safe_merged_recently_active_is_sensitive() {
        let rec = record(
            WorktreeClassification::SafeMerged,
            Some("feat"),
            &["branch_merged_into_default", "recently_active"],
        );
        assert_eq!(
            worktree_disposition(&rec),
            WorktreeDisposition::SensitiveConfirmation
        );
        assert_eq!(
            worktree_classification_key(&rec),
            Some(SAFE_MERGED_RECENTLY_ACTIVE_KEY)
        );
        assert_eq!(
            sensitive_key_from_codes(&rec.reason_codes),
            Some(SAFE_MERGED_RECENTLY_ACTIVE_KEY)
        );
    }

    #[test]
    fn activity_codes_never_override_pushed_or_unproven_codes() {
        // Fabricated combinations fail safe: pushed-evidence and
        // unproven/recent codes outrank `inactivity_proven`.
        let cases = [
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["inactivity_proven", "unpushed_commits"],
                ),
                SAFE_MERGED_UNPUSHED_KEY,
            ),
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["inactivity_proven", "recently_active"],
                ),
                SAFE_MERGED_RECENTLY_ACTIVE_KEY,
            ),
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["inactivity_proven", "upstream_unverified"],
                ),
                SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
            ),
        ];
        for (rec, expected_key) in &cases {
            assert_eq!(
                worktree_disposition(rec),
                WorktreeDisposition::SensitiveConfirmation,
                "{rec:?}"
            );
            assert_eq!(worktree_classification_key(rec), Some(*expected_key));
        }
    }

    #[test]
    fn activity_state_boundaries_with_injected_clock() {
        let now = 1_800_000_000_u64;
        let threshold_secs = 30 * 86_400_u64;
        // Exactly at the threshold: proven inactive.
        assert_eq!(
            worktree_activity_state(Some(now - threshold_secs), now, 30),
            WorktreeActivity::ProvenInactive
        );
        // One second inside the threshold: recent.
        assert_eq!(
            worktree_activity_state(Some(now - threshold_secs + 1), now, 30),
            WorktreeActivity::RecentlyActive
        );
        // Future-dated evidence (clock skew): recent, never inactive.
        assert_eq!(
            worktree_activity_state(Some(now + 1), now, 30),
            WorktreeActivity::RecentlyActive
        );
        // Missing evidence and a zero threshold never prove inactivity.
        assert_eq!(
            worktree_activity_state(None, now, 30),
            WorktreeActivity::Unproven
        );
        assert_eq!(
            worktree_activity_state(Some(0), now, 0),
            WorktreeActivity::Unproven
        );
        // The largest u32 threshold is simply never reached by a
        // real age — recent, never (incorrectly) proven inactive.
        assert_eq!(
            worktree_activity_state(Some(0), now, u32::MAX),
            WorktreeActivity::RecentlyActive
        );
    }

    #[test]
    fn attached_safe_merged_unpushed_and_unverified_are_sensitive() {
        let cases = [
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["branch_merged_into_default", "unpushed_commits"],
                ),
                SAFE_MERGED_UNPUSHED_KEY,
            ),
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["branch_merged_into_default", "upstream_unverified"],
                ),
                SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
            ),
            // No pushed-evidence code at all: unknown upstream state
            // fails closed to unverified, never Automatic.
            (
                record(
                    WorktreeClassification::SafeMerged,
                    Some("feat"),
                    &["branch_merged_into_default"],
                ),
                SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
            ),
        ];
        for (rec, expected_key) in &cases {
            assert_eq!(
                worktree_disposition(rec),
                WorktreeDisposition::SensitiveConfirmation,
                "{rec:?}"
            );
            assert_eq!(worktree_classification_key(rec), Some(*expected_key));
        }
        // The stored-item derivation reads the same codes identically.
        assert_eq!(
            sensitive_key_from_codes(&cases[0].0.reason_codes),
            Some(SAFE_MERGED_UNPUSHED_KEY)
        );
    }

    #[test]
    fn detached_safe_merged_is_sensitive() {
        let rec = record(
            WorktreeClassification::SafeMerged,
            None,
            &["branch_merged_into_default", "detached_head"],
        );
        assert_eq!(
            worktree_disposition(&rec),
            WorktreeDisposition::SensitiveConfirmation
        );
        assert_eq!(
            worktree_classification_key(&rec),
            Some(SAFE_MERGED_DETACHED_KEY)
        );
    }

    #[test]
    fn likely_merged_and_clean_uncertain_are_sensitive() {
        let likely = record(
            WorktreeClassification::LikelyMerged,
            Some("feat"),
            &["patch_equivalent_commits"],
        );
        let unmerged = record(
            WorktreeClassification::Uncertain,
            Some("feat"),
            &["unmerged_commits"],
        );
        let incomplete = record(
            WorktreeClassification::Uncertain,
            Some("feat"),
            &["merge_evidence_incomplete"],
        );
        assert_eq!(
            worktree_disposition(&likely),
            WorktreeDisposition::SensitiveConfirmation
        );
        assert_eq!(
            worktree_classification_key(&likely),
            Some(LIKELY_MERGED_KEY)
        );
        assert_eq!(
            worktree_classification_key(&unmerged),
            Some(UNCERTAIN_UNMERGED_KEY)
        );
        assert_eq!(
            worktree_classification_key(&incomplete),
            Some(UNCERTAIN_MERGE_INCOMPLETE_KEY)
        );
    }

    #[test]
    fn blocked_states_stay_blocked() {
        let blocked = [
            record(
                WorktreeClassification::Dirty,
                Some("f"),
                &["dirty_worktree"],
            ),
            record(WorktreeClassification::Locked, Some("f"), &["locked"]),
            record(WorktreeClassification::Broken, None, &["broken_gitdir"]),
            record(
                WorktreeClassification::Prunable,
                Some("f"),
                &["worktree_missing"],
            ),
            record(
                WorktreeClassification::Main,
                Some("main"),
                &["main_worktree"],
            ),
            record(WorktreeClassification::Bare, None, &["bare_repository"]),
            record(
                WorktreeClassification::SubmoduleNested,
                Some("f"),
                &["submodule_gitdir"],
            ),
        ];
        for rec in &blocked {
            assert_eq!(worktree_classification_key(rec), None, "{rec:?}");
            assert_eq!(worktree_disposition(rec), WorktreeDisposition::Blocked);
        }
    }

    #[test]
    fn incomplete_cleanliness_evidence_is_blocked_not_sensitive() {
        // Status never proved clean (or Git never answered): a user
        // confirmation must never be asked to bless unproven state.
        for code in [
            "status_evidence_incomplete",
            "git_timeout",
            "evidence_incomplete",
            // HEAD moved during inspection (CodeRabbit 4930180785):
            // cleanliness is unproven, never sensitive.
            "head_evidence_inconsistent",
        ] {
            let rec = record(WorktreeClassification::Uncertain, Some("f"), &[code]);
            assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Blocked);
        }
    }

    #[test]
    fn head_evidence_inconsistent_denies_sensitive_key_even_with_other_codes() {
        // Alone (the only shape discovery emits) and alongside a
        // sensitive code alike, inconsistent HEAD evidence is
        // blocked-only: cleanliness is unproven, so no sensitive key
        // may be derived from such codes.
        assert_eq!(
            sensitive_key_from_codes(&["head_evidence_inconsistent".to_string()]),
            None
        );
        let rec = record(
            WorktreeClassification::Uncertain,
            Some("f"),
            &["head_evidence_inconsistent", "merge_evidence_incomplete"],
        );
        assert_eq!(sensitive_key_from_codes(&rec.reason_codes), None);
        assert_eq!(worktree_classification_key(&rec), None);
        assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Blocked);
    }

    /// HEAD binding (#216): exact match passes (stored value is
    /// normalized once through the discovery plumbing), any drift,
    /// an unparsable stored value, or a missing fresh oid skips
    /// `head_changed`; a missing stored oid fails closed for
    /// sensitive keys but keeps legacy automatic items eligible.
    #[test]
    fn head_binding_match_mismatch_and_legacy_rules() {
        let oid_a = "a".repeat(40);
        let oid_b = "b".repeat(40);
        let mut fresh = record(
            WorktreeClassification::SafeMerged,
            Some("feat"),
            &["branch_merged_into_default", "upstream_unverified"],
        );
        fresh.head_oid = Some(oid_a.clone());
        let mut target = WorktreeCleanupTarget {
            repository_path: "repo".to_string(),
            worktree_path: "wt".to_string(),
            branch: Some("feat".to_string()),
            head_oid: Some(oid_a.to_uppercase()),
        };
        assert_eq!(
            check_head_binding(&fresh, &target, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY),
            Ok(())
        );
        target.head_oid = Some(oid_b.clone());
        assert_eq!(
            check_head_binding(&fresh, &target, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY),
            Err(HEAD_CHANGED_CODE)
        );
        target.head_oid = Some("--upload-pack=x".to_string());
        assert_eq!(
            check_head_binding(&fresh, &target, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY),
            Err(HEAD_CHANGED_CODE)
        );
        target.head_oid = None;
        assert_eq!(
            check_head_binding(&fresh, &target, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY),
            Err(HEAD_CHANGED_CODE)
        );
        assert_eq!(check_head_binding(&fresh, &target, SAFE_MERGED_KEY), Ok(()));
        // A fresh record with no captured oid can never match a
        // stored binding, sensitive or automatic alike.
        let mut unbound = fresh.clone();
        unbound.head_oid = None;
        target.head_oid = Some(oid_a.clone());
        assert_eq!(
            check_head_binding(&unbound, &target, SAFE_MERGED_KEY),
            Err(HEAD_CHANGED_CODE)
        );
    }

    #[test]
    fn candidate_only_records_are_never_linked() {
        let mut rec = record(
            WorktreeClassification::LikelyMerged,
            Some("feat"),
            &["patch_equivalent_commits"],
        );
        rec.worktree_path = rec.repository_path.clone();
        assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Blocked);
    }
}
