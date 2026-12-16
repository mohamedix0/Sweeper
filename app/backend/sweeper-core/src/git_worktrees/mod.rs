//! Read-only Git worktree discovery and classification (#196, ADR 0006).
//!
//! Sweeper discovers repositories and linked worktrees under configured
//! roots (on any drive) and under paths reachable through repository
//! metadata, then classifies each worktree from Git evidence alone.
//! This module is strictly READ-ONLY: it never deletes, fetches, checks
//! out, or runs hooks/pagers/fsmonitor from a repository. Git reads are
//! plumbing-style queries (`rev-parse`, `worktree list --porcelain`,
//! `status --porcelain`, `merge-base --is-ancestor`, `cherry`) executed
//! through the hardened runner in [`runner`]. Attached Safe Merged
//! records additionally carry activity evidence (#215): the maximum
//! of the HEAD committer timestamp (`log -1 --format=%ct` on the
//! validated HEAD object id) and the worktree index file's mtime
//! under its validated admin registration, evaluated against the
//! injected clock and the `worktree_inactivity_days` threshold.
//!
//! ## Classification semantics (fail-closed)
//!
//! Evidence is evaluated in this precedence order; the first match wins
//! and every contributing fact is also emitted as a reason code:
//!
//! 1. `Broken` — a `.git` marker exists but points at a missing/unreadable
//!    gitdir, or Git positively rejects the repository during `rev-parse`
//!    (other than ownership ambiguity, which is `Uncertain`). `.git`
//!    pointer files are read with a generous 1 MiB bound (Git tolerates
//!    LF-padded pointers well past 4 KiB, up to its 1 MiB gitfile
//!    limit; only the first line is parsed);
//!    a `.git` file beyond the bound is positively broken from its
//!    metadata alone and is never read whole into memory.
//! 2. `Bare` — `rev-parse` reports a bare repository; there is no checked
//!    out working tree, so reclaimable size is always zero. When the
//!    subsequent `worktree list` enumeration fails (timeout, output
//!    cap, …), the failure record is kept instead — classification and
//!    reason (e.g. `git_timeout`, `evidence_incomplete`) retained with
//!    incomplete size — and the bare fact is appended as a reason;
//!    a plain `Bare` record never replaces failed enumeration.
//! 3. `Prunable` — `worktree list --porcelain` reports the entry
//!    prunable, or an administrative directory under
//!    `<common-dir>/worktrees/<id>` whose resolved target is orphaned
//!    from every listed worktree (relative admin pointers resolve
//!    against the admin directory). An admin entry whose target cannot
//!    be read within the metadata bound is unknown evidence and is
//!    never counted as proven prunable residue; for a Git-reported
//!    prunable entry it instead marks the residue incomplete (see
//!    `prunable_residue_complete`). Git-reported prunable does not by
//!    itself mean the checkout directory is gone: when only its
//!    `.git` file was removed the directory and files remain, so the
//!    record is `prunable_checkout_present` with its content measured
//!    (never `worktree_missing` with a zero), while a genuinely absent
//!    checkout (proven `NotFound`, or a non-directory at the path)
//!    reports `worktree_missing` and a complete checked-out zero. A
//!    metadata access error other than `NotFound` (e.g. `EACCES` on an
//!    existing parent directory) proves nothing about absence: the
//!    record reports `checkout_evidence_incomplete` with an incomplete
//!    zero size instead. The stale administrative residue is reported
//!    separately in `prunable_residue_bytes`. Orphaned-admin residue is
//!    re-verified against a fresh worktree list before it is reported:
//!    a worktree added between the list snapshot and the admin scan is
//!    live, not residue, and a failed recheck reports no orphan at all
//!    (fail-closed) while surfacing a `discovery_incomplete` warning —
//!    the pending candidate is unverified, never silently successful.
//! 4. `SubmoduleNested` — the worktree's gitdir lives under a
//!    `.git/modules/<name>` directory; submodule checkouts are never
//!    treated as ordinary expendable linked worktrees in this slice.
//!    The record's `worktree_path` and size describe the submodule
//!    checkout (resolved via the gitdir's `core.worktree` when
//!    porcelain reports the gitdir itself), never the gitdir's own
//!    `objects/`/`config` bytes; an unresolvable checkout reports an
//!    incomplete zero size. `core.worktree` values are parsed per
//!    Git's config value rules (quoted/unquoted segment
//!    concatenation, comments, quoted escapes); a value with an
//!    unterminated quote, an unknown escape, or a backslash outside
//!    quotes fails closed as unresolvable — a guessed prefix of the
//!    value is never accepted as the checkout directory.
//! 5. `Main` — the repository's main worktree (first porcelain entry).
//!    Never an ordinary cleanable linked worktree in this slice; dirty
//!    or locked facts are still reported as additional reason codes.
//! 6. `Locked` — porcelain reports the worktree locked (`git worktree lock`).
//! 7. `Dirty` — `status --porcelain` reports tracked or untracked changes
//!    (with `--ignore-submodules=none`, so ignore-all configuration
//!    cannot hide dirty submodule content behind a clean status).
//!    Status runs under the hardened neutral config (ADR 0006), so a
//!    checkout whose line endings were produced solely by a machine-global
//!    `core.autocrlf` may report dirty: that is the fail-safe direction
//!    (never a false `SafeMerged`).
//! 8. `SafeMerged` — clean, unlocked linked worktree whose HEAD is an
//!    ancestor of (or equal to) the default branch HEAD
//!    (`merge-base --is-ancestor`): every commit is already reachable.
//!    The default branch is resolved independently of any worktree's
//!    checkout — `refs/remotes/origin/HEAD`, else a bare repository's
//!    `HEAD` symref, else verified local `main`/`master`; when it
//!    cannot be established, merge classifications stay `Uncertain`.
//!    A bare `HEAD` symref that names a missing branch (e.g.
//!    `release`) is known-but-unresolvable default evidence: the
//!    `main`/`master` fallback applies only when no bare symref
//!    evidence exists at all, never as a substitute name.
//!    HEAD is re-resolved before and after `status`, and all three
//!    observations (porcelain, pre-status, post-status) must agree
//!    before status is combined with merge evidence. Attached
//!    records additionally carry fail-closed pushed evidence (#214):
//!    `unpushed_commits` (HEAD ahead of its resolved upstream) or
//!    `upstream_unverified` (no/gone upstream or any query
//!    incompleteness); pushed-proven records instead carry activity
//!    evidence (#215): `inactivity_proven` (complete evidence at
//!    least the threshold in the past), `recently_active` (complete
//!    evidence inside the threshold, or future-dated), or
//!    `inactivity_unproven` (missing/incomplete evidence);
//!    detached records carry `detached_head` only, unchanged.
//! 9. `LikelyMerged` — clean and unlocked, not an ancestor, but `git cherry`
//!    shows every unique commit is patch-equivalent (`-` lines) to a commit
//!    already on the default branch (e.g. squash/rebase merge). Patch
//!    equivalence is heuristic, so this is sensitive, never `SafeMerged`.
//! 10. `Uncertain` — everything else, including unmerged unique commits,
//!     detached HEADs with unique commits, git timeouts, spawn failures,
//!     dubious ownership, and any incomplete evidence. Fail-closed:
//!     uncertainty is never rounded up to a safe classification.
//!
//! Cleanup disposition (#198, ADR 0011; #214/#215) maps each record
//! to `Automatic` (attached `SafeMerged` with BOTH pushed evidence
//! proven AND inactivity proven: `inactivity_proven`), to
//! `SensitiveConfirmation` (clean, unlocked linked `LikelyMerged`,
//! detached `SafeMerged`, attached `SafeMerged` by evidence state:
//! `unpushed_commits`, `upstream_unverified`, `recently_active`, or
//! `inactivity_unproven`; and `Uncertain` with `unmerged_commits` or
//! `merge_evidence_incomplete`, whose cleanliness was proven by the
//! status pass), or `Blocked` (everything else, including
//! `Uncertain` records whose cleanliness was never proven). Neither
//! pushed evidence nor proven inactivity alone suffices for
//! `Automatic`; see [`worktree_disposition`].
//!
//! Reported `size_bytes` is the checked-out working-tree content only:
//! every `.git` entry (the shared object store for linked worktrees, the
//! repository directory for the main worktree) is excluded. When a size
//! traversal is capped or hits unreadable entries, `size_complete` is
//! false and the bytes are a partial lower bound (GUI marks them
//! partial); truncated Git output is likewise incomplete evidence and
//! never grounds a merged classification. Prunable residue has its OWN
//! completeness, `prunable_residue_complete`, separate from the
//! checked-out `size_complete`: it is false when the matched admin
//! residue traversal was partial, or when an admin entry with an
//! unknown target (pointer unreadable or past the metadata bound)
//! could be the missing checkout's admin directory, or the admin
//! directory listing itself failed (a missing `worktrees/` directory
//! is instead a proven empty scan) — then the residue bytes are an
//! unmeasured zero, never a complete zero, while the Git-reported
//! `Prunable` classification is unchanged.
//!
//! Discovery completeness is reported separately from per-record
//! completeness via path-free `WorktreeDiscovery.warnings` codes:
//! `discovery_truncated` when a candidate or directory limit stopped
//! the walk (later roots may be skipped), and
//! `discovery_incomplete` when a directory could not be read, an
//! entry could not be classified during the walk, the fresh
//! orphan-admin recheck failed while unclaimed candidates were
//! pending, or a pending candidate's `gitdir` pointer could not be
//! re-read during that recheck (readable roots still succeed, with
//! the warning surfaced
//! alongside partial results). Size measurement likewise refuses a
//! link-point root
//! outright (incomplete measurement, never traversal through it).

pub mod cleanup;
mod head_binding;
pub mod runner;

pub use head_binding::HEAD_CHANGED_CODE;

pub use cleanup::{
    activity_reason_code, revalidate_safe_merged_worktree, revalidate_worktree_cleanup,
    sensitive_key_from_codes, worktree_activity_state, worktree_classification_key,
    worktree_disposition, RevalidatedWorktree, WorktreeActivity, WorktreeCleanupTarget,
    WorktreeDisposition, LIKELY_MERGED_KEY, SAFE_MERGED_DETACHED_KEY,
    SAFE_MERGED_INACTIVITY_UNPROVEN_KEY, SAFE_MERGED_KEY, SAFE_MERGED_RECENTLY_ACTIVE_KEY,
    SAFE_MERGED_UNPUSHED_KEY, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY, UNCERTAIN_MERGE_INCOMPLETE_KEY,
    UNCERTAIN_UNMERGED_KEY,
};

use std::path::PathBuf;
use std::time::Duration;

use crate::policy::ValidationVerdict;

mod discover;
mod parse;
pub use discover::{discover_worktrees_in_roots, discover_worktrees_in_roots_cancellable};

/// Classification of one discovered Git worktree (#196). See the module
/// docs for the precise, precedence-ordered definition of each variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorktreeClassification {
    /// The repository's main worktree.
    Main,
    /// Clean, unlocked linked worktree whose HEAD is an ancestor of the
    /// default branch HEAD (directly merged).
    SafeMerged,
    /// Clean, unlocked linked worktree whose unique commits are all
    /// patch-equivalent to default-branch commits (likely squash/rebase
    /// merged). Sensitive by construction.
    LikelyMerged,
    /// Tracked or untracked changes present (`status --porcelain`).
    Dirty,
    /// Locked via `git worktree lock`.
    Locked,
    /// Checked-out directory gone; only administrative residue may remain.
    Prunable,
    /// Bare repository (no working tree).
    Bare,
    /// Worktree whose gitdir lives under `.git/modules/`.
    SubmoduleNested,
    /// `.git` linkage exists but is positively broken.
    Broken,
    /// Evidence incomplete or ambiguous; fail-closed default.
    Uncertain,
}

impl WorktreeClassification {
    /// Stable machine-readable label for contracts, reports, and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::SafeMerged => "safe_merged",
            Self::LikelyMerged => "likely_merged",
            Self::Dirty => "dirty",
            Self::Locked => "locked",
            Self::Prunable => "prunable",
            Self::Bare => "bare",
            Self::SubmoduleNested => "submodule_nested",
            Self::Broken => "broken",
            Self::Uncertain => "uncertain",
        }
    }
}

/// One discovered worktree (or bare/broken repository) with its
/// classification evidence. Paths are display strings for the local
/// GUI/reports; nothing in this record is ever a deletion input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeRecord {
    /// Repository identity: the main worktree path when known, else the
    /// discovered repository path (bare/broken candidates).
    pub repository_path: String,
    /// Checked-out worktree path (or the stale target path for prunable
    /// administrative residue).
    pub worktree_path: String,
    /// Short branch name (`refs/heads/<name>` stripped), when attached.
    pub branch: Option<String>,
    /// Validated scan-time HEAD object id (#216): the hex-validated
    /// (40/64-hex, lowercased, exactly as the porcelain/fresh-HEAD
    /// plumbing produces) HEAD the three consistent observations
    /// agreed on for a CLEAN linked record. `None` for every record
    /// whose cleanliness was never proven (dirty/locked/main/bare/
    /// prunable/broken/candidate failures). Sensitive approvals bind
    /// to this value; execution skips `head_changed` on any drift.
    pub head_oid: Option<String>,
    /// Classification from Git evidence (see module docs).
    pub classification: WorktreeClassification,
    /// Machine-readable reason codes explaining the classification.
    pub reason_codes: Vec<String>,
    /// Checked-out content size in bytes, excluding every `.git` entry
    /// (notably the shared Git object store).
    pub size_bytes: u64,
    /// Size in bytes of stale administrative residue under
    /// `<common-dir>/worktrees/<id>`, reported separately. Zero unless
    /// the worktree (or an orphaned admin entry) is prunable.
    pub prunable_residue_bytes: u64,
    /// False when the checked-out size traversal was capped at the
    /// entry bound or hit unreadable entries: `size_bytes` is then a
    /// partial lower bound, never a complete measurement, and the GUI
    /// must say so wherever the checked-out size is shown. This never
    /// speaks for residue completeness (see below).
    pub size_complete: bool,
    /// Residue completeness, separate from `size_complete`: false
    /// when `prunable_residue_bytes` is a partial lower bound (the
    /// matched admin traversal was capped/unreadable) or an unknown
    /// zero (no admin matched this prunable entry, but an admin entry
    /// whose target could not be read within the bound could be its
    /// admin directory). True when the residue measurement is
    /// complete, including a proven zero with no residue.
    pub prunable_residue_complete: bool,
}

/// Outcome of one discovery pass over the configured roots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorktreeDiscovery {
    /// Discovered worktree records, deterministically sorted.
    pub worktrees: Vec<WorktreeRecord>,
    /// Path-free warning codes for roots that were skipped
    /// (`invalid_worktree_root`) and for incomplete discovery
    /// (`discovery_truncated` when a walk limit stopped the scan,
    /// `discovery_incomplete` when a directory/entry could not be
    /// read). Never contains local paths.
    pub warnings: Vec<String>,
}

/// Configuration for hardened Git inspection. All fields are bounded:
/// unbounded output or a hung child can never stall discovery.
#[derive(Debug, Clone)]
pub struct GitInspectionConfig {
    /// Trusted Git executable (argv[0]); never repository-controlled.
    pub git_executable: PathBuf,
    /// Per-invocation timeout; expiry kills the child and the affected
    /// worktree classifies `Uncertain`.
    pub timeout: Duration,
    /// Maximum captured stdout/stderr bytes per invocation.
    pub max_output_bytes: usize,
    /// Inactivity threshold in days for attached Safe Merged
    /// worktrees (#215); mirrors the sanitized
    /// `worktree_inactivity_days` settings knob. `0` never proves
    /// inactivity (see `worktree_activity_state`).
    pub worktree_inactivity_days: u32,
    /// Injected "now" (unix seconds) for activity evaluation;
    /// `None` resolves the wall clock once per discovery pass.
    /// Tests always inject it — no test depends on wall-clock time.
    pub activity_now_unix_secs: Option<u64>,
}

impl Default for GitInspectionConfig {
    fn default() -> Self {
        Self {
            git_executable: PathBuf::from("git"),
            timeout: Duration::from_secs(10),
            max_output_bytes: 1024 * 1024,
            worktree_inactivity_days: crate::settings::DEFAULT_WORKTREE_INACTIVITY_DAYS,
            activity_now_unix_secs: None,
        }
    }
}

/// Validate a configured worktree scan root (#196).
///
/// Roots are READ-ONLY search roots, not deletion roots, so the rules
/// differ from Custom Path validation in two deliberate ways: a root may
/// legitimately live under a protected container root's subtree (user
/// profile dev folders), and a root CONTAINING `.git` descendants (the
/// repositories being searched for) is expected and allowed. Everything
/// unsafe is still denied: the path must parse lexically, exist on disk
/// as a directory, not be a link point, not be a drive root, not be a
/// protected container root itself, and neither be nor sit under a
/// subtree-protected location (`.git` itself, `Documents`, `OneDrive`,
/// `Program Files`, system folders, ...). No parent fallback: a missing
/// root is rejected outright.
pub fn validate_worktree_root(input: &str) -> ValidationVerdict {
    let lexical = match crate::paths::CanonicalPath::parse_lexical(input) {
        Ok(p) => p,
        Err(e) => return ValidationVerdict::deny(format!("invalid path: {e}")),
    };
    if root_is_protected(&lexical) {
        return ValidationVerdict::deny("worktree root is protected or a protected location");
    }
    let resolved = match crate::paths::CanonicalPath::from_existing_path(input) {
        Ok(v) => v.into_canonical(),
        Err(crate::paths::PathError::NotFound) => {
            return ValidationVerdict::deny("path does not exist (no parent fallback)")
        }
        Err(crate::paths::PathError::LinkPoint) => {
            return ValidationVerdict::deny("path is a link point")
        }
        Err(e) => return ValidationVerdict::deny(format!("path resolution failed: {e}")),
    };
    if root_is_protected(&resolved) {
        return ValidationVerdict::deny(
            "resolved worktree root is protected or a protected location",
        );
    }
    match std::fs::metadata(resolved.as_str()) {
        Ok(m) if m.is_dir() => ValidationVerdict::allow(),
        Ok(_) => ValidationVerdict::deny("worktree root is not a directory"),
        Err(_) => ValidationVerdict::deny("worktree root does not exist (no parent fallback)"),
    }
}

/// Shared protected-location test for worktree roots (lexical or resolved
/// canonical forms): drive roots, exact protected container roots,
/// subtree-protected locations, and ancestors of fixed subtree-protected
/// locations are denied. Descendants of container roots are allowed —
/// discovery is read-only and roots sit in ordinary user dev folders.
fn root_is_protected(path: &crate::paths::CanonicalPath) -> bool {
    if path.is_drive_root() {
        return true;
    }
    if crate::policy::is_protected_container_root(path) {
        return true;
    }
    if crate::policy::is_subtree_protected(path) {
        return true;
    }
    crate::policy::is_ancestor_of_subtree_protected(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_labels_are_stable() {
        assert_eq!(WorktreeClassification::SafeMerged.as_str(), "safe_merged");
        assert_eq!(
            WorktreeClassification::SubmoduleNested.as_str(),
            "submodule_nested"
        );
        assert_eq!(WorktreeClassification::Uncertain.as_str(), "uncertain");
    }

    #[test]
    fn drive_and_container_roots_are_rejected_lexically() {
        // These never reach the filesystem checks: the protected test
        // fires first (and they must not exist-check against real paths).
        assert!(!validate_worktree_root(r"C:\").allowed);
        assert!(!validate_worktree_root(r"C:\").allowed);
        assert!(!validate_worktree_root(r"C:\Windows").allowed);
    }
}
