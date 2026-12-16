//! Administrative-directory scanning: `<common-dir>/worktrees/<id>`
//! targets and orphaned-residue records. Split from `discover.rs`
//! (#196 round 9); behavior unchanged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::super::parse::PorcelainWorktree;
use super::super::{WorktreeClassification, WorktreeRecord};
use super::metadata::{normalize_dots, read_bounded_text, MAX_METADATA_FILE_BYTES};
use super::norm;
use super::size::measure_size;

/// One `<common-dir>/worktrees/<id>` administrative directory.
pub(super) struct AdminDir {
    /// Filesystem path of the admin directory itself, retained so the
    /// orphan recheck can re-read its `gitdir` pointer after the fresh
    /// list (a worktree moved after the scan must not be reported
    /// under its stale scanned target).
    pub(super) dir: PathBuf,
    /// Normalized checked-out worktree path the admin entry points at,
    /// or `None` when the pointer is unreadable within the bound
    /// (unknown target: never proven prunable residue).
    pub(super) target_worktree: Option<String>,
    /// Total bytes under the admin directory.
    pub(super) size_bytes: u64,
    /// False when the admin size traversal was partial (capped/errors).
    pub(super) size_complete: bool,
}

/// Result of scanning `<common-dir>/worktrees/`: the admin entries
/// found plus whether the listing itself succeeded completely. A
/// missing `worktrees` directory is a successful empty scan (a
/// repository may have no linked worktrees); any other listing
/// failure — or a directory entry that cannot be iterated or
/// classified — makes the scan incomplete, so residue derived from
/// it can never read as a proven complete zero.
pub(super) struct AdminScan {
    pub(super) dirs: Vec<AdminDir>,
    pub(super) complete: bool,
}

pub(super) fn scan_admin_dirs(common_dir: &str) -> AdminScan {
    match admin_entries(Path::new(common_dir)) {
        AdminEntries::Listed(entries) => collect_admin_scan(*entries),
        AdminEntries::Missing => AdminScan {
            dirs: Vec::new(),
            complete: true,
        },
        AdminEntries::Failed => AdminScan {
            dirs: Vec::new(),
            complete: false,
        },
    }
}

/// Listing outcome for `<common-dir>/worktrees/`: a missing
/// directory is a proven empty scan, any other failure is not.
enum AdminEntries {
    Listed(Box<std::fs::ReadDir>),
    Missing,
    Failed,
}

fn admin_entries(common_dir: &Path) -> AdminEntries {
    match std::fs::read_dir(common_dir.join("worktrees")) {
        Ok(entries) => AdminEntries::Listed(Box::new(entries)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => AdminEntries::Missing,
        Err(_) => AdminEntries::Failed,
    }
}

/// Fold one listing into the scan result: directory entries are
/// measured, plain files are ignored, and any entry or metadata
/// failure marks the scan incomplete.
fn collect_admin_scan(entries: std::fs::ReadDir) -> AdminScan {
    let (dirs, complete) =
        entries.fold(
            (Vec::new(), true),
            |(mut dirs, complete), entry| match admin_entry_outcome(entry) {
                AdminEntryOutcome::Dir(path) => {
                    dirs.push(admin_dir_of(path));
                    (dirs, complete)
                }
                AdminEntryOutcome::Ignored => (dirs, complete),
                AdminEntryOutcome::Failed => (dirs, false),
            },
        );
    AdminScan { dirs, complete }
}

/// Outcome of classifying one listing entry.
enum AdminEntryOutcome {
    Dir(PathBuf),
    Ignored,
    Failed,
}

fn admin_entry_outcome(entry: std::io::Result<std::fs::DirEntry>) -> AdminEntryOutcome {
    let Ok(entry) = entry else {
        return AdminEntryOutcome::Failed;
    };
    match entry.metadata() {
        Ok(meta) if meta.is_dir() => AdminEntryOutcome::Dir(entry.path()),
        Ok(_) => AdminEntryOutcome::Ignored,
        Err(_) => AdminEntryOutcome::Failed,
    }
}

fn admin_dir_of(dir: PathBuf) -> AdminDir {
    let target_worktree = admin_target_worktree(&dir);
    let measured = measure_size(&dir);
    AdminDir {
        dir,
        size_bytes: measured.bytes,
        size_complete: measured.complete,
        target_worktree,
    }
}

/// Normalized checked-out worktree the admin `gitdir` file points at
/// (its parent), or `None` when the pointer cannot be read within the
/// bound â€” an unknown target, never proven residue. Relative pointers
/// (`worktree add --relative-paths`) resolve against the admin dir;
/// absolute pointers are unchanged.
fn admin_target_worktree(dir: &Path) -> Option<String> {
    let text = read_bounded_text(&dir.join("gitdir"), MAX_METADATA_FILE_BYTES)?;
    // First line exact: `lines()` removed only the CR/LF terminator;
    // trailing Unicode whitespace is part of the target path.
    let gitfile = text.lines().next()?;
    if gitfile.is_empty() {
        return None;
    }
    let target = Path::new(gitfile);
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        dir.join(target)
    };
    normalize_dots(&resolved)
        .parent()
        .map(|p| norm(&p.to_string_lossy()))
}

/// Residue attributed to one Git-reported prunable entry: measured
/// bytes and their completeness, kept separate from the checked-out
/// size completeness.
pub(super) struct PrunableResidue {
    pub(super) bytes: u64,
    pub(super) complete: bool,
}

/// Residue for a prunable entry, from the admin scan alone (the
/// small interface classification consumes; matching and
/// unknown-target rules live here so the prunable and orphan paths
/// cannot diverge). A matched admin reports its measured bytes and
/// traversal completeness. With no match, an admin entry whose
/// target is unknown (oversized/unreadable `gitdir` pointer) could
/// be this entry's admin directory: the residue is then an
/// incomplete zero, never a complete one. An incomplete admin scan
/// (`scan_complete == false`: listing or entry access failed) is
/// likewise an incomplete zero — residue was not measured at all.
/// Only a complete scan with neither match nor unknown entry proves
/// a complete zero.
pub(super) fn residue_for_prunable(
    entry_path: &str,
    admins: &[AdminDir],
    scan_complete: bool,
) -> PrunableResidue {
    let normalized = norm(entry_path);
    if let Some(admin) = admins
        .iter()
        .find(|a| a.target_worktree.as_deref() == Some(normalized.as_str()))
    {
        return PrunableResidue {
            bytes: admin.size_bytes,
            complete: admin.size_complete,
        };
    }
    let has_unknown = admins.iter().any(|a| a.target_worktree.is_none());
    PrunableResidue {
        bytes: 0,
        complete: scan_complete && !has_unknown,
    }
}

/// Report orphaned admin directories (no porcelain worktree claims
/// them) as prunable residue records, but every admin target that the
/// snapshot did not claim is first reconciled with `recheck_claimed`
/// (a fresh worktree-list claim set): a target claimed by the fresh
/// list is live, not residue, and a failed recheck (`None`) reports no
/// orphan at all — stale-snapshot evidence never declares prunable.
/// The recheck runs at most once, and only when an unclaimed
/// candidate exists. A failed recheck with candidates pending is
/// returned as `RecheckFailed` so the caller can surface incomplete
/// discovery (a path-free `discovery_incomplete` warning) instead of
/// silently dropping the candidate while reporting success.
/// Bundled inputs for reporting orphaned admin records: the
/// snapshot entries, the admin scan, the repository path stamped
/// on each record, and the records being appended to.
pub(super) struct OrphanRecheck<'a> {
    pub(super) entries: &'a [PorcelainWorktree],
    pub(super) admins: &'a [AdminDir],
    pub(super) repository_path: &'a str,
    pub(super) records: &'a mut Vec<WorktreeRecord>,
}

/// Whether the orphan recheck reconciled every unclaimed candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OrphanRecheckOutcome {
    /// No candidate was left unverified: either none existed, or the
    /// fresh claim set decided each one.
    Complete,
    /// Unclaimed candidates existed but the fresh list failed:
    /// fail-closed suppression applied (no orphan reported), and the
    /// caller must surface incomplete discovery.
    RecheckFailed,
}

pub(super) fn push_orphan_admin_records_rechecked(
    query: OrphanRecheck<'_>,
    recheck_claimed: impl FnOnce() -> Option<HashSet<String>>,
) -> OrphanRecheckOutcome {
    let claimed: HashSet<String> = query.entries.iter().map(|e| norm(&e.path)).collect();
    let orphans: Vec<&AdminDir> = query
        .admins
        .iter()
        .filter(|admin| is_unclaimed(admin, &claimed))
        .collect();
    if orphans.is_empty() {
        return OrphanRecheckOutcome::Complete;
    }
    let Some(fresh_claimed) = recheck_claimed() else {
        return OrphanRecheckOutcome::RecheckFailed;
    };
    let mut incomplete = false;
    for admin in orphans {
        if push_orphan_record(admin, &fresh_claimed, query.repository_path, query.records)
            == OrphanRecheckOutcome::RecheckFailed
        {
            incomplete = true;
        }
    }
    if incomplete {
        OrphanRecheckOutcome::RecheckFailed
    } else {
        OrphanRecheckOutcome::Complete
    }
}

/// Whether an admin entry is an orphan candidate under `claimed`: its
/// target resolved successfully and no listed worktree claims it. An
/// entry whose target could not be read (oversized or unreadable
/// `gitdir`) is unknown evidence, never proven residue.
fn is_unclaimed(admin: &AdminDir, claimed: &HashSet<String>) -> bool {
    match admin.target_worktree.as_deref() {
        Some(target) => !claimed.contains(target),
        None => false,
    }
}

/// Report one orphan admin entry as prunable residue unless the fresh
/// claim set covers its target. The admin pointer is re-read after
/// the fresh list (CR 4898181335): a worktree moved after the scan
/// changed its `gitdir` pointer, so the scanned target is stale and
/// must be suppressed rather than reported at the old path; an
/// unreadable pointer likewise suppresses the record but returns
/// `RecheckFailed` so the caller surfaces incomplete discovery
/// instead of silent success. Only a stable pointer whose target
/// the fresh list still does not claim is residue; a stable or
/// moved pointer verifies successfully and returns `Complete`.
fn push_orphan_record(
    admin: &AdminDir,
    fresh_claimed: &HashSet<String>,
    repository_path: &str,
    records: &mut Vec<WorktreeRecord>,
) -> OrphanRecheckOutcome {
    let Some(target) = admin.target_worktree.as_deref() else {
        return OrphanRecheckOutcome::Complete;
    };
    let Some(current) = admin_target_worktree(&admin.dir) else {
        return OrphanRecheckOutcome::RecheckFailed;
    };
    if current != target || fresh_claimed.contains(target) {
        return OrphanRecheckOutcome::Complete;
    }
    records.push(WorktreeRecord {
        repository_path: repository_path.to_string(),
        worktree_path: target.to_string(),
        branch: None,
        head_oid: None,
        classification: WorktreeClassification::Prunable,
        reason_codes: vec!["orphaned_admin_metadata".to_string()],
        size_bytes: 0,
        prunable_residue_bytes: admin.size_bytes,
        size_complete: true,
        prunable_residue_complete: admin.size_complete,
    });
    OrphanRecheckOutcome::Complete
}

#[cfg(test)]
mod tests {
    use super::super::norm;
    use super::*;
    #[test]
    fn lf_padded_admin_gitdir_target_is_known() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).expect("wt");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        let mut content = format!("{}/.git\n", wt.display());
        content.push_str(&"\n".repeat(4096));
        std::fs::write(admin.join("gitdir"), content).expect("gitdir");
        let parsed = admin_dir_of(admin);
        assert_eq!(
            parsed.target_worktree.as_deref(),
            Some(norm(&wt.to_string_lossy()).as_str())
        );
    }

    #[test]

    fn relative_admin_gitdir_resolves_against_admin_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("w");
        std::fs::create_dir_all(&wt).expect("wt");
        let admin = dir
            .path()
            .join("repo")
            .join(".git")
            .join("worktrees")
            .join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        std::fs::write(admin.join("gitdir"), "../../../../w/.git\n").expect("gitdir");
        let parsed = admin_dir_of(admin);
        assert_eq!(
            parsed.target_worktree.as_deref(),
            Some(norm(&wt.to_string_lossy()).as_str())
        );
    }

    fn orphan_query<'a>(
        admins: &'a [AdminDir],
        records: &'a mut Vec<WorktreeRecord>,
    ) -> OrphanRecheck<'a> {
        OrphanRecheck {
            entries: &[],
            admins,
            repository_path: "repo",
            records,
        }
    }

    fn admin_with_target(base: &Path, target: &Path, bytes: u64) -> AdminDir {
        // Real on-disk admin dir so the recheck pointer re-read sees
        // the same stable target the scan recorded.
        let admin = base.join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        std::fs::write(admin.join("gitdir"), format!("{}/.git\n", target.display()))
            .expect("gitdir");
        let mut parsed = admin_dir_of(admin);
        parsed.size_bytes = bytes;
        parsed.size_complete = true;
        parsed
    }

    #[test]
    fn admin_target_claimed_on_recheck_is_not_prunable_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        let admins = [admin_with_target(dir.path(), &wt, 10)];
        let mut records = Vec::new();
        let claimed = HashSet::from([norm(&wt.to_string_lossy())]);
        let outcome =
            push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || {
                Some(claimed)
            });
        assert_eq!(outcome, OrphanRecheckOutcome::Complete);
        assert!(
            records.is_empty(),
            "worktree added after the list snapshot must not be reported prunable: {records:?}"
        );
    }

    #[test]
    fn admin_target_still_unclaimed_on_recheck_is_prunable_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        let admins = [admin_with_target(dir.path(), &wt, 10)];
        let mut records = Vec::new();
        let outcome =
            push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || {
                Some(HashSet::new())
            });
        assert_eq!(outcome, OrphanRecheckOutcome::Complete);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].classification, WorktreeClassification::Prunable);
        assert_eq!(
            records[0].reason_codes,
            vec!["orphaned_admin_metadata".to_string()]
        );
    }

    #[test]
    fn admin_recheck_failure_reports_no_prunable_orphan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        let admins = [admin_with_target(dir.path(), &wt, 10)];
        let mut records = Vec::new();
        let outcome =
            push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || None);
        assert_eq!(
            outcome,
            OrphanRecheckOutcome::RecheckFailed,
            "failed recheck with an unclaimed candidate must surface incomplete discovery, never silent success"
        );
        assert!(
            records.is_empty(),
            "failed recheck must not declare prunable from the stale snapshot: {records:?}"
        );
    }

    #[test]
    fn admin_target_moved_after_scan_is_not_prunable_residue() {
        // CR 4898181335: worktree added after first list, moved after
        // admin scan; fresh list claims the NEW path, scanned target
        // is the OLD path. Re-reading the pointer must suppress.
        let dir = tempfile::tempdir().expect("tempdir");
        let old_wt = dir.path().join("old");
        let new_wt = dir.path().join("new");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        std::fs::write(admin.join("gitdir"), format!("{}/.git\n", old_wt.display()))
            .expect("gitdir");
        let admins = [admin_dir_of(admin.clone())];
        // Move after scan: pointer now names the new checkout.
        std::fs::write(admin.join("gitdir"), format!("{}/.git\n", new_wt.display()))
            .expect("gitdir moved");
        let mut records = Vec::new();
        let claimed = HashSet::from([norm(&new_wt.to_string_lossy())]);
        let outcome =
            push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || {
                Some(claimed)
            });
        assert_eq!(
            outcome,
            OrphanRecheckOutcome::Complete,
            "a readable moved pointer verifies successfully (normal suppression, not failed reread)"
        );
        assert!(
            records.is_empty(),
            "admin whose pointer moved to a live worktree must not be prunable residue: {records:?}"
        );
    }

    #[test]
    fn admin_target_invalid_after_scan_is_not_prunable_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        std::fs::write(admin.join("gitdir"), format!("{}/.git\n", wt.display())).expect("gitdir");
        let admins = [admin_dir_of(admin.clone())];
        // Empty pointer: re-read yields no target (unreadable class).
        std::fs::write(admin.join("gitdir"), "").expect("invalidate gitdir");
        let mut records = Vec::new();
        let outcome =
            push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || {
                Some(HashSet::new())
            });
        assert_eq!(
            outcome,
            OrphanRecheckOutcome::RecheckFailed,
            "failed pointer reread must surface incomplete discovery, never silent success"
        );
        assert!(
            records.is_empty(),
            "admin whose pointer cannot be re-read as a target must be suppressed, never residue: {records:?}"
        );
    }

    #[test]
    fn admin_scan_access_failure_marks_prunable_residue_incomplete() {
        let dir = tempfile::tempdir().expect("tempdir");
        // `worktrees` as a regular file: the admin directory cannot
        // be listed, so residue was never measured — a complete zero
        // would hide that from the GUI's partial marker.
        std::fs::write(dir.path().join("worktrees"), b"not a directory").expect("worktrees file");
        let scan = scan_admin_dirs(&dir.path().to_string_lossy());
        assert!(
            !scan.complete,
            "admin-directory access failure must report an incomplete scan"
        );
        let residue = residue_for_prunable("some/missing/worktree", &scan.dirs, scan.complete);
        assert_eq!(residue.bytes, 0);
        assert!(
            !residue.complete,
            "unmeasured residue after a failed admin scan must not read complete"
        );
    }

    #[test]
    fn admin_scan_missing_worktrees_dir_is_complete_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let scan = scan_admin_dirs(&dir.path().to_string_lossy());
        assert!(scan.complete, "no worktrees dir is a proven empty scan");
        assert!(scan.dirs.is_empty());
        let residue = residue_for_prunable("some/missing/worktree", &scan.dirs, scan.complete);
        assert_eq!(residue.bytes, 0);
        assert!(
            residue.complete,
            "successful empty scan keeps a complete zero"
        );
    }

    #[test]

    fn oversized_admin_gitdir_is_not_counted_as_prunable_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        let gitdir = admin.join("gitdir");
        std::fs::write(&gitdir, format!("{}/.git\n", dir.path().display())).expect("gitdir");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&gitdir)
            .expect("open gitdir");
        file.set_len(1024 * 1024 + 1).expect("grow past cap");
        drop(file);
        let admins = [admin_dir_of(admin)];
        // For a Git-reported prunable entry the same unknown admin
        // could account for the missing match: residue is an
        // incomplete zero, separate from checkout completeness.
        let residue = residue_for_prunable(&dir.path().to_string_lossy(), &admins, true);
        let mut records = Vec::new();
        push_orphan_admin_records_rechecked(orphan_query(&admins, &mut records), || {
            Some(HashSet::new())
        });
        assert!(
            records.is_empty(),
            "unknown admin target must not be reported as proven prunable residue: {records:?}"
        );
        assert_eq!(residue.bytes, 0);
        assert!(
            !residue.complete,
            "unknown-target admin must mark residue incomplete"
        );
        let bare_residue = residue_for_prunable(&dir.path().to_string_lossy(), &[], true);
        assert_eq!(bare_residue.bytes, 0);
        assert!(
            bare_residue.complete,
            "no admin and no unknown entry is a proven complete zero"
        );
    }
}
