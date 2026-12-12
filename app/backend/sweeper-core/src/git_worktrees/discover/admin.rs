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
    /// Normalized checked-out worktree path the admin entry points at,
    /// or `None` when the pointer is unreadable within the bound
    /// (unknown target: never proven prunable residue).
    pub(super) target_worktree: Option<String>,
    /// Total bytes under the admin directory.
    pub(super) size_bytes: u64,
    /// False when the admin size traversal was partial (capped/errors).
    pub(super) size_complete: bool,
}

pub(super) fn scan_admin_dirs(common_dir: &str) -> Vec<AdminDir> {
    let base = Path::new(common_dir).join("worktrees");
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.metadata().map(|m| m.is_dir()).unwrap_or(false))
        .map(|e| admin_dir_of(e.path()))
        .collect()
}

fn admin_dir_of(dir: PathBuf) -> AdminDir {
    let target_worktree = admin_target_worktree(&dir);
    let measured = measure_size(&dir);
    AdminDir {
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
    let gitfile = text.lines().next()?.trim();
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
/// incomplete zero, never a complete one. With neither match nor
/// unknown entry, the residue is a proven complete zero.
pub(super) fn residue_for_prunable(entry_path: &str, admins: &[AdminDir]) -> PrunableResidue {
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
        complete: !has_unknown,
    }
}

/// Orphaned admin directories (no porcelain worktree claims them) are
/// prunable residue reported as their own records.
pub(super) fn push_orphan_admin_records(
    entries: &[PorcelainWorktree],
    admins: &[AdminDir],
    repository_path: &str,
    records: &mut Vec<WorktreeRecord>,
) {
    let claimed: HashSet<String> = entries.iter().map(|e| norm(&e.path)).collect();
    for admin in admins {
        // An admin entry whose target could not be read (oversized or
        // unreadable `gitdir`) is unknown evidence: its bytes are never
        // proven prunable residue. Only a successfully resolved target
        // that no listed worktree claims is orphaned residue.
        let Some(target) = admin.target_worktree.as_deref() else {
            continue;
        };
        if claimed.contains(target) {
            continue;
        }
        records.push(WorktreeRecord {
            repository_path: repository_path.to_string(),
            worktree_path: target.to_string(),
            branch: None,
            classification: WorktreeClassification::Prunable,
            reason_codes: vec!["orphaned_admin_metadata".to_string()],
            size_bytes: 0,
            prunable_residue_bytes: admin.size_bytes,
            size_complete: true,
            prunable_residue_complete: admin.size_complete,
        });
    }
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
        let residue = residue_for_prunable(&dir.path().to_string_lossy(), &admins);
        let mut records = Vec::new();
        push_orphan_admin_records(&[], &admins, "repo", &mut records);
        assert!(
            records.is_empty(),
            "unknown admin target must not be reported as proven prunable residue: {records:?}"
        );
        assert_eq!(residue.bytes, 0);
        assert!(
            !residue.complete,
            "unknown-target admin must mark residue incomplete"
        );
        let bare_residue = residue_for_prunable(&dir.path().to_string_lossy(), &[]);
        assert_eq!(bare_residue.bytes, 0);
        assert!(
            bare_residue.complete,
            "no admin and no unknown entry is a proven complete zero"
        );
    }
}
