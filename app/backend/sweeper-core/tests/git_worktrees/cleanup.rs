//! Safe Merged worktree cleanup revalidation (#197): fresh Git state
//! must still classify Safe Merged, the scoped admin registration is
//! derived and verified, and removal runs only through the remover.

use std::path::{Path, PathBuf};

use super::support::*;
use sweeper_core::git_worktrees::{
    revalidate_safe_merged_worktree, GitInspectionConfig, WorktreeCleanupTarget,
};
use sweeper_core::remover::{
    execute_clean, CleanOptions, GitWorktreeAdminRootInput, GitWorktreeRootInput, ValidatedItem,
};

/// Build a repo whose `feat` linked worktree is clean and merged into
/// `main` (a Safe Merged candidate). Returns (repo, linked).
fn safe_merged_fixture(tmp: &Path) -> (PathBuf, PathBuf) {
    let root = fixture_root(tmp, "roots");
    let repo = init_repo(&root, "repo");
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-feat",
            branch: "feat",
            commit: CommitSpec {
                name: "feat.txt",
                content: "feat\n",
                message: "feat work",
            },
        },
    );
    git_with_test_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
    (repo, linked)
}

fn target(repo: &Path, linked: &Path) -> WorktreeCleanupTarget {
    WorktreeCleanupTarget {
        repository_path: repo.to_string_lossy().into_owned(),
        worktree_path: linked.to_string_lossy().into_owned(),
        branch: Some("feat".to_string()),
    }
}

#[test]
fn revalidate_ready_derives_scoped_admin_dir() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    let ready =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect("clean merged linked worktree revalidates");
    let expected_parent = repo.join(".git").join("worktrees");
    assert_eq!(
        ready.admin_dir.parent(),
        Some(expected_parent.as_path()),
        "admin registration must scope under <common>/worktrees"
    );
    assert!(ready.admin_size_bytes > 0, "registration measured");
    assert_eq!(ready.branch.as_deref(), Some("feat"));
    assert!(linked.exists(), "revalidation is read-only");
}

#[test]
fn revalidate_dirty_after_scan_skips_and_removes_nothing() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty the worktree");
    let err =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect_err("dirty worktree must not revalidate");
    assert_eq!(err, "worktree_dirty");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
}

#[test]
fn revalidate_locked_after_scan_skips() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    git(
        &repo,
        &["worktree", "lock", linked.to_str().expect("utf8 path")],
    );
    let err =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect_err("locked worktree must not revalidate");
    assert_eq!(err, "worktree_locked");
}

#[test]
fn revalidate_branch_drift_skips_as_changed() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    let mut drifted = target(&repo, &linked);
    drifted.branch = Some("other-branch".to_string());
    let err = revalidate_safe_merged_worktree(&drifted, &GitInspectionConfig::default())
        .expect_err("branch drift must not revalidate");
    assert_eq!(err, "worktree_changed");
}

/// Run the production remover over one item with the journal confined
/// to a temp dir (never a real log directory).
fn run_remover(item: ValidatedItem, journal_dir: &Path) -> sweeper_core::remover::CleanReport {
    execute_clean(
        vec![item],
        CleanOptions {
            preview_estimated_bytes: 1 << 20,
            min_age: std::time::Duration::ZERO,
            now: std::time::SystemTime::now(),
            journal_base_dir: Some(journal_dir.to_path_buf()),
        },
    )
    .expect("remover run")
}

#[test]
fn tree_then_admin_removal_preserves_branch_and_main() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    let ready =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect("revalidates");
    let journal_dir = tmp.path().join("journal");
    let canary = repo.join("tracked.txt");
    let tree_item = ValidatedItem::from_git_worktree_root(GitWorktreeRootInput {
        id: "wt-tree".to_string(),
        path: linked.to_string_lossy().into_owned(),
        size_bytes: 10,
        mtime_unix_secs: None,
    })
    .expect("tree item constructs");
    let tree_report = run_remover(tree_item, &journal_dir);
    assert_eq!(tree_report.items[0].status, "deleted", "tree removed");
    assert!(!linked.exists(), "checked-out tree gone");
    assert!(
        ready.admin_dir.exists(),
        "admin registration remains for scoped cleanup"
    );

    let admin_item = ValidatedItem::from_git_worktree_admin_root(GitWorktreeAdminRootInput {
        id: "wt-admin".to_string(),
        path: ready.admin_dir.to_string_lossy().into_owned(),
        size_bytes: ready.admin_size_bytes,
    })
    .expect("admin item constructs");
    let admin_report = run_remover(admin_item, &journal_dir);
    assert_eq!(
        admin_report.items[0].status, "deleted",
        "admin registration removed"
    );
    assert!(!ready.admin_dir.exists(), "registration gone");
    assert!(canary.exists(), "main worktree untouched");

    let head = git(&repo, &["rev-parse", "refs/heads/feat"]);
    assert!(!head.is_empty(), "branch reference preserved: {head}");
}

#[test]
fn admin_constructor_rejects_unscoped_paths() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, _linked) = safe_merged_fixture(tmp.path());
    for unscoped in [
        repo.join(".git"),
        repo.join(".git").join("worktrees"),
        repo.clone(),
    ] {
        let err = ValidatedItem::from_git_worktree_admin_root(GitWorktreeAdminRootInput {
            id: "bad-admin".to_string(),
            path: unscoped.to_string_lossy().into_owned(),
            size_bytes: 0,
        });
        assert!(err.is_err(), "unscoped path must be rejected: {unscoped:?}");
    }
}

#[test]
fn tree_constructor_rejects_main_worktree_without_pointer_file() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, _linked) = safe_merged_fixture(tmp.path());
    let err = ValidatedItem::from_git_worktree_root(GitWorktreeRootInput {
        id: "main-wt".to_string(),
        path: repo.to_string_lossy().into_owned(),
        size_bytes: 10,
        mtime_unix_secs: None,
    });
    assert!(
        err.is_err(),
        "main worktree (.git directory) is not a linked checkout"
    );
}
