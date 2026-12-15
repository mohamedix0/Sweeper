//! Safe Merged worktree cleanup revalidation (#197): fresh Git state
//! must still classify Safe Merged, the scoped admin registration is
//! derived and verified, and removal runs only through the remover.

use std::path::{Path, PathBuf};

use super::support::*;
use sweeper_core::git_worktrees::{
    revalidate_safe_merged_worktree, revalidate_worktree_cleanup, GitInspectionConfig,
    WorktreeCleanupTarget, LIKELY_MERGED_KEY, SAFE_MERGED_KEY,
};
use sweeper_core::remover::{
    capture_file_identity, execute_clean, CleanOptions, GitWorktreeAdminRootInput,
    GitWorktreeRootInput, ValidatedItem,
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

/// A `--separate-git-dir` registration (`<gitmeta>/worktrees/<id>`)
/// can never pass the admin constructor's exact `.git` shape, so
/// revalidation must skip BEFORE deletion instead of deleting the
/// checkout and orphaning the registration afterwards.
#[test]
fn separate_git_dir_registration_skips_before_deletion() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo dir");
    let gitmeta = root.join("gitmeta");
    git(
        &repo,
        &[
            "init",
            "-q",
            "-b",
            "main",
            "--separate-git-dir",
            gitmeta.to_str().expect("utf8 gitmeta path"),
        ],
    );
    commit_file(
        &repo,
        &CommitSpec {
            name: "tracked.txt",
            content: "base\n",
            message: "base",
        },
    );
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
    let err =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect_err("separate-git-dir registration must not revalidate for deletion");
    assert_eq!(err, "worktree_changed");
    assert!(
        linked.join("feat.txt").exists(),
        "checkout untouched: skip happens before any deletion"
    );
}

/// An admin candidate bound to the verified registration's identity
/// must fail closed when a replacement registration dir now sits at
/// the same path: zero deletions inside the replacement.
/// (Identity binding is the mechanism built into the candidate
/// by the bridge from this same capture.)
#[test]
fn admin_identity_binding_rejects_replacement_registration() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = safe_merged_fixture(tmp.path());
    let ready =
        revalidate_safe_merged_worktree(&target(&repo, &linked), &GitInspectionConfig::default())
            .expect("revalidates");
    let item = ValidatedItem::from_git_worktree_admin_root(GitWorktreeAdminRootInput {
        id: "wt-admin".to_string(),
        path: ready.admin_dir.to_string_lossy().into_owned(),
        size_bytes: ready.admin_size_bytes,
    })
    .expect("admin item constructs")
    .with_identity_binding(capture_file_identity(&ready.admin_dir));
    std::fs::remove_dir_all(&ready.admin_dir).expect("remove original registration");
    std::fs::create_dir_all(&ready.admin_dir).expect("replacement registration");
    std::fs::write(ready.admin_dir.join("replacement.txt"), "keep\n").expect("replacement file");
    let report = run_remover(item, &tmp.path().join("journal"));
    assert_ne!(
        report.items[0].status, "deleted",
        "replacement registration must not be deleted"
    );
    assert!(
        ready.admin_dir.join("replacement.txt").exists(),
        "replacement registration untouched"
    );
}

/// Build a repo whose `feat` linked worktree is patch-equivalent to
/// main (likely merged, #198). Returns (repo, linked).
fn likely_merged_fixture(tmp: &Path) -> (PathBuf, PathBuf) {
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
    git_with_test_identity(&repo, &["cherry-pick", "feat"]);
    amend_last_commit(&repo, "feat work (picked)");
    (repo, linked)
}

#[test]
fn likely_merged_revalidates_only_under_its_own_key() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = likely_merged_fixture(tmp.path());
    let target = target(&repo, &linked);
    let ready =
        revalidate_worktree_cleanup(&target, LIKELY_MERGED_KEY, &GitInspectionConfig::default())
            .expect("likely merged revalidates under the likely key");
    assert!(ready.admin_dir.exists(), "registration derived");
    let err =
        revalidate_worktree_cleanup(&target, SAFE_MERGED_KEY, &GitInspectionConfig::default())
            .expect_err("likely merged must not revalidate as safe merged");
    assert_eq!(err, "worktree_changed");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
}

#[test]
fn likely_merged_dirty_drift_skips_as_dirty() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = likely_merged_fixture(tmp.path());
    std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty the worktree");
    let err = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        LIKELY_MERGED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("dirty likely-merged worktree must not revalidate");
    assert_eq!(err, "worktree_dirty");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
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
