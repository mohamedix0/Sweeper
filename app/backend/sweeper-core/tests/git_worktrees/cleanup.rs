//! Safe Merged worktree cleanup revalidation (#197, #214): fresh Git
//! state must still carry exactly the scan-time key (attached Safe
//! Merged fixtures carry no upstream, hence the
//! `upstream_unverified` sensitive key), the scoped admin
//! registration is derived and verified, and removal runs only
//! through the remover.

use std::path::{Path, PathBuf};

use super::support::*;
use sweeper_core::git_worktrees::{
    revalidate_safe_merged_worktree, revalidate_worktree_cleanup, GitInspectionConfig,
    WorktreeCleanupTarget, LIKELY_MERGED_KEY, SAFE_MERGED_DETACHED_KEY, SAFE_MERGED_KEY,
    SAFE_MERGED_RECENTLY_ACTIVE_KEY, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
};
use sweeper_core::remover::{
    capture_file_identity, execute_clean, CleanOptions, GitWorktreeAdminRootInput,
    GitWorktreeRootInput, ValidatedItem,
};

/// How a `feat` linked worktree reaches its merge state.
#[derive(Clone, Copy)]
enum MergeMode {
    /// Direct merge into main: Safe Merged evidence.
    Direct,
    /// Cherry-picked onto main: patch-equivalent (likely merged).
    PatchEquivalent,
}

/// Build a repo whose clean `feat` linked worktree is merged into
/// `main` under `mode`. Returns (repo, linked). No upstream is
/// configured, so direct fixtures revalidate under the
/// `upstream_unverified` sensitive key (#214).
fn merged_fixture(tmp: &Path, mode: MergeMode) -> (PathBuf, PathBuf) {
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
    match mode {
        MergeMode::Direct => git_with_test_identity(
            &repo,
            &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
        ),
        MergeMode::PatchEquivalent => {
            git_with_test_identity(&repo, &["cherry-pick", "feat"]);
            amend_last_commit(&repo, "feat work (picked)");
        }
    }
    (repo, linked)
}

fn target(repo: &Path, linked: &Path) -> WorktreeCleanupTarget {
    WorktreeCleanupTarget {
        repository_path: repo.to_string_lossy().into_owned(),
        worktree_path: linked.to_string_lossy().into_owned(),
        branch: Some("feat".to_string()),
        head_oid: Some(git(linked, &["rev-parse", "HEAD"])),
    }
}

/// Advance the linked `feat` HEAD by one commit, then merge it into
/// `main` so the fresh record keeps the exact upstream-unverified
/// sensitive key while its HEAD oid differs from scan time (#216).
fn advance_feat_head_preserving_key(repo: &Path, linked: &Path) {
    commit_file(
        linked,
        &CommitSpec {
            name: "extra.txt",
            content: "extra\n",
            message: "extra work",
        },
    );
    git_with_test_identity(
        repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge extra"],
    );
}

#[test]
fn revalidate_ready_derives_scoped_admin_dir() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    // No upstream is configured in this fixture: the exact key is
    // the #214 upstream-unverified sensitive key.
    let ready = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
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
    assert_dirty_drift_skips(MergeMode::Direct, SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY);
}

/// Shared dirty-drift assertion for direct and patch-equivalent
/// fixtures under their own exact keys.
fn assert_dirty_drift_skips(mode: MergeMode, expected_key: &str) {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), mode);
    let err = dirty_revalidation_error(&repo, &linked, expected_key);
    assert_eq!(err, "worktree_dirty");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
}

#[test]
fn revalidate_locked_after_scan_skips() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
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
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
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
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let ready = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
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
    let (repo, _linked) = merged_fixture(tmp.path(), MergeMode::Direct);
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
    let err = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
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
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let ready = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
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

/// Dirty one fixture worktree and return its revalidation error
/// under `expected_key` (shared by the direct and likely drift tests).
fn dirty_revalidation_error(repo: &Path, linked: &Path, expected_key: &str) -> &'static str {
    std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty the worktree");
    revalidate_worktree_cleanup(
        &target(repo, linked),
        expected_key,
        &GitInspectionConfig::default(),
    )
    .expect_err("dirty worktree must not revalidate")
}

#[test]
fn likely_merged_revalidates_only_under_its_own_key() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::PatchEquivalent);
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
    assert_dirty_drift_skips(MergeMode::PatchEquivalent, LIKELY_MERGED_KEY);
}

/// Pushed<->unpushed drift (#214): an approval taken while pushed
/// (fresh-fixture recently-active key, #215) must skip once the
/// upstream tracking ref no longer contains HEAD — stale approvals
/// never execute.
#[test]
fn pushed_to_unpushed_drift_skips_stale_approval() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let feat_tip = git(&repo, &["rev-parse", "feat"]);
    git(&repo, &["config", "branch.feat.remote", "origin"]);
    git(&repo, &["config", "branch.feat.merge", "refs/heads/feat"]);
    git(
        &repo,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git(
        &repo,
        &["update-ref", "refs/remotes/origin/feat", &feat_tip],
    );
    let ready = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_RECENTLY_ACTIVE_KEY,
        &GitInspectionConfig::default(),
    )
    .expect("pushed merged worktree revalidates under the recently-active key");
    assert!(ready.admin_dir.exists(), "registration derived");
    // Upstream tracking ref falls behind HEAD: now unpushed.
    let base_tip = git(&repo, &["rev-parse", "feat^"]);
    git(
        &repo,
        &["update-ref", "refs/remotes/origin/feat", &base_tip],
    );
    let err = revalidate_worktree_cleanup(
        &target(&repo, &linked),
        SAFE_MERGED_RECENTLY_ACTIVE_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("pushed->unpushed drift must not revalidate");
    assert_eq!(err, "worktree_changed");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
}

#[test]
fn tree_constructor_rejects_main_worktree_without_pointer_file() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, _linked) = merged_fixture(tmp.path(), MergeMode::Direct);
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

/// #216: HEAD advances after scan (classification key preserved by
/// merging the new tip into main) — both revalidation passes skip
/// `head_changed` with zero deletions in tree and admin metadata.
#[test]
fn head_advance_after_scan_skips_head_changed_both_passes() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let scan_target = target(&repo, &linked);
    let ready = revalidate_worktree_cleanup(
        &scan_target,
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect("unchanged HEAD revalidates at candidate build");
    advance_feat_head_preserving_key(&repo, &linked);
    let err = revalidate_worktree_cleanup(
        &scan_target,
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("advanced HEAD must not revalidate at the deletion boundary");
    assert_eq!(err, "head_changed");
    assert!(linked.join("feat.txt").exists(), "tree untouched");
    assert!(ready.admin_dir.exists(), "admin registration untouched");
}

/// Shared #216 precedence arrange: scan target captured, HEAD
/// advanced (key preserved), then `mutation` applied; returns the
/// revalidation error so each precedence test asserts one code.
fn head_drift_error_after(mutation: &str) -> &'static str {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let scan_target = target(&repo, &linked);
    advance_feat_head_preserving_key(&repo, &linked);
    match mutation {
        "dirty" => std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty it"),
        "locked" => {
            git(
                &repo,
                &["worktree", "lock", linked.to_str().expect("utf8 linked")],
            );
        }
        other => panic!("unknown mutation {other}"),
    }
    let err = revalidate_worktree_cleanup(
        &scan_target,
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("drifted worktree must not revalidate");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
    err
}

#[test]
fn head_advance_then_dirty_keeps_dirty_precedence() {
    if allow_git() {
        assert_eq!(head_drift_error_after("dirty"), "worktree_dirty");
    }
}

#[test]
fn head_advance_then_locked_keeps_locked_precedence() {
    if allow_git() {
        assert_eq!(head_drift_error_after("locked"), "worktree_locked");
    }
}

/// #216 detached path: a detached Safe Merged worktree binds its
/// HEAD oid exactly like an attached one (`branch` stays `None`).
#[test]
fn detached_head_advance_skips_head_changed() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, _feat_linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let root = fixture_root(tmp.path(), "roots");
    let detached = root.join("linked-detached");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            detached.to_str().expect("utf8 detached"),
            "feat",
        ],
    );
    let scan_target = WorktreeCleanupTarget {
        repository_path: repo.to_string_lossy().into_owned(),
        worktree_path: detached.to_string_lossy().into_owned(),
        branch: None,
        head_oid: Some(git(&detached, &["rev-parse", "HEAD"])),
    };
    revalidate_worktree_cleanup(
        &scan_target,
        SAFE_MERGED_DETACHED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect("unchanged detached HEAD revalidates");
    commit_file(
        &detached,
        &CommitSpec {
            name: "extra.txt",
            content: "extra\n",
            message: "detached extra",
        },
    );
    let new_tip = git(&detached, &["rev-parse", "HEAD"]);
    git_with_test_identity(
        &repo,
        &[
            "merge",
            "-q",
            "--no-ff",
            &new_tip,
            "-m",
            "merge detached extra",
        ],
    );
    let err = revalidate_worktree_cleanup(
        &scan_target,
        SAFE_MERGED_DETACHED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("advanced detached HEAD must not revalidate");
    assert_eq!(err, "head_changed");
    assert!(detached.join("feat.txt").exists(), "tree untouched");
}

/// #216 legacy rule: a sensitive approval persisted before the
/// binding existed (no stored oid) fails closed — rescan rebinds.
#[test]
fn legacy_sensitive_without_head_oid_skips_head_changed() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let (repo, linked) = merged_fixture(tmp.path(), MergeMode::Direct);
    let mut legacy = target(&repo, &linked);
    legacy.head_oid = None;
    let err = revalidate_worktree_cleanup(
        &legacy,
        SAFE_MERGED_UPSTREAM_UNVERIFIED_KEY,
        &GitInspectionConfig::default(),
    )
    .expect_err("legacy sensitive item without an oid binding must not revalidate");
    assert_eq!(err, "head_changed");
    assert!(linked.join("feat.txt").exists(), "nothing removed");
}
