//! Merge classification: safe/likely/unmerged verdicts and default-branch independence.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::GitInspectionConfig;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn main_and_linked_worktrees_classify_safe_merged_when_branch_merged() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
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
    // Merge the feat branch into main from the main worktree: the linked
    // worktree's HEAD is now an ancestor of main and it is clean.
    git_with_test_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );

    let records = discover(&[&root]);
    let main = find_exact(&records, &repo);
    assert_eq!(main.classification, WorktreeClassification::Main);
    assert_eq!(main.branch.as_deref(), Some("main"));
    let linked_rec = find_exact(&records, &linked);
    assert_eq!(
        linked_rec.classification,
        WorktreeClassification::SafeMerged,
        "clean linked worktree whose HEAD is an ancestor of main must be SafeMerged: {:?}",
        linked_rec.reason_codes
    );
    assert_eq!(linked_rec.branch.as_deref(), Some("feat"));
    assert!(
        linked_rec
            .reason_codes
            .iter()
            .any(|c| c == "branch_merged_into_default"),
        "reason codes must explain SafeMerged: {:?}",
        linked_rec.reason_codes
    );
}

#[test]
fn unmerged_linked_worktree_is_never_safe() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-unmerged",
            branch: "feature-unmerged",
            commit: CommitSpec {
                name: "uniq.txt",
                content: "unique\n",
                message: "unmerged work",
            },
        },
    );

    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert_eq!(rec.classification, WorktreeClassification::Uncertain);
    assert!(
        rec.reason_codes.iter().any(|c| c == "unmerged_commits"),
        "unmerged evidence must be reported: {:?}",
        rec.reason_codes
    );
}

#[test]
fn squash_equivalent_linked_worktree_is_likely_merged_not_safe() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-squash",
            branch: "feat-squash",
            commit: CommitSpec {
                name: "sq.txt",
                content: "squashed\n",
                message: "squash me",
            },
        },
    );
    // Cherry-pick the same change onto main: patch-equivalent but NOT an
    // ancestor, so it can only be Likely Merged (sensitive, never Safe).
    // Amending the cherry-picked message keeps its SHA distinct from the
    // branch commit even when both land in the same second (identical
    // SHA would make the branch HEAD a genuine ancestor of main).
    git_with_test_identity(&repo, &["cherry-pick", "feat-squash"]);
    amend_last_commit(&repo, "squashed (cherry-picked)");

    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert_eq!(
        rec.classification,
        WorktreeClassification::LikelyMerged,
        "patch-equivalent commits must be LikelyMerged, got {:?} {:?}",
        rec.classification,
        rec.reason_codes
    );
    assert!(rec
        .reason_codes
        .iter()
        .any(|c| c == "patch_equivalent_commits"));
}

#[test]
fn default_branch_is_independent_of_main_worktree_checkout() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    // Feature tip F: one commit ahead of main, never merged into main.
    git(&repo, &["checkout", "-q", "-b", "feature"]);
    commit_file(
        &repo,
        &CommitSpec {
            name: "feat.txt",
            content: "feat\n",
            message: "feat tip",
        },
    );
    // Linked worktree at the same tip F on its own branch, while the
    // main worktree stays checked out on `feature`.
    let linked = root.join("linked-same-tip");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feature-copy",
            linked.to_str().unwrap(),
            "feature",
        ],
    );
    let records = discover(&[&root]);
    let linked_rec = find_exact(&records, &linked);
    assert_ne!(
        linked_rec.classification,
        WorktreeClassification::SafeMerged,
        "a tip merely equal to the main worktree's checkout is not merged into the default branch: {:?}",
        linked_rec.reason_codes
    );
    assert_eq!(linked_rec.classification, WorktreeClassification::Uncertain);
}

#[test]
fn truncated_cherry_output_is_uncertain_not_likely_merged() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = arrange_truncated_cherry_repo(&root);
    cherry_pick_range_with_fixed_date(&repo);
    let cherry_out = git(&root.join("linked-many"), &["cherry", "main", "feat-many"]);
    assert!(
        cherry_out.len() > 512,
        "complete cherry output ({} bytes) must exceed the capture cap so this test exercises truncation",
        cherry_out.len()
    );
    amend_last_commit(&repo, "many (cherry-picked)");
    // 512-byte capture cap: porcelain stays whole, but the 20-line
    // `git cherry` output (860 bytes) truncates past the cap.
    let config = GitInspectionConfig {
        max_output_bytes: 512,
        ..GitInspectionConfig::default()
    };
    let records = discover_with_config(&[&root], &config);
    let rec = find_exact(&records, &root.join("linked-many"));
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "truncated cherry evidence must never round up to LikelyMerged: {:?}",
        rec.reason_codes
    );
}

#[test]
fn origin_head_branch_with_plus_is_the_default_branch() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    // `release+1` is a legal Git branch name; rejecting it used to fall
    // back to the unrelated `main` and bless the tip as merged.
    let linked = arrange_origin_head_default(&root, "release+1");
    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "tip F is not merged into release+1 and must not fall back to main: {:?}",
        rec.reason_codes
    );
    assert!(
        rec.reason_codes.iter().any(|c| c == "unmerged_commits"),
        "evidence must be judged against release+1: {:?}",
        rec.reason_codes
    );
}

#[test]
fn origin_head_with_illegal_branch_name_stays_uncertain() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    commit_file(
        &repo,
        &CommitSpec {
            name: "f.txt",
            content: "f\n",
            message: "tip f",
        },
    );
    // A leading-dash component can exist as a full ref but is rejected
    // by the conservative validator; a known-but-unusable default must
    // stay Uncertain instead of falling back to the unrelated `main`.
    git(&repo, &["update-ref", "refs/remotes/origin/-dash", "main"]);
    git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/-dash",
        ],
    );
    let linked = root.join("linked-illegal");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat-illegal",
            linked.to_str().unwrap(),
            "main",
        ],
    );
    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "an unusable known default must never fall back to main: {:?}",
        rec.reason_codes
    );
}

#[test]
fn bare_head_naming_missing_branch_never_falls_back_to_main() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let src = init_repo(&root, "src");
    let bare = root.join("bare.git");
    git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            src.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    // Bare HEAD names `release`, which does not exist; local `main`
    // does exist and must not be substituted for it. Remove any
    // origin/HEAD symref so the bare-HEAD step is the one consulted.
    let mut delete_origin_head =
        git_command(&bare, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
    let _ = delete_origin_head.status();
    let mut delete_origin_ref =
        git_command(&bare, &["update-ref", "-d", "refs/remotes/origin/HEAD"]);
    let _ = delete_origin_ref.status();
    git(&bare, &["symbolic-ref", "HEAD", "refs/heads/release"]);
    let linked = root.join("linked-bare");
    git(
        &bare,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat-baredefault",
            linked.to_str().unwrap(),
            "main",
        ],
    );
    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "clean linked ancestral to unrelated main must stay Uncertain when bare HEAD names missing release: {:?}",
        rec.reason_codes
    );
}
