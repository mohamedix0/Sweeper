//! Per-entry states: dirty, locked, prunable, bare, and broken classifications.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn dirty_locked_and_prunable_classifications() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    arrange_dirty_locked_prunable(&root);

    let records = discover(&[&root]);
    assert_eq!(
        find(&records, "linked-dirty").classification,
        WorktreeClassification::Dirty
    );
    assert_eq!(
        find(&records, "linked-locked").classification,
        WorktreeClassification::Locked
    );
    let gone = find(&records, "linked-gone");
    assert_eq!(gone.classification, WorktreeClassification::Prunable);
    assert_eq!(gone.size_bytes, 0, "prunable checkout no longer exists");
    assert!(
        gone.prunable_residue_bytes > 0,
        "stale admin residue under .git/worktrees must be reported separately, got {}",
        gone.prunable_residue_bytes
    );
}

#[test]
fn bare_repository_and_broken_gitdir_classify() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    git(&root, &["init", "-q", "--bare", "bare.git"]);

    // Broken: a .git file whose gitdir target does not exist.
    let broken = root.join("broken-one");
    std::fs::create_dir_all(&broken).expect("broken dir");
    write_file(
        &broken.join(".git"),
        &format!("gitdir: {}\n", root.join("missing-gitdir").display()),
    );

    let records = discover(&[&root]);
    let bare = find(&records, "bare.git");
    assert_eq!(bare.classification, WorktreeClassification::Bare);
    assert_eq!(
        bare.size_bytes, 0,
        "bare object store is never reclaimable size"
    );
    assert_eq!(
        find(&records, "broken-one").classification,
        WorktreeClassification::Broken
    );
}

#[test]
fn lock_reason_with_newline_classifies_locked_not_prunable() {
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
            dir_name: "linked-locknl",
            branch: "f-locknl",
            commit: CommitSpec {
                name: "x.txt",
                content: "x\n",
                message: "x",
            },
        },
    );
    git(
        &repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "maintenance\nprunable injected",
            linked.to_str().unwrap(),
        ],
    );
    let records = discover(&[&root]);
    assert_eq!(
        find(&records, "linked-locknl").classification,
        WorktreeClassification::Locked
    );
}

#[test]
fn oversized_dotgit_file_classifies_broken_promptly() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(root.join("huge")).expect("mkdir");
    let dot_git = root.join("huge").join(".git");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&dot_git)
        .expect("create .git file");
    file.set_len(3 * 1024 * 1024 * 1024).expect("sparse grow");
    drop(file);

    let started = std::time::Instant::now();
    let records = discover(&[&root]);
    assert_eq!(
        find(&records, "huge").classification,
        WorktreeClassification::Broken
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "oversized .git must not be read whole: {:?}",
        started.elapsed()
    );
}
