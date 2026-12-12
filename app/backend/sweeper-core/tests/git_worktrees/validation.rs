//! Root validation and unavailable-Git failure records.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use std::path::PathBuf;
use sweeper_core::git_worktrees::validate_worktree_root;
use sweeper_core::git_worktrees::GitInspectionConfig;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn worktree_root_validation_rejects_protected_and_missing_roots() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "scan-root");
    assert!(validate_worktree_root(root.to_str().unwrap()).allowed);
    assert!(
        !validate_worktree_root(r"C:\").allowed,
        "drive root rejected"
    );
    assert!(
        !validate_worktree_root(r"C:\Windows").allowed,
        "protected container rejected"
    );
    assert!(
        !validate_worktree_root(&root.join("missing").to_string_lossy()).allowed,
        "missing root rejected (no parent fallback)"
    );
    assert!(
        !validate_worktree_root(&root.join(".git").to_string_lossy()).allowed,
        "a .git directory itself is not a scan root"
    );
    // A root CONTAINING repositories (with .git descendants) is allowed:
    // validate_custom_path would reject it, worktree roots must not.
    let _repo = init_repo(&root, "repo");
    assert!(
        validate_worktree_root(root.to_str().unwrap()).allowed,
        "roots containing .git descendants must be allowed for read-only discovery"
    );
}

#[test]
fn git_unavailable_placeholder_size_is_marked_incomplete() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    // The checkout is nonempty (tracked.txt was committed), but with Git
    // unavailable nothing is measured: the zero placeholder must report
    // incomplete, never a finished measurement.
    let config = GitInspectionConfig {
        git_executable: PathBuf::from("definitely-not-a-real-git-binary-xyz"),
        ..GitInspectionConfig::default()
    };
    let records = discover_with_config(&[&root], &config);
    let rec = find_exact(&records, &repo);
    assert_eq!(rec.classification, WorktreeClassification::Uncertain);
    assert!(
        rec.reason_codes.iter().any(|c| c == "git_unavailable"),
        "git-unavailable evidence must be reported: {:?}",
        rec.reason_codes
    );
    assert_eq!(rec.size_bytes, 0);
    assert!(
        !rec.size_complete,
        "an unmeasured checkout must not claim a complete size"
    );
}
