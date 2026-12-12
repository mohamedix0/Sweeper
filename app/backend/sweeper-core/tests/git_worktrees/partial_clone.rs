//! Partial-clone integration cases for Git worktree discovery (#196),
//! split from `git_worktrees.rs` (same integration target). Shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::{runner::GitRunner, GitInspectionConfig};

#[test]
fn partial_clone_cherry_never_lazy_fetches_during_inspection() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin_root = fixture_root(tmp.path(), "origins");
    let origin = arrange_cherry_picked_origin(&origin_root);
    let root = fixture_root(tmp.path(), "roots");
    let canary = spaced_canary(tmp.path(), "fetch-canary.txt");
    let partial = clone_blob_filter_partial(&origin, &root, &canary);
    let runner = GitRunner::new(&GitInspectionConfig::default());
    let out = runner.run(
        &partial,
        &[&partial],
        &["cherry", "origin/main", "origin/feat"],
    );
    assert!(
        !canary.exists(),
        "inspection must never lazy-fetch promisor objects"
    );
    assert_ne!(
        out.status,
        Some(0),
        "missing-object cherry evidence must fail closed (Uncertain upstream)"
    );
}
