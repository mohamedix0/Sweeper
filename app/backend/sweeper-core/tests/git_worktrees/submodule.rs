//! Submodule-focused integration cases for Git worktree discovery
//! (#196), split from `git_worktrees.rs` (same integration target).
//! Shared fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn submodule_nested_worktree_classifies_separately() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let inner = init_repo(&root, "inner-src");
    let outer = init_repo(&root, "outer");
    git(
        &outer,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            inner.to_str().unwrap(),
            "sub",
        ],
    );
    git_with_test_identity(&outer, &["commit", "-q", "-m", "add submodule"]);

    let records = discover(&[&root]);
    let sub = find(&records, "sub");
    assert_eq!(
        sub.classification,
        WorktreeClassification::SubmoduleNested,
        "a worktree whose gitdir lives under .git/modules must not be an ordinary linked worktree"
    );
    assert_eq!(
        find(&records, "outer").classification,
        WorktreeClassification::Main
    );
}

#[test]
fn submodule_ignore_all_config_never_hides_dirty_submodule() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let linked = arrange_merged_linked_with_submodule(&root, false);
    git(&linked, &["config", "submodule.sub.ignore", "all"]);
    write_file(&linked.join("sub").join("tracked.txt"), "changed\n");

    let records = discover(&[&root]);
    assert_eq!(
        find(&records, "linked-merged").classification,
        WorktreeClassification::Dirty,
        "ignore=all must not hide a modified submodule from status"
    );
}

#[test]
fn submodule_local_filter_driver_never_executes_during_discovery() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let linked = arrange_merged_linked_with_submodule(&root, true);
    let canary = spaced_canary(tmp.path(), "nested-filter-canary.txt");
    let tee_cmd = tee_canary_command(&canary);
    git(
        &linked.join("sub"),
        &["config", "filter.nested.clean", &tee_cmd],
    );
    write_file(&linked.join("sub").join("tracked.txt"), "xxxx\n");

    let records = discover(&[&root]);
    assert!(
        !canary.exists(),
        "submodule-local filter drivers must be neutralized before recursive status"
    );
    assert_eq!(
        find(&records, "linked-merged").classification,
        WorktreeClassification::Dirty,
        "dirty submodule must still be detected under neutralized drivers"
    );
}
