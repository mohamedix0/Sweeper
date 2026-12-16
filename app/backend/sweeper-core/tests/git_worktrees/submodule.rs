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
    // The root segment itself contains `sub`: substring matching
    // would hit every record (inner-src first); exact-path lookup
    // must still select only the real submodule checkout.
    let root = fixture_root(tmp.path(), "sub-tests");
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
    // The nested record's worktree path is the submodule CHECKOUT
    // (`outer/sub`), not its gitdir under `.git/modules/`, matched
    // exactly — not the `sub-tests` root's inner-src record. Its
    // size is the checkout content (tracked.txt) with the `.git`
    // pointer excluded, never the gitdir's objects/config. The
    // expected length is read from the actual checked-out file:
    // host Git attributes (`* text eol=crlf`) make the checkout
    // bytes differ from the committed LF form, and discovery must
    // report what is on disk either way.
    let sub = find_exact(&records, &outer.join("sub"));
    assert_eq!(
        sub.classification,
        WorktreeClassification::SubmoduleNested,
        "a worktree whose gitdir lives under .git/modules must not be an ordinary linked worktree"
    );
    let actual_tracked_bytes = std::fs::metadata(outer.join("sub").join("tracked.txt"))
        .expect("checked-out tracked.txt")
        .len();
    assert_eq!(
        sub.size_bytes, actual_tracked_bytes,
        "checkout content only (.git excluded), sized as checked out on disk"
    );
    assert!(sub.size_complete, "checkout measurement must be complete");
    assert_eq!(
        find_exact(&records, &outer).classification,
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
        find_exact(&records, &linked).classification,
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
        find_exact(&records, &linked).classification,
        WorktreeClassification::Dirty,
        "dirty submodule must still be detected under neutralized drivers"
    );
}

#[test]
fn find_exact_returns_exact_sub_worktree_not_sub_tests_substring_match() {
    use sweeper_core::git_worktrees::WorktreeRecord;
    fn record(worktree_path: &str, branch: &str) -> WorktreeRecord {
        WorktreeRecord {
            repository_path: "repo".to_string(),
            worktree_path: worktree_path.to_string(),
            branch: Some(branch.to_string()),
            head_oid: None,
            classification: WorktreeClassification::SubmoduleNested,
            reason_codes: Vec::new(),
            size_bytes: 0,
            prunable_residue_bytes: 0,
            size_complete: true,
            prunable_residue_complete: true,
        }
    }
    // A temp path containing a `sub-tests` directory plus a real
    // `sub` worktree: substring lookup for `sub` would hit the
    // inner-src record first; exact lookup returns only `sub`.
    let records = vec![
        record(r"D:\sandbox\sub-tests\inner-src", "inner"),
        record(r"D:\sandbox\sub-tests\outer\sub", "real-sub"),
    ];
    let found = find_exact(
        &records,
        std::path::Path::new(r"D:\sandbox\sub-tests\outer\sub"),
    );
    assert_eq!(found.branch.as_deref(), Some("real-sub"));
}
