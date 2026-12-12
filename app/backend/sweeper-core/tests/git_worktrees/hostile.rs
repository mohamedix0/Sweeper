//! Hostile-configuration safety: repository-controlled config and drivers must never execute during discovery.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn hostile_repo_config_does_not_execute_fsmonitor_or_pager() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    let canary = spaced_canary(tmp.path(), "canary.txt");
    // A hostile fsmonitor: if `git status` ever spawns it, the canary appears.
    let fsmonitor = canonical_stripped(tmp.path()).join("evil-fsmonitor.cmd");
    write_file(
        &fsmonitor,
        &format!("@echo ran > \"{}\"\n", canary.display()),
    );
    git(
        &repo,
        &["config", "core.fsmonitor", fsmonitor.to_str().unwrap()],
    );
    git(&repo, &["config", "core.pager", "cmd /c echo PWNED"]);
    // Hostile hook that must stay inert during read-only inspection.
    let hook = repo.join(".git").join("hooks").join("post-checkout");
    write_file(&hook, &format!("@echo ran > \"{}\"\n", canary.display()));

    let _records = discover(&[&root]);
    assert!(
        !canary.exists(),
        "read-only inspection must never execute repository-controlled fsmonitor/pager/hooks"
    );
}

#[test]
fn filter_clean_driver_canary_never_executes_during_discovery() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    commit_file(
        &repo,
        &CommitSpec {
            name: ".gitattributes",
            content: "*.txt filter=evil\n",
            message: "attributes",
        },
    );
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-filter",
            branch: "f-filter",
            commit: CommitSpec {
                name: "x.txt",
                content: "x\n",
                message: "x",
            },
        },
    );
    // A `tee` identity clean/smudge driver: passes content through
    // unchanged but leaves a canary file whenever git invokes it. A
    // same-size edit forces status to hash the file through the driver.
    let canary = spaced_canary(tmp.path(), "filter-canary.txt");
    let tee_cmd = tee_canary_command(&canary);
    git(&repo, &["config", "filter.evil.clean", &tee_cmd]);
    git(&repo, &["config", "filter.evil.smudge", &tee_cmd]);
    write_file(&linked.join("tracked.txt"), "xxxx\n");
    // Positive control: outside discovery, a plain `git add` DOES run
    // the clean driver — at this spaced path it must leave the marker,
    // proving the absence assertion below can detect invocation.
    git(&linked, &["add", "tracked.txt"]);
    assert!(
        canary.exists(),
        "control: tee canary must write its spaced marker path when git invokes the driver"
    );
    std::fs::remove_file(&canary).expect("remove control marker");

    let records = discover(&[&root]);
    assert!(
        !canary.exists(),
        "inspection must neutralize repository-defined filter drivers"
    );
    assert_eq!(
        find(&records, "linked-filter").classification,
        WorktreeClassification::Dirty,
        "same-size edit must still classify through neutralized status"
    );
}

#[test]
fn fixture_git_commands_ignore_inherited_git_dir() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let decoy = init_repo(&root, "decoy");
    let decoy_head = git(&decoy, &["rev-parse", "HEAD"]);
    std::env::set_var("GIT_DIR", decoy.join(".git"));
    let fixture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        init_repo(&root, "fixture-repo")
    }));
    std::env::remove_var("GIT_DIR");
    let repo = fixture.expect("fixture setup must succeed despite inherited GIT_DIR");
    assert!(
        repo.join(".git").exists(),
        "fixture init must create the fixture repository, not target GIT_DIR"
    );
    assert_eq!(
        git(&decoy, &["rev-parse", "HEAD"]),
        decoy_head,
        "inherited GIT_DIR must never be written by fixture commands"
    );
}

#[test]
fn invalid_filter_driver_name_never_executes_and_classifies_uncertain() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    commit_file(
        &repo,
        &CommitSpec {
            name: ".gitattributes",
            content: "*.txt filter=bad..name\n",
            message: "attributes",
        },
    );
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-badfilter",
            branch: "f-badfilter",
            commit: CommitSpec {
                name: "x.txt",
                content: "x\n",
                message: "x",
            },
        },
    );
    // Same `tee` canary shape as the valid-name filter test: identity
    // pass-through that leaves a marker whenever Git invokes it. The
    // driver name fails validation, so enumeration cannot be proven
    // complete and status must be refused outright (fail closed).
    let canary = spaced_canary(tmp.path(), "bad-filter-canary.txt");
    let tee_cmd = tee_canary_command(&canary);
    git(&repo, &["config", "filter.bad..name.clean", &tee_cmd]);
    git(&repo, &["config", "filter.bad..name.smudge", &tee_cmd]);
    write_file(&linked.join("tracked.txt"), "xxxx\n");

    let records = discover(&[&root]);
    assert!(
        !canary.exists(),
        "an invalid filter driver name must refuse status, never execute the driver"
    );
    assert_eq!(
        find(&records, "linked-badfilter").classification,
        WorktreeClassification::Uncertain,
        "refused status evidence must classify Uncertain"
    );
}
