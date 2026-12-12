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
    // Positive control: the edit stays UNSTAGED (no `git add` — a
    // staged edit would be reported dirty from the index alone and
    // could pass without discovery ever exercising its clean-filter
    // path). Outside discovery, a plain `git status`/`git diff` on
    // the unstaged edit DOES run the clean driver and must leave the
    // marker at this spaced path, proving the absence assertion
    // below can detect invocation; the empty cached diff proves the
    // edit is still unstaged when discovery runs.
    let control_status = git(&linked, &["status", "--porcelain", "--", "tracked.txt"]);
    assert!(
        control_status.contains("tracked.txt"),
        "control status must report the unstaged edit: {control_status:?}"
    );
    assert!(
        git(&linked, &["diff", "--cached", "--", "tracked.txt"]).is_empty(),
        "control edit must remain unstaged (empty cached diff) before discovery"
    );
    assert!(
        !git(&linked, &["diff", "--", "tracked.txt"]).is_empty(),
        "control unstaged diff must show the edit before discovery"
    );
    assert!(
        canary.exists(),
        "control: plain status/diff must write the tee canary marker when git invokes the driver"
    );
    std::fs::remove_file(&canary).expect("remove control marker");

    let records = discover(&[&root]);
    assert!(
        !canary.exists(),
        "inspection must neutralize repository-defined filter drivers"
    );
    assert_eq!(
        find_exact(&records, &linked).classification,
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
fn fixture_commits_ignore_host_gpgsign_and_hooks_configuration() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    // Host global config demanding signatures from a bogus signer:
    // fixture identity commands must disable signing (-c overrides
    // the global file) or commit_file fails before discovery runs.
    // A host `core.hooksPath` whose pre-commit always fails must
    // likewise never reach fixture commits: the shared wrapper
    // isolates system/global config from every fixture command.
    let hooks = fixture_root(tmp.path(), "host-hooks");
    write_file(&hooks.join("pre-commit"), "#!/bin/sh\nexit 1\n");
    let hooks_value = hooks.to_string_lossy().replace('\\', "/");
    let host_config = tmp.path().join("host-gitconfig");
    write_file(
        &host_config,
        &format!(
            "[commit]\n\tgpgsign = true\n[user]\n\tsigningkey = bogus-nonexistent-key-for-test\n[gpg]\n\tprogram = definitely-not-a-real-gpg-program-xyz\n[tag]\n\tgpgsign = true\n[core]\n\thooksPath = {hooks_value}\n"
        ),
    );
    std::env::set_var("GIT_CONFIG_GLOBAL", &host_config);
    let fixture = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        init_repo(&root, "signed-host-repo")
    }));
    std::env::remove_var("GIT_CONFIG_GLOBAL");
    let repo = fixture.expect("fixture commits must succeed despite hostile host config");
    assert!(repo.join(".git").exists(), "fixture repository must exist");
    assert!(
        !git(&repo, &["rev-parse", "HEAD"]).is_empty(),
        "fixture commit must have landed unsigned"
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
        find_exact(&records, &linked).classification,
        WorktreeClassification::Uncertain,
        "refused status evidence must classify Uncertain"
    );
}
