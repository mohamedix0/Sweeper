//! Hostile-configuration safety: repository-controlled config and drivers must never execute during discovery.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use std::path::{Path, PathBuf};
use sweeper_core::git_worktrees::WorktreeClassification;

/// Clear inherited Git config-injection variables from one child
/// (positive control only); deliberate overrides set afterwards
/// (e.g. `GIT_CONFIG_GLOBAL`) are retained.
fn clear_config_injection(cmd: &mut std::process::Command) {
    for var in ["GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"] {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy();
        if key.starts_with("GIT_CONFIG_KEY_") || key.starts_with("GIT_CONFIG_VALUE_") {
            cmd.env_remove(key.as_ref());
        }
    }
}

/// Hostile host global config arranged under one test tempdir: a
/// failing `pre-commit` hook plus signing demands that fixture
/// identity commands must never inherit.
struct HostileHostConfig {
    host_config: PathBuf,
    hooks_value: String,
}

fn arrange_hostile_host_config(tmp: &Path) -> HostileHostConfig {
    // A host `core.hooksPath` whose pre-commit always fails must
    // never reach fixture commits: the shared wrapper isolates
    // system/global config from every fixture command.
    let hooks = fixture_root(tmp, "host-hooks");
    write_file(&hooks.join("pre-commit"), "#!/bin/sh\nexit 1\n");
    // CR 4898181339: executable hook bit (unix) so a leaked global
    // config would actually reject commits on Linux too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(hooks.join("pre-commit"), PermissionsExt::from_mode(0o755))
            .expect("make pre-commit executable");
    }
    let hooks_value = hooks.to_string_lossy().replace('\\', "/");
    // Host global config demanding signatures from a bogus signer:
    // fixture identity commands must disable signing (-c overrides
    // the global file) or commit_file fails before discovery runs.
    let host_config = tmp.join("host-gitconfig");
    write_file(
        &host_config,
        &format!(
            "[commit]\n\tgpgsign = true\n[user]\n\tsigningkey = bogus-nonexistent-key-for-test\n[gpg]\n\tprogram = definitely-not-a-real-gpg-program-xyz\n[tag]\n\tgpgsign = true\n[core]\n\thooksPath = {hooks_value}\n"
        ),
    );
    HostileHostConfig {
        host_config,
        hooks_value,
    }
}

/// Positive control (CR 4898181339): an unwrapped git child with
/// the host config set on the child itself sees `core.hooksPath`.
/// Inherited config injection must not override the deliberate
/// global file: the control child clears `GIT_CONFIG_COUNT` /
/// `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` / `GIT_CONFIG_PARAMETERS`.
fn assert_unwrapped_control_sees_host_hooks_path(root: &Path, arranged: &HostileHostConfig) {
    std::env::set_var("GIT_CONFIG_COUNT", "1");
    std::env::set_var("GIT_CONFIG_KEY_0", "core.hooksPath");
    std::env::set_var("GIT_CONFIG_VALUE_0", "/neutral/other-hooks");
    std::env::set_var("GIT_CONFIG_PARAMETERS", "'core.hooksPath=x'");
    let mut unwrapped_cmd = std::process::Command::new("git");
    clear_config_injection(&mut unwrapped_cmd);
    let unwrapped = unwrapped_cmd
        .env("GIT_CONFIG_GLOBAL", &arranged.host_config)
        .current_dir(root)
        .args(["config", "--get", "core.hooksPath"])
        .output()
        .expect("spawn unwrapped git config");
    for var in ["GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"] {
        std::env::remove_var(var);
    }
    for var in ["GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0"] {
        std::env::remove_var(var);
    }
    assert!(
        unwrapped.status.success(),
        "positive control: unwrapped git must read host hooksPath: {}",
        String::from_utf8_lossy(&unwrapped.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&unwrapped.stdout).trim(),
        arranged.hooks_value,
        "positive control: unwrapped git must see host core.hooksPath"
    );
}

/// The wrapped fixture child (inheriting the hostile process env,
/// overridden by `git_command`'s isolation) must not see the host
/// `core.hooksPath`. If the isolation in `git_command` is removed,
/// the wrapped child sees the inherited hooksPath and this fails.
/// Leaves `GIT_CONFIG_GLOBAL` set on the process: the caller clears
/// it after the fixture commits run under it.
fn assert_wrapped_control_is_isolated(root: &Path, arranged: &HostileHostConfig) {
    std::env::set_var("GIT_CONFIG_GLOBAL", &arranged.host_config);
    let wrapped = git_command(root, &["config", "--get", "core.hooksPath"])
        .output()
        .expect("spawn wrapped git config");
    assert!(
        !wrapped.status.success()
            && String::from_utf8_lossy(&wrapped.stdout).trim().is_empty(),
        "wrapped fixture git must not see host core.hooksPath (config isolation): status={} stdout={:?}",
        wrapped.status,
        String::from_utf8_lossy(&wrapped.stdout)
    );
}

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
    let arranged = arrange_hostile_host_config(tmp.path());
    assert_unwrapped_control_sees_host_hooks_path(&root, &arranged);
    assert_wrapped_control_is_isolated(&root, &arranged);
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
fn fixture_commands_succeed_when_legacy_empty_config_path_is_a_directory() {
    // CR 4898181342 / 4898495458: fixture commands use a private
    // empty config file, so a directory at a legacy-shaped path must
    // not break them. The stand-in lives at a unique test-owned
    // location under this test's tempdir — never a fixed shared temp
    // path, which concurrent processes could delete or clobber.
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let owned = tmp.path().join("sweeper-fixture-empty-gitconfig");
    std::fs::create_dir_all(&owned).expect("test-owned legacy-shaped dir");
    write_file(&owned.join("sentinel.txt"), "do-not-delete");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "legacy-dir-repo");
    assert!(repo.join(".git").exists(), "fixture repository must exist");
    assert!(
        owned.is_dir(),
        "test-owned legacy-shaped path must remain untouched"
    );
    assert_eq!(
        std::fs::read_to_string(owned.join("sentinel.txt")).expect("sentinel"),
        "do-not-delete",
        "test-owned path contents must remain untouched"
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
