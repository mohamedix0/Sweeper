//! Integration tests for read-only Git worktree discovery (#196).
//!
//! Every repository here is a REAL temporary Git repository built in a
//! sandbox temp dir; test setup may invoke git freely, but the product
//! discovery code under test is read-only and must never delete, fetch,
//! or execute repository-controlled configuration.

#![allow(clippy::disallowed_methods)] // Test-only fixture setup (arranging a prunable worktree deletes its checkout); production removal stays enforced in core::remover.

use std::path::{Path, PathBuf};
use std::process::Command;

use sweeper_core::git_worktrees::{
    discover_worktrees_in_roots, validate_worktree_root, GitInspectionConfig,
    WorktreeClassification,
};

fn allow_git() -> bool {
    // Skip (not fail) when git is unavailable, mirroring other git-dependent
    // test harnesses: discovery itself is exercised everywhere git exists.
    Command::new("git")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn git(dir: &Path, args: &[&str]) -> String {
    // Pin autocrlf off in SETUP so checkouts match the hardened runner's
    // neutral config (the machine-global autocrlf=true would otherwise
    // make every checkout look dirty to a config-free status).
    let mut full: Vec<&str> = vec!["-c", "core.autocrlf=false"];
    full.extend_from_slice(args);
    let out = Command::new("git")
        .args(&full)
        .current_dir(dir)
        .output()
        .expect("spawn git in test setup");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdirs");
    }
    std::fs::write(path, content).expect("write file");
}

fn commit_file(dir: &Path, name: &str, content: &str, message: &str) {
    write_file(&dir.join(name), content);
    git(dir, &["add", "."]);
    git(
        dir,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

/// Create a repo with one commit on `main` under `root/<name>`.
fn init_repo(root: &Path, name: &str) -> PathBuf {
    let repo = root.join(name);
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    git(&repo, &["init", "-q", "-b", "main", "."]);
    commit_file(&repo, "tracked.txt", "base\n", "base");
    repo
}

fn discover(roots: &[&Path]) -> Vec<sweeper_core::git_worktrees::WorktreeRecord> {
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    discover_worktrees_in_roots(&root_strs, &GitInspectionConfig::default()).worktrees
}

fn find<'a>(
    records: &'a [sweeper_core::git_worktrees::WorktreeRecord],
    path_fragment: &str,
) -> &'a sweeper_core::git_worktrees::WorktreeRecord {
    records
        .iter()
        .find(|r| {
            r.worktree_path
                .to_ascii_lowercase()
                .contains(&path_fragment.to_ascii_lowercase())
        })
        .unwrap_or_else(|| {
            panic!(
                "no record for {path_fragment:?}; got {:?}",
                records
                    .iter()
                    .map(|r| (&r.worktree_path, &r.classification))
                    .collect::<Vec<_>>()
            )
        })
}

#[test]
fn main_and_linked_worktrees_classify_safe_merged_when_branch_merged() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let linked = root.join("linked-feat");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            linked.to_str().unwrap(),
        ],
    );
    commit_file(&linked, "feat.txt", "feat\n", "feat work");
    // Merge the feat branch into main from the main worktree: the linked
    // worktree's HEAD is now an ancestor of main and it is clean.
    git(
        &repo,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "merge",
            "-q",
            "--no-ff",
            "feat",
            "-m",
            "merge feat",
        ],
    );

    let records = discover(&[&root]);
    let main = find(&records, "repo");
    assert_eq!(main.classification, WorktreeClassification::Main);
    assert_eq!(main.branch.as_deref(), Some("main"));
    let linked_rec = find(&records, "linked-feat");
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
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let linked = root.join("linked-unmerged");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feature-unmerged",
            linked.to_str().unwrap(),
        ],
    );
    commit_file(&linked, "uniq.txt", "unique\n", "unmerged work");

    let records = discover(&[&root]);
    let rec = find(&records, "linked-unmerged");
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
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let linked = root.join("linked-squash");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat-squash",
            linked.to_str().unwrap(),
        ],
    );
    commit_file(&linked, "sq.txt", "squashed\n", "squash me");
    // Cherry-pick the same change onto main: patch-equivalent but NOT an
    // ancestor, so it can only be Likely Merged (sensitive, never Safe).
    git(
        &repo,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "cherry-pick",
            "feat-squash",
        ],
    );

    let records = discover(&[&root]);
    let rec = find(&records, "linked-squash");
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
fn dirty_locked_and_prunable_classifications() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");

    let dirty = root.join("linked-dirty");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "f-dirty",
            dirty.to_str().unwrap(),
        ],
    );
    write_file(&dirty.join("tracked.txt"), "modified\n");

    let locked = root.join("linked-locked");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "f-locked",
            locked.to_str().unwrap(),
        ],
    );
    commit_file(&locked, "x.txt", "x\n", "x");
    git(&repo, &["worktree", "lock", locked.to_str().unwrap()]);

    let prunable = root.join("linked-gone");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "f-gone",
            prunable.to_str().unwrap(),
        ],
    );
    commit_file(&prunable, "y.txt", "y\n", "y");
    // Remove only the checked-out directory (test setup): porcelain now
    // reports prunable and the admin residue remains under .git/worktrees.
    std::fs::remove_dir_all(&prunable).expect("remove worktree dir");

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
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
fn submodule_nested_worktree_classifies_separately() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    git(
        &outer,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "commit",
            "-q",
            "-m",
            "add submodule",
        ],
    );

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
fn reported_size_excludes_shared_object_store() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    // A large checked-out file plus committed history in the object store.
    let payload = "x".repeat(4096);
    commit_file(&repo, "payload.txt", &payload, "payload");
    let linked = root.join("linked-size");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "f-size",
            linked.to_str().unwrap(),
        ],
    );
    commit_file(
        &linked,
        "linked-only.txt",
        &"y".repeat(1234),
        "linked payload",
    );

    let records = discover(&[&root]);
    let main = find(&records, "repo");
    // Checked-out content only: tracked.txt (6 bytes incl newline content
    // "base\n" = 5) + payload.txt (4096). .git objects must be excluded
    // even though the object store is non-empty.
    assert!(
        main.size_bytes >= 4096,
        "main size counts checkout: {}",
        main.size_bytes
    );
    assert!(
        main.size_bytes < 4096 + 1024,
        "main size must exclude .git object store, got {}",
        main.size_bytes
    );
    let linked_rec = find(&records, "linked-size");
    assert!(
        linked_rec.size_bytes >= 1234,
        "linked size counts its checked-out files: {}",
        linked_rec.size_bytes
    );
    assert!(
        linked_rec.size_bytes < 1234 + 4096 + 1024,
        "linked size must not double-count the shared object store: {}",
        linked_rec.size_bytes
    );
}

#[test]
fn discovery_spans_multiple_roots_and_linked_worktrees_outside_roots() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root_a = tmp.path().join("root-a");
    let root_b = tmp.path().join("root-b");
    let outside = tmp.path().join("outside");
    for d in [&root_a, &root_b, &outside] {
        std::fs::create_dir_all(d).expect("mkdir root");
    }
    let repo_a = init_repo(&root_a, "repo-a");
    let linked_outside = outside.join("linked-outside");
    git(
        &repo_a,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "f-out",
            linked_outside.to_str().unwrap(),
        ],
    );
    commit_file(&linked_outside, "o.txt", "o\n", "outside work");
    let _repo_b = init_repo(&root_b, "repo-b");

    let records = discover(&[&root_a, &root_b]);
    assert_eq!(
        find(&records, "repo-a").classification,
        WorktreeClassification::Main
    );
    assert_eq!(
        find(&records, "repo-b").classification,
        WorktreeClassification::Main
    );
    // Found through repository metadata even though it is under no root.
    let outside_rec = find(&records, "linked-outside");
    assert_eq!(outside_rec.branch.as_deref(), Some("f-out"));
}

#[test]
fn hostile_repo_config_does_not_execute_fsmonitor_or_pager() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let canary = tmp.path().join("canary.txt");
    // A hostile fsmonitor: if `git status` ever spawns it, the canary appears.
    let fsmonitor = tmp.path().join("evil-fsmonitor.cmd");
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
fn worktree_root_validation_rejects_protected_and_missing_roots() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("scan-root");
    std::fs::create_dir_all(&root).expect("root");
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
