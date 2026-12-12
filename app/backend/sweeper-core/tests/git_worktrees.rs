//! Integration tests for read-only Git worktree discovery (#196).
//!
//! Every repository here is a REAL temporary Git repository built in a
//! sandbox temp dir; test setup may invoke git freely, but the product
//! discovery code under test is read-only and must never delete, fetch,
//! or execute repository-controlled configuration.

#![allow(clippy::disallowed_methods)] // Test-only fixture setup (arranging a prunable worktree deletes its checkout); production removal stays enforced in core::remover.

use std::path::{Path, PathBuf};
use std::process::Command;

use sweeper_core::git_worktrees::runner::GitRunner;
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

/// Inherited Git repository-location overrides that must never leak
/// into fixture commands: `current_dir` alone does not isolate them
/// (a stray `GIT_DIR` would redirect init/add/commit into another
/// repository and mutate its HEAD/index).
const GIT_LOCATION_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
];

fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    for var in GIT_LOCATION_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir).args(args);
    cmd
}

fn git(dir: &Path, args: &[&str]) -> String {
    // Pin autocrlf off in SETUP so checkouts match the hardened runner's
    // neutral config (the machine-global autocrlf=true would otherwise
    // make every checkout look dirty to a config-free status).
    let mut full: Vec<&str> = vec!["-c", "core.autocrlf=false"];
    full.extend_from_slice(args);
    let out = git_command(dir, &full)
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

/// Canonical (long-form, extended-prefix-stripped) spelling of an
/// existing fixture path: `%TEMP%` may be an 8.3 short-name alias on
/// CI, which `validate_worktree_root` rightly rejects.
fn canonical_stripped(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest.to_string()),
        None => canon,
    }
}

/// One file to write and commit in a fixture repository.
struct CommitSpec<'a> {
    name: &'a str,
    content: &'a str,
    message: &'a str,
}

fn commit_file(dir: &Path, spec: &CommitSpec<'_>) {
    write_file(&dir.join(spec.name), spec.content);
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
            spec.message,
        ],
    );
}

/// One linked worktree to add (branch + initial commit) in a fixture.
struct LinkedSpec<'a> {
    dir_name: &'a str,
    branch: &'a str,
    commit: CommitSpec<'a>,
}

fn add_linked_worktree(root: &Path, repo: &Path, spec: &LinkedSpec<'_>) -> PathBuf {
    let linked = root.join(spec.dir_name);
    git(
        repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            spec.branch,
            linked.to_str().unwrap(),
        ],
    );
    commit_file(&linked, &spec.commit);
    linked
}

/// Create a repo with one commit on `main` under `root/<name>`.
fn init_repo(root: &Path, name: &str) -> PathBuf {
    let repo = root.join(name);
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    git(&repo, &["init", "-q", "-b", "main", "."]);
    assert!(
        repo.join(".git").exists(),
        "fixture init must select the fixture repository"
    );
    commit_file(
        &repo,
        &CommitSpec {
            name: "tracked.txt",
            content: "base\n",
            message: "base",
        },
    );
    repo
}

fn discover(roots: &[&Path]) -> Vec<sweeper_core::git_worktrees::WorktreeRecord> {
    discover_with_config(roots, &GitInspectionConfig::default())
}

fn discover_with_config(
    roots: &[&Path],
    config: &GitInspectionConfig,
) -> Vec<sweeper_core::git_worktrees::WorktreeRecord> {
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    discover_worktrees_in_roots(&root_strs, config).worktrees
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let _linked = add_linked_worktree(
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let _linked = add_linked_worktree(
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let _linked = add_linked_worktree(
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
    git(
        &repo,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "commit",
            "--amend",
            "-q",
            "-m",
            "squashed (cherry-picked)",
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

/// Arrange one dirty, one locked, and one prunable linked worktree.
fn arrange_dirty_locked_prunable(root: &Path) {
    let repo = init_repo(root, "repo");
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

    let locked = add_linked_worktree(
        root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-locked",
            branch: "f-locked",
            commit: CommitSpec {
                name: "x.txt",
                content: "x\n",
                message: "x",
            },
        },
    );
    git(&repo, &["worktree", "lock", locked.to_str().unwrap()]);

    let prunable = add_linked_worktree(
        root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-gone",
            branch: "f-gone",
            commit: CommitSpec {
                name: "y.txt",
                content: "y\n",
                message: "y",
            },
        },
    );
    // Remove only the checked-out directory (test setup): porcelain now
    // reports prunable and the admin residue remains under .git/worktrees.
    std::fs::remove_dir_all(&prunable).expect("remove worktree dir");
}

#[test]
fn dirty_locked_and_prunable_classifications() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let root = canonical_stripped(tmp.path()).join("roots");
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
    let root = canonical_stripped(tmp.path()).join("roots");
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    // A large checked-out file plus committed history in the object store.
    let payload = "x".repeat(4096);
    commit_file(
        &repo,
        &CommitSpec {
            name: "payload.txt",
            content: &payload,
            message: "payload",
        },
    );
    let linked_payload = "y".repeat(1234);
    let _linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-size",
            branch: "f-size",
            commit: CommitSpec {
                name: "linked-only.txt",
                content: &linked_payload,
                message: "linked payload",
            },
        },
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
    let root_a = canonical_stripped(tmp.path()).join("root-a");
    let root_b = canonical_stripped(tmp.path()).join("root-b");
    let outside = canonical_stripped(tmp.path()).join("outside");
    for d in [&root_a, &root_b, &outside] {
        std::fs::create_dir_all(d).expect("mkdir root");
    }
    let repo_a = init_repo(&root_a, "repo-a");
    let _linked_outside = add_linked_worktree(
        &outside,
        &repo_a,
        &LinkedSpec {
            dir_name: "linked-outside",
            branch: "f-out",
            commit: CommitSpec {
                name: "o.txt",
                content: "o\n",
                message: "outside work",
            },
        },
    );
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let canary = canonical_stripped(tmp.path()).join("canary.txt");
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
fn bare_candidate_cap_applies_to_sibling_bare_repositories() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    // 1,030 sibling bare-looking gitdirs: the 1,024 candidate cap must
    // stop the walk exactly like it does for ordinary .git markers.
    // Each also carries a broken `.git` file so inspection resolves it
    // without spawning Git per candidate (the collection path under
    // test is the bare-layout nomination either way).
    for i in 0..1030 {
        let bare = root.join(format!("bare-{i:04}"));
        std::fs::create_dir_all(bare.join("objects")).expect("objects");
        std::fs::create_dir_all(bare.join("refs")).expect("refs");
        std::fs::write(bare.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        std::fs::write(
            bare.join(".git"),
            format!("gitdir: {}\n", root.join("missing-gitdir").display()),
        )
        .expect(".git file");
    }
    let records = discover(&[&root]);
    assert_eq!(
        records.len(),
        1024,
        "bare candidates must stop at the candidate cap"
    );
}

#[test]
fn bare_only_root_enumerates_linked_worktrees_outside_roots() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let seed_root = canonical_stripped(tmp.path()).join("seed");
    let root = canonical_stripped(tmp.path()).join("roots");
    let outside = canonical_stripped(tmp.path()).join("outside");
    for d in [&seed_root, &root, &outside] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    let seed = init_repo(&seed_root, "seed");
    let bare = root.join("bare.git");
    git(
        &root,
        &["clone", "-q", "--bare", seed.to_str().unwrap(), "bare.git"],
    );
    let linked = outside.join("linked-from-bare");
    git(
        &bare,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "from-bare",
            linked.to_str().unwrap(),
        ],
    );
    let records = discover(&[&root]);
    assert_eq!(
        find(&records, "bare.git").classification,
        WorktreeClassification::Bare
    );
    let linked_rec = find(&records, "linked-from-bare");
    assert_eq!(linked_rec.branch.as_deref(), Some("from-bare"));
}

#[test]
fn default_branch_is_independent_of_main_worktree_checkout() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let linked_rec = find(&records, "linked-same-tip");
    assert_ne!(
        linked_rec.classification,
        WorktreeClassification::SafeMerged,
        "a tip merely equal to the main worktree's checkout is not merged into the default branch: {:?}",
        linked_rec.reason_codes
    );
    assert_eq!(linked_rec.classification, WorktreeClassification::Uncertain);
}

#[test]
fn lock_reason_with_newline_classifies_locked_not_prunable() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
fn filter_clean_driver_canary_never_executes_during_discovery() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let canary = canonical_stripped(tmp.path()).join("filter-canary.txt");
    let tee_cmd = format!("tee {}", canary.to_string_lossy().replace('\\', "/"));
    git(&repo, &["config", "filter.evil.clean", &tee_cmd]);
    git(&repo, &["config", "filter.evil.smudge", &tee_cmd]);
    write_file(&linked.join("tracked.txt"), "xxxx\n");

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
fn truncated_cherry_output_is_uncertain_not_likely_merged() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let repo = init_repo(&root, "repo");
    let _linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-many",
            branch: "feat-many",
            commit: CommitSpec {
                name: "f00.txt",
                content: "c0\n",
                message: "c0",
            },
        },
    );
    for i in 1..20 {
        commit_file(
            &root.join("linked-many"),
            &CommitSpec {
                name: &format!("f{i:02}.txt"),
                content: "v\n",
                message: &format!("c{i}"),
            },
        );
    }
    // Identity must ride on the cherry-pick itself (`commit_file`'s `-c`
    // flags do not persist), and a fixed committer date far from the
    // originals' timestamps keeps the copies' SHAs distinct: identical
    // metadata would recreate the original commits, leaving
    // `git cherry` with one line and nothing for the cap to truncate.
    let mut cherry_pick = git_command(
        &repo,
        &[
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "cherry-pick",
            "main..feat-many",
        ],
    );
    cherry_pick.env("GIT_COMMITTER_DATE", "1112911993 -0700");
    let pick_out = cherry_pick.output().expect("spawn git cherry-pick");
    assert!(
        pick_out.status.success(),
        "git cherry-pick failed in {}: {}",
        repo.display(),
        String::from_utf8_lossy(&pick_out.stderr)
    );
    let cherry_out = git(&root.join("linked-many"), &["cherry", "main", "feat-many"]);
    assert!(
        cherry_out.len() > 512,
        "complete cherry output ({} bytes) must exceed the capture cap so this test exercises truncation",
        cherry_out.len()
    );
    git(
        &repo,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "commit",
            "--amend",
            "-q",
            "-m",
            "many (cherry-picked)",
        ],
    );
    // 512-byte capture cap: porcelain stays whole, but the 20-line
    // `git cherry` output (860 bytes) truncates past the cap.
    let config = GitInspectionConfig {
        max_output_bytes: 512,
        ..GitInspectionConfig::default()
    };
    let records = discover_with_config(&[&root], &config);
    let rec = find(&records, "linked-many");
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "truncated cherry evidence must never round up to LikelyMerged: {:?}",
        rec.reason_codes
    );
}

#[test]
fn fixture_git_commands_ignore_inherited_git_dir() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
fn worktree_root_validation_rejects_protected_and_missing_roots() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("scan-root");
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

#[test]
fn git_unavailable_placeholder_size_is_marked_incomplete() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let _repo = init_repo(&root, "repo");
    // The checkout is nonempty (tracked.txt was committed), but with Git
    // unavailable nothing is measured: the zero placeholder must report
    // incomplete, never a finished measurement.
    let config = GitInspectionConfig {
        git_executable: PathBuf::from("definitely-not-a-real-git-binary-xyz"),
        ..GitInspectionConfig::default()
    };
    let records = discover_with_config(&[&root], &config);
    let rec = find(&records, "repo");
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

/// Arrange origin/HEAD → `refs/remotes/origin/<default_name>` where the
/// default branch sits at the base commit while `main` advances one
/// commit F past it, plus a clean linked worktree at F. F is an ancestor
/// of `main` but NOT of the default branch, so falling back to `main`
/// would wrongly report the linked worktree SafeMerged.
fn arrange_origin_head_default(root: &Path, default_name: &str) -> PathBuf {
    let repo = init_repo(root, "repo");
    git(&repo, &["branch", default_name]);
    commit_file(
        &repo,
        &CommitSpec {
            name: "f.txt",
            content: "f\n",
            message: "tip f",
        },
    );
    git(
        &repo,
        &[
            "update-ref",
            &format!("refs/remotes/origin/{default_name}"),
            default_name,
        ],
    );
    git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            &format!("refs/remotes/origin/{default_name}"),
        ],
    );
    let linked = root.join("linked-origin");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat-origin",
            linked.to_str().unwrap(),
            "main",
        ],
    );
    linked
}

#[test]
fn origin_head_branch_with_plus_is_the_default_branch() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    // `release+1` is a legal Git branch name; rejecting it used to fall
    // back to the unrelated `main` and bless the tip as merged.
    let _linked = arrange_origin_head_default(&root, "release+1");
    let records = discover(&[&root]);
    let rec = find(&records, "linked-origin");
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let rec = find(&records, "linked-illegal");
    assert_eq!(
        rec.classification,
        WorktreeClassification::Uncertain,
        "an unusable known default must never fall back to main: {:?}",
        rec.reason_codes
    );
}

#[test]
fn invalid_filter_driver_name_never_executes_and_classifies_uncertain() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let canary = canonical_stripped(tmp.path()).join("bad-filter-canary.txt");
    let tee_cmd = format!("tee {}", canary.to_string_lossy().replace('\\', "/"));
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

/// Outer repo with an initialized submodule, plus a merged linked
/// worktree whose submodule is initialized.
fn arrange_merged_linked_with_submodule(root: &Path, nested_filter: bool) -> PathBuf {
    let inner = init_repo(root, "inner-src");
    if nested_filter {
        commit_file(
            &inner,
            &CommitSpec {
                name: ".gitattributes",
                content: "*.txt filter=nested\n",
                message: "attributes",
            },
        );
    }
    let outer = init_repo(root, "outer");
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
    git(&outer, &["checkout", "-q", "-b", "feat"]);
    commit_file(
        &outer,
        &CommitSpec {
            name: "feat.txt",
            content: "feat\n",
            message: "feat work",
        },
    );
    git(&outer, &["checkout", "-q", "main"]);
    git(
        &outer,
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
    let linked = root.join("linked-merged");
    git(
        &outer,
        &["worktree", "add", "-q", linked.to_str().unwrap(), "feat"],
    );
    git(
        &linked,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
            "-q",
        ],
    );
    linked
}

#[test]
fn submodule_ignore_all_config_never_hides_dirty_submodule() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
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
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let linked = arrange_merged_linked_with_submodule(&root, true);
    let canary = canonical_stripped(tmp.path()).join("nested-filter-canary.txt");
    let tee_cmd = format!("tee {}", canary.to_string_lossy().replace('\\', "/"));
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

#[test]
fn partial_clone_cherry_never_lazy_fetches_during_inspection() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let origin_root = canonical_stripped(tmp.path()).join("origins");
    std::fs::create_dir_all(&origin_root).expect("origin root");
    let origin = init_repo(&origin_root, "origin");
    git(&origin, &["checkout", "-q", "-b", "feat"]);
    commit_file(
        &origin,
        &CommitSpec {
            name: "tracked.txt",
            content: "feat\n",
            message: "feat change",
        },
    );
    git(&origin, &["checkout", "-q", "main"]);
    git(
        &origin,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "cherry-pick",
            "feat",
        ],
    );
    // Amend so the cherry-picked commit's SHA differs from feat's even
    // within the same second (identical SHA would make cherry empty).
    git(
        &origin,
        &[
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "commit",
            "--amend",
            "-q",
            "-m",
            "main change (cherry-picked)",
        ],
    );
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    let root = canonical_stripped(tmp.path()).join("roots");
    std::fs::create_dir_all(&root).expect("root");
    let partial = root.join("partial");
    git(
        &root,
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            origin.to_str().unwrap(),
            partial.to_str().unwrap(),
        ],
    );
    // Any fetch attempt during inspection would run this canary as the
    // remote's upload-pack instead of fetching: a `tee` identity that
    // leaves the marker file whenever Git invokes it (same shape as the
    // filter-driver canary tests).
    let canary = canonical_stripped(tmp.path()).join("fetch-canary.txt");
    let tee_cmd = format!("tee {}", canary.to_string_lossy().replace('\\', "/"));
    git(&partial, &["config", "remote.origin.uploadpack", &tee_cmd]);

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
