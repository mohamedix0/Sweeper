//! Shared fixture helpers for the Git worktree integration tests.
//!
//! Declared as `mod support` from `git_worktrees.rs` (not a separate
//! test binary): every repository here is a REAL temporary Git
//! repository in a sandbox temp dir; test setup may invoke git freely,
//! but product discovery under test is read-only.

use std::path::{Path, PathBuf};
use std::process::Command;

use sweeper_core::git_worktrees::{discover_worktrees_in_roots, GitInspectionConfig};

pub fn allow_git() -> bool {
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

/// Inherited Git config-injection variables that must never leak
/// into fixture commands: `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_*`
/// pairs and `GIT_CONFIG_PARAMETERS` re-apply a parent `git -c`
/// invocation, and `GIT_TEMPLATE_DIR` can seed hooks into every
/// initialized fixture.
const GIT_CONFIG_ENV_VARS: &[&str] = &[
    "GIT_CONFIG",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_SYSTEM",
    "GIT_TEMPLATE_DIR",
];

pub fn git_command(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    for var in GIT_LOCATION_ENV_VARS {
        cmd.env_remove(var);
    }
    for var in GIT_CONFIG_ENV_VARS {
        cmd.env_remove(var);
    }
    // Isolate host configuration entirely: no system config, and a
    // private empty global file (Git reads an empty file as empty
    // config). A developer machine's global `core.hooksPath`
    // pointing at a failing hook, signing setup, or pager must
    // never fail fixture setup before discovery runs; explicit
    // `-c` arguments and repo-local config still apply as passed.
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", empty_global_config_path());
    cmd.current_dir(dir).args(args);
    cmd
}

/// Path of a private empty global-config file (CR 4898181342): an
/// empty file inside a test-owned temp directory kept alive for the
/// test-binary lifetime in a `OnceLock`, so no other process can
/// occupy or replace the path (a directory at a fixed shared temp
/// path previously made `git init` fail). The file is created once
/// if missing and never removed while commands may still run.
fn empty_global_config_path() -> PathBuf {
    static CONFIG_DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let dir = CONFIG_DIR.get_or_init(|| tempfile::tempdir().expect("private gitconfig dir"));
    let path = dir.path().join("empty-gitconfig");
    if !path.exists() {
        std::fs::write(&path, b"").expect("empty global gitconfig");
    }
    path
}

pub fn git(dir: &Path, args: &[&str]) -> String {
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

/// Run one fixture git command with the shared test identity.
/// Signing is disabled on the command line (`-c` outranks every
/// config file): a developer machine whose global config sets
/// `commit.gpgsign=true` with an unavailable signer must not fail
/// fixture commits, cherry-picks, or amends before discovery runs.
pub fn git_with_test_identity(dir: &Path, args: &[&str]) {
    let mut full: Vec<&str> = vec![
        "-c",
        "user.email=tests@example.invalid",
        "-c",
        "user.name=Sweeper Tests",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
    ];
    full.extend_from_slice(args);
    git(dir, &full);
}

pub fn amend_last_commit(dir: &Path, message: &str) {
    git_with_test_identity(dir, &["commit", "--amend", "-q", "-m", message]);
}

pub fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdirs");
    }
    std::fs::write(path, content).expect("write file");
}

/// Canonical (long-form, extended-prefix-stripped) spelling of an
/// existing fixture path: `%TEMP%` may be an 8.3 short-name alias on
/// CI, which `validate_worktree_root` rightly rejects.
pub fn canonical_stripped(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest.to_string()),
        None => canon,
    }
}

/// Create (under the canonical temp root) and return one fixture root.
pub fn fixture_root(tmp: &Path, name: &str) -> PathBuf {
    let root = canonical_stripped(tmp).join(name);
    std::fs::create_dir_all(&root).expect("root");
    root
}

/// One file to write and commit in a fixture repository.
pub struct CommitSpec<'a> {
    pub name: &'a str,
    pub content: &'a str,
    pub message: &'a str,
}

pub fn commit_file(dir: &Path, spec: &CommitSpec<'_>) {
    write_file(&dir.join(spec.name), spec.content);
    git(dir, &["add", "."]);
    git_with_test_identity(dir, &["commit", "-q", "-m", spec.message]);
}

/// One linked worktree to add (branch + initial commit) in a fixture.
pub struct LinkedSpec<'a> {
    pub dir_name: &'a str,
    pub branch: &'a str,
    pub commit: CommitSpec<'a>,
}

pub fn add_linked_worktree(root: &Path, repo: &Path, spec: &LinkedSpec<'_>) -> PathBuf {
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
pub fn init_repo(root: &Path, name: &str) -> PathBuf {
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

pub fn discover(roots: &[&Path]) -> Vec<sweeper_core::git_worktrees::WorktreeRecord> {
    discover_with_config(roots, &GitInspectionConfig::default())
}

pub fn discover_with_config(
    roots: &[&Path],
    config: &GitInspectionConfig,
) -> Vec<sweeper_core::git_worktrees::WorktreeRecord> {
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    discover_worktrees_in_roots(&root_strs, config).worktrees
}

/// Lexical canonical key for exact path comparison: extended-length
/// prefix stripped, `.`/`..` collapsed lexically, separators and
/// case normalized (Windows semantics). No filesystem access, so it
/// also works for prunable records whose checkout no longer exists.
fn path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let raw = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split(['\\', '/']) {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/").to_ascii_lowercase()
}

/// The ONLY record whose worktree path equals `expected` exactly
/// (normalized lexical equality — never a substring: a temp root
/// containing `sub-tests` must not make every record match `sub`).
/// Panics unless exactly one record matches.
pub fn find_exact<'a>(
    records: &'a [sweeper_core::git_worktrees::WorktreeRecord],
    expected: &Path,
) -> &'a sweeper_core::git_worktrees::WorktreeRecord {
    let key = path_key(expected);
    let mut matches = records
        .iter()
        .filter(|r| path_key(Path::new(&r.worktree_path)) == key);
    match (matches.next(), matches.next()) {
        (Some(one), None) => one,
        _ => panic!(
            "expected exactly one record for {expected:?}; got {:?}",
            records
                .iter()
                .map(|r| (&r.worktree_path, &r.classification))
                .collect::<Vec<_>>()
        ),
    }
}

/// `tee` identity command leaving a canary file whenever Git runs it.
/// Git executes filter/upload-pack commands through a POSIX shell, so
/// the marker path is single-quoted (embedded quotes escaped): a temp
/// path containing spaces stays one argument instead of splitting
/// into a truncated path that would hide a real invocation.
pub fn tee_canary_command(canary: &Path) -> String {
    let raw = canary.to_string_lossy().replace('\\', "/");
    let quoted = raw.replace('\'', "'\\''");
    format!("tee '{quoted}'")
}

/// Canary path under a `space dir` subdirectory of `tmp`, so every
/// canary case exercises marker paths containing a space.
pub fn spaced_canary(tmp: &Path, name: &str) -> PathBuf {
    let dir = tmp.join("space dir");
    std::fs::create_dir_all(&dir).expect("space dir");
    canonical_stripped(&dir).join(name)
}

fn arrange_dirty_linked(root: &Path, repo: &Path) {
    let dirty = root.join("linked-dirty");
    git(
        repo,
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
}

fn arrange_locked_linked(root: &Path, repo: &Path) {
    let locked = add_linked_worktree(
        root,
        repo,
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
    git(repo, &["worktree", "lock", locked.to_str().unwrap()]);
}

fn arrange_prunable_linked(root: &Path, repo: &Path) {
    let prunable = add_linked_worktree(
        root,
        repo,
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

/// Arrange one dirty, one locked, and one prunable linked worktree.
pub fn arrange_dirty_locked_prunable(root: &Path) {
    let repo = init_repo(root, "repo");
    arrange_dirty_linked(root, &repo);
    arrange_locked_linked(root, &repo);
    arrange_prunable_linked(root, &repo);
}

fn point_origin_head_at(repo: &Path, default_name: &str) {
    git(
        repo,
        &[
            "update-ref",
            &format!("refs/remotes/origin/{default_name}"),
            default_name,
        ],
    );
    git(
        repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            &format!("refs/remotes/origin/{default_name}"),
        ],
    );
}

/// Arrange origin/HEAD → `refs/remotes/origin/<default_name>` where the
/// default branch sits at the base commit while `main` advances one
/// commit F past it, plus a clean linked worktree at F. F is an ancestor
/// of `main` but NOT of the default branch, so falling back to `main`
/// would wrongly report the linked worktree SafeMerged.
pub fn arrange_origin_head_default(root: &Path, default_name: &str) -> PathBuf {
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
    point_origin_head_at(&repo, default_name);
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

fn arrange_inner_repo(root: &Path, nested_filter: bool) -> PathBuf {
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
    inner
}

fn add_submodule_to_outer(outer: &Path, inner: &Path) {
    git(
        outer,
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
    git_with_test_identity(outer, &["commit", "-q", "-m", "add submodule"]);
}

fn create_outer_with_submodule(root: &Path, nested_filter: bool) -> PathBuf {
    let inner = arrange_inner_repo(root, nested_filter);
    let outer = init_repo(root, "outer");
    add_submodule_to_outer(&outer, &inner);
    outer
}

fn merge_feat_branch(outer: &Path) {
    git(outer, &["checkout", "-q", "-b", "feat"]);
    commit_file(
        outer,
        &CommitSpec {
            name: "feat.txt",
            content: "feat\n",
            message: "feat work",
        },
    );
    git(outer, &["checkout", "-q", "main"]);
    git_with_test_identity(
        outer,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
}

fn add_merged_linked_with_submodule(root: &Path, outer: &Path) -> PathBuf {
    let linked = root.join("linked-merged");
    git(
        outer,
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

/// Outer repo with an initialized submodule, plus a merged linked
/// worktree whose submodule is initialized.
pub fn arrange_merged_linked_with_submodule(root: &Path, nested_filter: bool) -> PathBuf {
    let outer = create_outer_with_submodule(root, nested_filter);
    merge_feat_branch(&outer);
    add_merged_linked_with_submodule(root, &outer)
}

/// Repo with a clean linked worktree carrying 20 commits on `feat-many`
/// (the truncated-`git cherry` fixture), returned ready to cherry-pick.
pub fn arrange_truncated_cherry_repo(root: &Path) -> PathBuf {
    let repo = init_repo(root, "repo");
    add_linked_worktree(
        root,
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
    repo
}

/// Cherry-pick `main..feat-many` onto `main`. Identity must ride on the
/// cherry-pick itself (`commit_file`'s `-c` flags do not persist), and a
/// fixed committer date far from the originals' timestamps keeps the
/// copies' SHAs distinct: identical metadata would recreate the
/// original commits, leaving `git cherry` with one line and nothing
/// for the cap to truncate.
pub fn cherry_pick_range_with_fixed_date(repo: &Path) {
    let mut cherry_pick = git_command(
        repo,
        &[
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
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
}

/// Origin whose `feat` change is cherry-picked (and amended, so its SHA
/// differs from feat's even within the same second) onto `main`, with
/// partial-clone object filtering allowed.
pub fn arrange_cherry_picked_origin(origin_root: &Path) -> PathBuf {
    let origin = init_repo(origin_root, "origin");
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
    git_with_test_identity(&origin, &["cherry-pick", "feat"]);
    amend_last_commit(&origin, "main change (cherry-picked)");
    git(&origin, &["config", "uploadpack.allowFilter", "true"]);
    origin
}

/// Blob-filtered partial clone of `origin` under `root`, whose remote
/// upload-pack is the `tee` canary: any fetch attempt during
/// inspection would run it instead of fetching.
pub fn clone_blob_filter_partial(origin: &Path, root: &Path, canary: &Path) -> PathBuf {
    let partial = root.join("partial");
    git(
        root,
        &[
            "clone",
            "-q",
            "--no-local",
            "--filter=blob:none",
            origin.to_str().unwrap(),
            partial.to_str().unwrap(),
        ],
    );
    git(
        &partial,
        &[
            "config",
            "remote.origin.uploadpack",
            &tee_canary_command(canary),
        ],
    );
    partial
}
