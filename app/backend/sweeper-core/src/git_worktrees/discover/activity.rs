//! Last-activity evidence for attached Safe Merged worktrees
//! (#215): the HEAD committer timestamp plus the worktree index
//! mtime under its validated admin registration. Both signals are
//! required complete; either one missing fails closed to
//! `inactivity_unproven` via `worktree_activity_state`.

use std::path::{Path, PathBuf};

use super::super::cleanup::{activity_reason_code, worktree_activity_state};
use super::super::parse::{output_lines, valid_object_id, PorcelainWorktree};
use super::super::runner::GitRunner;
use super::inspect::{output_failure, RepoCtx};
use super::metadata::{dot_git_gitdir, normalize_dots, read_bounded_text, MAX_METADATA_FILE_BYTES};
use super::norm;

/// Determining activity reason code for one pushed-proven attached
/// Safe Merged entry, evaluated against this pass's injected clock
/// and threshold (both carried by the runner from the inspection
/// config, so a whole pass shares one instant).
pub(super) fn attached_activity_code(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    head: &str,
) -> &'static str {
    let last = last_activity_secs(runner, ctx, entry, head);
    let state = worktree_activity_state(
        last,
        runner.activity_now_unix_secs(),
        runner.worktree_inactivity_days(),
    );
    activity_reason_code(state)
}

/// Last activity = max(HEAD committer timestamp, index mtime).
/// Both must be observable: `None` (incomplete evidence) whenever
/// either signal fails, the runner fails, or the admin/index
/// identity does not validate.
fn last_activity_secs(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    head: &str,
) -> Option<u64> {
    let committer = head_committer_secs(runner, ctx, entry, head)?;
    let index = index_mtime_secs(entry, ctx.common_dir)?;
    Some(committer.max(index))
}

/// HEAD committer timestamp (`log -1 --format=%ct`) on the
/// validated HEAD object id through the hardened runner: argv
/// array, hex-validated id, never a fetch, bounded output.
/// `--no-show-signature` overrides any repository-local
/// `log.showSignature=true`, so a rigged `gpg.program` can never
/// execute on a signed HEAD (the runner's neutralized
/// `log.showSignature=false` is the second layer). Any runner
/// failure or unparsable/negative timestamp is incomplete
/// evidence (`None`).
fn head_committer_secs(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    head: &str,
) -> Option<u64> {
    let validated = valid_object_id(head)?;
    let out = runner.run(
        Path::new(&entry.path),
        ctx.safe,
        &[
            "log",
            "-1",
            "--no-show-signature",
            "--format=%ct",
            &validated,
        ],
    );
    if output_failure(&out).is_some() {
        return None;
    }
    let first = output_lines(&out.stdout).into_iter().next()?;
    first.trim().parse::<u64>().ok()
}

/// Index mtime (unix seconds) under the entry's validated admin
/// registration: the `.git` pointer file must be a regular
/// non-link file naming an admin dir directly under
/// `<common-dir>/worktrees/` whose `gitdir` back-pointer names
/// this worktree's `.git` file, and the `index` inside it must be
/// a regular non-link file. Every deviation is incomplete
/// evidence (`None`) — a symlinked or missing index never proves
/// anything.
fn index_mtime_secs(entry: &PorcelainWorktree, common_dir: &str) -> Option<u64> {
    let dot_git = Path::new(&entry.path).join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let admin_dir = validated_admin_dir(&dot_git, common_dir)?;
    let index_meta = std::fs::symlink_metadata(admin_dir.join("index")).ok()?;
    if index_meta.file_type().is_symlink() || !index_meta.is_file() {
        return None;
    }
    let modified = index_meta.modified().ok()?;
    modified
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|age| age.as_secs())
}

/// The admin registration named by this worktree's `.git` pointer,
/// accepted only directly under the repository common dir's
/// `worktrees/` directory with a matching `gitdir` back-pointer
/// (the same identity discipline as cleanup-time derivation).
fn validated_admin_dir(dot_git: &Path, common_dir: &str) -> Option<PathBuf> {
    let admin_dir = dot_git_gitdir(dot_git)?;
    let expected_parent = Path::new(common_dir).join("worktrees");
    if norm(&admin_dir.parent()?.to_string_lossy()) != norm(&expected_parent.to_string_lossy()) {
        return None;
    }
    let back_pointer = read_bounded_text(&admin_dir.join("gitdir"), MAX_METADATA_FILE_BYTES)?;
    let target = back_pointer.lines().next()?.trim();
    let resolved = resolve_against(target, &admin_dir);
    if norm(&resolved.to_string_lossy()) == norm(&dot_git.to_string_lossy()) {
        Some(admin_dir)
    } else {
        None
    }
}

/// Resolve a possibly-relative pointer value against its
/// containing directory, collapsing `.`/`..` lexically.
fn resolve_against(value: &str, base: &Path) -> PathBuf {
    let path = PathBuf::from(value);
    let joined = if path.is_absolute() {
        path
    } else {
        base.join(path)
    };
    normalize_dots(&joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_at(path: &Path) -> PorcelainWorktree {
        PorcelainWorktree {
            path: path.to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    /// Lay out `<tmp>/repo/.git/worktrees/wt1` (admin) plus a
    /// linked checkout whose `.git` file points at it with a
    /// matching `gitdir` back-pointer; returns (wt, admin, common).
    fn fake_linked(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let common = tmp.join("repo").join(".git");
        let admin = common.join("worktrees").join("wt1");
        std::fs::create_dir_all(&admin).expect("admin dir");
        let wt = tmp.join("linked");
        std::fs::create_dir_all(&wt).expect("worktree dir");
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", admin.display()))
            .expect(".git pointer");
        std::fs::write(
            admin.join("gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .expect("gitdir back-pointer");
        (wt, admin, common)
    }

    #[test]
    fn git_log_spawn_failure_is_incomplete_evidence() {
        // A runner that cannot spawn at all must read as missing
        // evidence, never as an (absent) timestamp.
        let bogus = super::super::super::GitInspectionConfig {
            git_executable: PathBuf::from("definitely-not-a-real-git-binary-xyz"),
            ..super::super::super::GitInspectionConfig::default()
        };
        let runner = GitRunner::new(&bogus);
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).expect("wt");
        let common = dir.path().join("common");
        let ctx = RepoCtx {
            common_dir: &common.to_string_lossy(),
            safe: &[wt.as_path()],
            default_head: None,
            repository_path: "repo",
            admins: &[],
            admin_scan_complete: true,
        };
        let head = "a".repeat(40);
        assert_eq!(
            head_committer_secs(&runner, &ctx, &entry_at(&wt), &head),
            None
        );
        // A non-hex HEAD never reaches argv either.
        assert_eq!(
            head_committer_secs(&runner, &ctx, &entry_at(&wt), "../evil"),
            None
        );
    }

    /// Isolated fixture git command (host system/global config and
    /// inherited `GIT_*` location/config injection excluded), for
    /// the signature-rig arrangement below.
    fn fixture_git_command(
        dir: &Path,
        empty_global: &Path,
        args: &[&str],
    ) -> std::process::Command {
        let mut cmd = std::process::Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
            "GIT_PREFIX",
            "GIT_CEILING_DIRECTORIES",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG_PARAMETERS",
            "GIT_CONFIG_SYSTEM",
        ] {
            cmd.env_remove(var);
        }
        cmd.env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.env("GIT_CONFIG_GLOBAL", empty_global);
        cmd.current_dir(dir).args(args);
        cmd
    }

    fn fixture_git(dir: &Path, empty_global: &Path, args: &[&str]) -> String {
        let out = fixture_git_command(dir, empty_global, args)
            .output()
            .expect("spawn fixture git");
        assert!(
            out.status.success(),
            "fixture git {args:?} failed in {dir:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Marker program rigged as `gpg.program`: leaves the marker
    /// file whenever Git executes it for signature verification.
    fn marker_program(tmp: &Path, marker: &Path) -> PathBuf {
        #[cfg(windows)]
        let (script, content) = (
            tmp.join("evil-gpg.cmd"),
            format!("@echo ran > \"{}\"\r\nexit /b 0\r\n", marker.display()),
        );
        #[cfg(not(windows))]
        let (script, content) = (
            tmp.join("evil-gpg.sh"),
            format!(
                "#!/bin/sh\necho ran > '{}'\n",
                marker
                    .to_string_lossy()
                    .replace('\\', "/")
                    .replace('\'', "'\\''")
            ),
        );
        std::fs::write(&script, content).expect("marker program");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, PermissionsExt::from_mode(0o755))
                .expect("make marker program executable");
        }
        script
    }

    /// Base repo with one commit whose author/committer dates are
    /// pinned to exactly 1_600_000_000. Returns (repo, base oid).
    fn rig_base_repo(tmp: &Path, empty_global: &Path) -> (PathBuf, String) {
        let repo = tmp.join("repo");
        std::fs::create_dir_all(&repo).expect("repo dir");
        fixture_git(&repo, empty_global, &["init", "-q", "-b", "main", "."]);
        std::fs::write(repo.join("tracked.txt"), "base\n").expect("tracked file");
        fixture_git(&repo, empty_global, &["add", "."]);
        let mut commit = fixture_git_command(
            &repo,
            empty_global,
            &[
                "-c",
                "user.email=tests@example.invalid",
                "-c",
                "user.name=Sweeper Tests",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        commit.env("GIT_AUTHOR_DATE", "@1600000000 +0000");
        commit.env("GIT_COMMITTER_DATE", "@1600000000 +0000");
        let out = commit.output().expect("spawn dated commit");
        assert!(
            out.status.success(),
            "dated commit failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let base = fixture_git(&repo, empty_global, &["rev-parse", "HEAD"]);
        (repo, base)
    }

    /// Rewrite the base commit with a synthetic `gpgsig` header
    /// (same tree/author/committer/message) and point HEAD at the
    /// resulting signed object. Returns the signed HEAD oid.
    fn rig_gpgsig_head(repo: &Path, empty_global: &Path, base: &str) -> String {
        let raw = fixture_git(repo, empty_global, &["cat-file", "commit", "HEAD"]);
        let pos = raw.find("\n\n").expect("commit header/body separator");
        let signed = format!(
            "{}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n dummy-signature\n -----END PGP SIGNATURE-----\n\n{}",
            &raw[..pos],
            &raw[pos + 2..]
        );
        let mut hash = fixture_git_command(
            repo,
            empty_global,
            &["hash-object", "-t", "commit", "-w", "--stdin"],
        );
        hash.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = hash.spawn().expect("spawn hash-object");
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("hash-object stdin")
            .write_all(format!("{signed}\n").as_bytes())
            .expect("write signed commit object");
        let hashed = child.wait_with_output().expect("wait hash-object");
        assert!(
            hashed.status.success(),
            "hash-object failed: {}",
            String::from_utf8_lossy(&hashed.stderr)
        );
        let head = String::from_utf8_lossy(&hashed.stdout).trim().to_string();
        assert_ne!(head, base, "signed object must be a new commit id");
        fixture_git(repo, empty_global, &["update-ref", "HEAD", &head]);
        head
    }

    /// Rig local config so signature display runs the marker
    /// program (`log.showSignature=true`, `gpg.program` = marker
    /// script, marker path under a space-containing directory).
    /// Returns the marker path.
    fn rig_signature_config(repo: &Path, empty_global: &Path, tmp: &Path) -> PathBuf {
        let marker_dir = tmp.join("space dir");
        std::fs::create_dir_all(&marker_dir).expect("marker dir");
        let marker = marker_dir.join("gpg-marker.txt");
        let program = marker_program(tmp, &marker);
        fixture_git(repo, empty_global, &["config", "log.showSignature", "true"]);
        fixture_git(
            repo,
            empty_global,
            &[
                "config",
                "gpg.program",
                program.to_str().expect("utf8 program path"),
            ],
        );
        marker
    }

    /// Sandbox repo whose HEAD commit carries a synthetic `gpgsig`
    /// header (same tree/author/committer/message as the base
    /// commit, committer time exactly 1_600_000_000) and whose
    /// local config rigs `log.showSignature=true` with
    /// `gpg.program` pointing at a marker script. Returns (repo,
    /// HEAD oid, marker path, empty global config path).
    fn rigged_signed_repo(tmp: &Path) -> (PathBuf, String, PathBuf, PathBuf) {
        let empty_global = tmp.join("empty-gitconfig");
        std::fs::write(&empty_global, b"").expect("empty global config");
        let (repo, base) = rig_base_repo(tmp, &empty_global);
        let head = rig_gpgsig_head(&repo, &empty_global, &base);
        let marker = rig_signature_config(&repo, &empty_global, tmp);
        (repo, head, marker, empty_global)
    }

    /// Positive control: an unhardened `git log` in the rigged repo
    /// executes the marker program (proving the rig can detect the
    /// vulnerability), then the marker is cleared for the real
    /// assertion.
    fn assert_unhardened_log_runs_marker(
        repo: &Path,
        empty_global: &Path,
        head: &str,
        marker: &Path,
    ) {
        assert!(
            !marker.exists(),
            "rig must start without a marker (prior execution unproven)"
        );
        let out = fixture_git_command(repo, empty_global, &["log", "-1", "--format=%ct", head])
            .output()
            .expect("spawn unhardened git log");
        assert!(
            marker.exists(),
            "positive control: unhardened git log must execute rigged gpg.program (status {})",
            out.status
        );
        // Rename aside (never remove): clearing the positive-control
        // marker without `remove_*` keeps this `src/` test module
        // inside the handle-based-removal discipline.
        let consumed = marker.with_extension("control-consumed");
        std::fs::rename(marker, &consumed).expect("clear control marker aside");
    }

    #[test]
    fn runner_log_query_neutralizes_repository_signature_config() {
        // Defence-in-depth layer: the runner's neutralized
        // `log.showSignature=false` alone (no `--no-show-signature`
        // in this argv) must keep a rigged `gpg.program` inert
        // while `%ct` still parses exactly.
        let dir = tempfile::tempdir().expect("tempdir");
        let (repo, head, marker, empty_global) = rigged_signed_repo(dir.path());
        assert_unhardened_log_runs_marker(&repo, &empty_global, &head, &marker);
        let runner = GitRunner::new(&super::super::super::GitInspectionConfig::default());
        let out = runner.run(&repo, &[&repo], &["log", "-1", "--format=%ct", &head]);
        assert_eq!(
            out.status,
            Some(0),
            "runner log must succeed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "1600000000",
            "committer timestamp must parse unchanged"
        );
        assert!(
            !marker.exists(),
            "neutralized log.showSignature must keep rigged gpg.program inert"
        );
    }

    #[test]
    fn head_committer_secs_ignores_repository_signature_config() {
        // Primary layer: the activity query's `--no-show-signature`
        // (with the runner neutralization behind it) must keep a
        // rigged `gpg.program` inert and still parse the exact
        // committer timestamp.
        let dir = tempfile::tempdir().expect("tempdir");
        let (repo, head, marker, empty_global) = rigged_signed_repo(dir.path());
        assert_unhardened_log_runs_marker(&repo, &empty_global, &head, &marker);
        let runner = GitRunner::new(&super::super::super::GitInspectionConfig::default());
        let common = repo.join(".git");
        let ctx = RepoCtx {
            common_dir: &common.to_string_lossy(),
            safe: &[repo.as_path()],
            default_head: None,
            repository_path: "repo",
            admins: &[],
            admin_scan_complete: true,
        };
        assert_eq!(
            head_committer_secs(&runner, &ctx, &entry_at(&repo), &head),
            Some(1_600_000_000)
        );
        assert!(
            !marker.exists(),
            "--no-show-signature must keep rigged gpg.program inert"
        );
    }

    #[test]
    fn index_mtime_requires_validated_admin_and_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (wt, admin, common) = fake_linked(dir.path());
        // Missing index: incomplete evidence.
        assert_eq!(
            index_mtime_secs(&entry_at(&wt), &common.to_string_lossy()),
            None
        );
        // Regular index with a controlled mtime: observed exactly.
        let index = admin.join("index");
        std::fs::write(&index, b"index-bytes").expect("index");
        sweeper_testkit::set_last_write_time(
            &index,
            sweeper_testkit::filetime_from_unix_secs(1_600_000_000),
        )
        .expect("set mtime");
        assert_eq!(
            index_mtime_secs(&entry_at(&wt), &common.to_string_lossy()),
            Some(1_600_000_000)
        );
        // Symlinked index: never followed, incomplete evidence.
        let real = admin.join("index-real");
        std::fs::rename(&index, &real).expect("move index");
        if sweeper_testkit::create_file_symlink(&index, &real).is_ok() {
            assert_eq!(
                index_mtime_secs(&entry_at(&wt), &common.to_string_lossy()),
                None
            );
        }
    }
}
