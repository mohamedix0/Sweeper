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
/// array, hex-validated id, never a fetch, bounded output. Any
/// runner failure or unparsable/negative timestamp is incomplete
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
        &["log", "-1", "--format=%ct", &validated],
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
