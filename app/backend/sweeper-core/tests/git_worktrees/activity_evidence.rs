//! Worktree activity evidence (#215): attached Safe Merged
//! disposition requires BOTH pushed evidence and proven
//! inactivity. Every timestamp here is controlled — committer
//! dates via environment, the index mtime via the testkit setter,
//! and "now" via the injected inspection clock — so no test
//! depends on the wall clock or sleeps.

use std::path::{Path, PathBuf};

use super::support::*;
use sweeper_core::git_worktrees::{
    discover_worktrees_in_roots, worktree_classification_key, worktree_disposition,
    GitInspectionConfig, WorktreeClassification, WorktreeDisposition,
    SAFE_MERGED_INACTIVITY_UNPROVEN_KEY, SAFE_MERGED_KEY, SAFE_MERGED_RECENTLY_ACTIVE_KEY,
    SAFE_MERGED_UNPUSHED_KEY,
};

/// Controlled activity instant for every case (2020-09-13).
const ACTIVITY_SECS: u64 = 1_600_000_000;
const DAY_SECS: u64 = 86_400;

/// Commit the current staged content with both Git dates pinned
/// to `secs` (epoch format), so HEAD committer time is exact.
fn commit_at(dir: &Path, secs: u64, message: &str) {
    let date = format!("@{secs} +0000");
    let mut cmd = git_command(
        dir,
        &[
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.email=tests@example.invalid",
            "-c",
            "user.name=Sweeper Tests",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
    cmd.env("GIT_AUTHOR_DATE", &date);
    cmd.env("GIT_COMMITTER_DATE", &date);
    let out = cmd.output().expect("spawn dated commit");
    assert!(
        out.status.success(),
        "dated commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The linked worktree's admin index file, located by scanning the
/// single registration under `<repo>/.git/worktrees/`.
fn admin_index_path(repo: &Path) -> PathBuf {
    let registrations = repo.join(".git").join("worktrees");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&registrations).expect("registrations") {
        let index = entry.expect("registration entry").path().join("index");
        if index.exists() {
            found.push(index);
        }
    }
    assert_eq!(found.len(), 1, "exactly one admin index expected");
    found.pop().expect("one index")
}

/// Point `feat`'s upstream at the given tracking tip (remote-tracking
/// ref only — discovery never fetches).
fn set_upstream(repo: &Path, tracking_tip: &str) {
    git(repo, &["config", "branch.feat.remote", "origin"]);
    git(repo, &["config", "branch.feat.merge", "refs/heads/feat"]);
    git(
        repo,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    git(
        repo,
        &["update-ref", "refs/remotes/origin/feat", tracking_tip],
    );
}

/// Fixture parameters for one activity case.
struct ActivityFixture {
    /// HEAD committer timestamp of the merged `feat` commit.
    committer_secs: u64,
    /// Index file mtime, set explicitly after arrangement.
    index_secs: u64,
    /// `true`: tracking ref equals the feat tip (pushed-proven);
    /// `false`: tracking ref at the base commit (unpushed).
    pushed: bool,
}

/// Build a repo whose clean `feat` linked worktree is merged into
/// `main`, with controlled committer/index timestamps and upstream
/// state. Returns (repo, linked).
fn arrange_activity_repo(root: &Path, spec: &ActivityFixture) -> (PathBuf, PathBuf) {
    let repo = init_repo(root, "repo");
    let linked = root.join("linked-feat");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            linked.to_str().expect("utf8 linked path"),
        ],
    );
    write_file(&linked.join("feat.txt"), "feat\n");
    git(&linked, &["add", "."]);
    commit_at(&linked, spec.committer_secs, "feat work");
    let feat_tip = git(&repo, &["rev-parse", "feat"]);
    let tracking_tip = if spec.pushed {
        feat_tip
    } else {
        git(&repo, &["rev-parse", "feat^"])
    };
    set_upstream(&repo, &tracking_tip);
    git_with_test_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
    sweeper_testkit::set_last_write_time(
        &admin_index_path(&repo),
        sweeper_testkit::filetime_from_unix_secs(spec.index_secs),
    )
    .expect("set index mtime");
    (repo, linked)
}

/// Discover under an injected clock/threshold and return the sole
/// linked record.
fn discover_linked(
    root: &Path,
    linked: &Path,
    now_secs: u64,
) -> sweeper_core::git_worktrees::WorktreeRecord {
    let config = GitInspectionConfig {
        worktree_inactivity_days: 30,
        activity_now_unix_secs: Some(now_secs),
        ..GitInspectionConfig::default()
    };
    let root_strs = vec![root.to_string_lossy().into_owned()];
    let records = discover_worktrees_in_roots(&root_strs, &config).worktrees;
    find_exact(&records, linked).clone()
}

/// Assert classification + determining code + exact key.
fn assert_activity_key(
    rec: &sweeper_core::git_worktrees::WorktreeRecord,
    expected_code: &str,
    expected_key: &'static str,
) {
    assert_eq!(rec.classification, WorktreeClassification::SafeMerged);
    assert!(
        rec.reason_codes.iter().any(|c| c == expected_code),
        "expected {expected_code}: {:?}",
        rec.reason_codes
    );
    assert_eq!(worktree_classification_key(rec), Some(expected_key));
}

#[test]
fn proven_inactive_pushed_safe_merged_is_automatic() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + 31 * DAY_SECS);
    assert_activity_key(&rec, "inactivity_proven", SAFE_MERGED_KEY);
    assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Automatic);
}

#[test]
fn exactly_at_threshold_is_proven_inactive() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + 30 * DAY_SECS);
    assert_activity_key(&rec, "inactivity_proven", SAFE_MERGED_KEY);
    assert_eq!(worktree_disposition(&rec), WorktreeDisposition::Automatic);
}

#[test]
fn one_second_inside_threshold_is_recently_active() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + 30 * DAY_SECS - 1);
    assert_activity_key(&rec, "recently_active", SAFE_MERGED_RECENTLY_ACTIVE_KEY);
    assert_eq!(
        worktree_disposition(&rec),
        WorktreeDisposition::SensitiveConfirmation
    );
}

#[test]
fn future_dated_evidence_is_recently_active_never_inactive() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    // Injected now precedes both signals (clock skew): recent.
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS - 1);
    assert_activity_key(&rec, "recently_active", SAFE_MERGED_RECENTLY_ACTIVE_KEY);
}

#[test]
fn recent_committer_time_wins_over_old_index() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS - 40 * DAY_SECS,
            pushed: true,
        },
    );
    // Last activity is the MAX: the fresh committer time governs.
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + DAY_SECS);
    assert_activity_key(&rec, "recently_active", SAFE_MERGED_RECENTLY_ACTIVE_KEY);
}

#[test]
fn recent_index_time_wins_over_old_committer() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS - 40 * DAY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + DAY_SECS);
    assert_activity_key(&rec, "recently_active", SAFE_MERGED_RECENTLY_ACTIVE_KEY);
}

#[test]
fn symlinked_index_is_incomplete_evidence_never_automatic() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: true,
        },
    );
    // Replace the index with a symlink to the moved real index:
    // Git still reads clean state through it, but activity
    // evidence must fail closed (link points are never followed).
    let index = admin_index_path(&repo);
    let moved = index.with_extension("moved");
    std::fs::rename(&index, &moved).expect("move index aside");
    if sweeper_testkit::create_file_symlink(&index, &moved).is_err() {
        std::fs::rename(&moved, &index).expect("restore index");
        return; // Symlink creation unavailable in this environment.
    }
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + 365 * DAY_SECS);
    assert_activity_key(
        &rec,
        "inactivity_unproven",
        SAFE_MERGED_INACTIVITY_UNPROVEN_KEY,
    );
    assert_eq!(
        worktree_disposition(&rec),
        WorktreeDisposition::SensitiveConfirmation
    );
}

#[test]
fn inactive_but_unpushed_stays_sensitive_with_unpushed_code() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let (_repo, linked) = arrange_activity_repo(
        &root,
        &ActivityFixture {
            committer_secs: ACTIVITY_SECS,
            index_secs: ACTIVITY_SECS,
            pushed: false,
        },
    );
    // Proven inactivity alone never suffices: unpushed dominates.
    let rec = discover_linked(&root, &linked, ACTIVITY_SECS + 365 * DAY_SECS);
    assert_activity_key(&rec, "unpushed_commits", SAFE_MERGED_UNPUSHED_KEY);
    assert_eq!(
        worktree_disposition(&rec),
        WorktreeDisposition::SensitiveConfirmation
    );
}
