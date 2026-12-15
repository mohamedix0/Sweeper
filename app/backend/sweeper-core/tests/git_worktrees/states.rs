//! Per-entry states: dirty, locked, prunable, bare, and broken classifications.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn dirty_locked_and_prunable_classifications() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    arrange_dirty_locked_prunable(&root);

    let records = discover(&[&root]);
    assert_eq!(
        find_exact(&records, &root.join("linked-dirty")).classification,
        WorktreeClassification::Dirty
    );
    assert_eq!(
        find_exact(&records, &root.join("linked-locked")).classification,
        WorktreeClassification::Locked
    );
    let gone = find_exact(&records, &root.join("linked-gone"));
    assert_eq!(gone.classification, WorktreeClassification::Prunable);
    assert_eq!(gone.size_bytes, 0, "prunable checkout no longer exists");
    assert!(
        gone.prunable_residue_bytes > 0,
        "stale admin residue under .git/worktrees must be reported separately, got {}",
        gone.prunable_residue_bytes
    );
    assert!(
        gone.prunable_residue_complete,
        "matched admin residue measurement is complete"
    );
}

#[test]
fn prunable_with_overflow_admin_gitdir_reports_residue_incomplete() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    let prunable = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-gonepad",
            branch: "f-gonepad",
            commit: CommitSpec {
                name: "y.txt",
                content: "y\n",
                message: "y",
            },
        },
    );
    std::fs::remove_dir_all(&prunable).expect("remove worktree dir");
    // LF-pad the admin `gitdir` pointer past the 1 MiB read bound
    // (Git still lists the missing checkout as prunable at this
    // size): the admin target becomes unknown, so the residue size
    // is unknown — incomplete, never a complete zero. The checked-out
    // size stays a complete zero, separately from residue completeness.
    let worktrees_dir = repo.join(".git").join("worktrees");
    let admin = std::fs::read_dir(&worktrees_dir)
        .expect("admin worktrees dir")
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("one admin dir");
    let gitdir = admin.join("gitdir");
    let first_line = std::fs::read_to_string(&gitdir).expect("admin gitdir");
    let first_line = first_line.lines().next().expect("gitdir first line");
    let mut padded = format!("{first_line}\n");
    while padded.len() < 1024 * 1024 + 32 {
        padded.push('\n');
    }
    std::fs::write(&gitdir, padded).expect("pad admin gitdir past bound");

    let records = discover(&[&root]);
    let gone = find_exact(&records, &prunable);
    assert_eq!(gone.classification, WorktreeClassification::Prunable);
    assert_eq!(gone.size_bytes, 0, "prunable checkout no longer exists");
    assert!(
        gone.size_complete,
        "checked-out zero is complete, separate from residue completeness"
    );
    assert_eq!(
        gone.prunable_residue_bytes, 0,
        "unmatched unknown admin contributes no measured residue bytes"
    );
    assert!(
        !gone.prunable_residue_complete,
        "unknown-target admin residue must report incomplete, not a complete zero"
    );
}

#[test]
fn bare_repository_and_broken_gitdir_classify() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    git(&root, &["init", "-q", "--bare", "bare.git"]);

    // Broken: a .git file whose gitdir target does not exist.
    let broken = root.join("broken-one");
    std::fs::create_dir_all(&broken).expect("broken dir");
    write_file(
        &broken.join(".git"),
        &format!("gitdir: {}\n", root.join("missing-gitdir").display()),
    );

    let records = discover(&[&root]);
    let bare = find_exact(&records, &root.join("bare.git"));
    assert_eq!(bare.classification, WorktreeClassification::Bare);
    assert_eq!(
        bare.size_bytes, 0,
        "bare object store is never reclaimable size"
    );
    assert_eq!(
        find_exact(&records, &broken).classification,
        WorktreeClassification::Broken
    );
}

#[test]
fn prunable_with_checkout_present_measures_content_not_missing() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
    let repo = init_repo(&root, "repo");
    let linked = add_linked_worktree(
        &root,
        &repo,
        &LinkedSpec {
            dir_name: "linked-nodotgit",
            branch: "f-nodotgit",
            commit: CommitSpec {
                name: "y.txt",
                content: "y-content\n",
                message: "y",
            },
        },
    );
    // Remove only the `.git` file: Git reports prunable (admin gitdir
    // points at a now-missing location) but the checkout and its files
    // still exist, so it is not a missing checkout with zero bytes.
    std::fs::remove_file(linked.join(".git")).expect("remove linked .git file");

    let records = discover(&[&root]);
    let rec = find_exact(&records, &linked);
    assert!(
        !rec.reason_codes.iter().any(|c| c == "worktree_missing"),
        "existing checkout must not be reported missing: {:?}",
        rec.reason_codes
    );
    assert!(
        rec.size_bytes > 0,
        "existing checkout content must be measured, got {}",
        rec.size_bytes
    );
}

#[test]
fn bare_enumeration_truncation_keeps_failure_reason_visible() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    // Single-character fixture segment names keep absolute paths
    // short: the same 512-byte cap also bounds the earlier
    // `rev-parse` call, which prints the bare gitdir TWICE
    // (common dir + absolute git dir). With long segment names on
    // a long temp root that output alone exceeds the cap (a
    // 254-byte bare path yields 515 bytes), discovery fails before
    // the bare repository is ever identified and the enumeration
    // truncation under test is never reached.
    let root = fixture_root(tmp.path(), "r");
    let src = init_repo(&root, "s");
    let bare = root.join("b");
    git(
        &root,
        &[
            "clone",
            "-q",
            "--bare",
            src.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
    );
    // Many linked worktrees outside the discovery root make the
    // porcelain enumeration exceed a small output cap while the
    // 3-line rev-parse output still fits.
    let outside = canonical_stripped(tmp.path()).join("o");
    std::fs::create_dir_all(&outside).expect("outside");
    for i in 0..8 {
        git(
            &bare,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                &format!("f{i}"),
                outside.join(format!("l{i}")).to_str().unwrap(),
                "main",
            ],
        );
    }
    let config = sweeper_core::git_worktrees::GitInspectionConfig {
        max_output_bytes: 512,
        ..sweeper_core::git_worktrees::GitInspectionConfig::default()
    };
    let records = discover_with_config(&[&root], &config);
    let rec = find_exact(&records, &bare);
    assert_ne!(
        rec.classification,
        WorktreeClassification::Bare,
        "failed enumeration must not collapse to a plain Bare record: {:?}",
        rec.reason_codes
    );
    assert!(
        rec.reason_codes.iter().any(|c| c == "evidence_incomplete"),
        "truncation reason must be retained: {:?}",
        rec.reason_codes
    );
    assert!(
        rec.reason_codes.iter().any(|c| c == "bare_repository"),
        "positively-known bare fact must be retained: {:?}",
        rec.reason_codes
    );
    assert!(
        !rec.size_complete,
        "incompletely enumerated bare candidate must not read complete"
    );
}

#[test]
fn lock_reason_with_newline_classifies_locked_not_prunable() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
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
        find_exact(&records, &linked).classification,
        WorktreeClassification::Locked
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
        find_exact(&records, &root.join("huge")).classification,
        WorktreeClassification::Broken
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "oversized .git must not be read whole: {:?}",
        started.elapsed()
    );
}
