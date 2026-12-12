//! Discovery reach: multi-root walks, linked worktrees outside roots, bare-root enumeration, candidate caps, and reported sizes.
//! Split from `git_worktrees.rs` (#196 round 9); shared
//! fixture helpers live in [`super::support`].

use super::support::*;
use sweeper_core::git_worktrees::WorktreeClassification;

#[test]
fn reported_size_excludes_shared_object_store() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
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
    let linked = add_linked_worktree(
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
    let main = find_exact(&records, &repo);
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
    let linked_rec = find_exact(&records, &linked);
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
    let linked_outside = add_linked_worktree(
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
    let repo_b = init_repo(&root_b, "repo-b");

    let records = discover(&[&root_a, &root_b]);
    assert_eq!(
        find_exact(&records, &repo_a).classification,
        WorktreeClassification::Main
    );
    assert_eq!(
        find_exact(&records, &repo_b).classification,
        WorktreeClassification::Main
    );
    // Found through repository metadata even though it is under no root.
    let outside_rec = find_exact(&records, &linked_outside);
    assert_eq!(outside_rec.branch.as_deref(), Some("f-out"));
}

#[test]
fn bare_candidate_cap_applies_to_sibling_bare_repositories() {
    if !allow_git() {
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = fixture_root(tmp.path(), "roots");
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
        find_exact(&records, &bare).classification,
        WorktreeClassification::Bare
    );
    let linked_rec = find_exact(&records, &linked);
    assert_eq!(linked_rec.branch.as_deref(), Some("from-bare"));
}
