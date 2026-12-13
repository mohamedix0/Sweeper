//! Generalized execution lease tests (#195): expiry/reclaim,
//! overlap dimensions, redaction, and indeterminate read-only
//! lookups.

use super::*;

/// Arrange: two completed plans sharing one target root (worktree
/// overlap), pairings a and b, fingerprints distinct.
fn shared_root_completed_jobs(store: &JobStore) -> (String, String) {
    let job1 = completed_job(
        store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        })],
    );
    let job2 = completed_job(
        store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: "fp-other",
        },
        vec![item(ItemCall {
            id: "i2",
            category: "user-temp",
            path: "b.tmp",
            root: "shared-root",
        })],
    );
    (job1, job2)
}

/// Assert pairing-b's claim on `job2` under `exec-2` is blocked by a
/// live overlapping lease.
fn assert_claim_blocked(store: &JobStore, job2: &str, now: u64) {
    let blocked = claim(
        store,
        ClaimCall {
            job_id: job2,
            pairing: "pairing-b",
            key: "exec-2",
            now,
        },
    );
    assert!(
        matches!(blocked, Err(JobError::ExecutionInProgress { .. })),
        "overlapping worktree lease must block: {blocked:?}"
    );
}

#[test]
fn lease_expires_and_expired_lease_is_reclaimable_by_another_plan() {
    let store = JobStore::new_in_memory();
    let (job1, job2) = shared_root_completed_jobs(&store);
    claim(
        &store,
        ClaimCall {
            job_id: &job1,
            pairing: "pairing-a",
            key: "exec-1",
            now: 1000,
        },
    )
    .expect("first claim");
    assert_claim_blocked(&store, &job2, 1001);
    assert_eq!(
        audit_events(&store, "execution_lease_denied", "pairing-b"),
        1
    );
    let leases = store
        .job_leases(&job2, Some("pairing-b"), 1001)
        .expect("leases");
    assert_blocking_worktree_lease(&leases);
    assert_eq!(
        leases[0].expires_at_unix_secs,
        1000 + EXECUTION_LEASE_TTL_SECS
    );
    // Round 2 (#5): expiry alone does NOT reclaim while the owner
    // instance is provably live (this test process claimed it) — a
    // second removal must never overlap a first that may still run.
    let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
    assert_claim_blocked(&store, &job2, late);
    // Once the owner is provably dead (pid/token 0 seam), the expired
    // lease reclaims.
    store.tamper_claim_owner_for_test(0, 0);
    claim(
        &store,
        ClaimCall {
            job_id: &job2,
            pairing: "pairing-b",
            key: "exec-2",
            now: late,
        },
    )
    .expect("expired lease with dead owner reclaimed");
}

/// Arrange for the lease-scope scenarios: pairing-a holds a claimed
/// plan carrying project `proj-x` at item path `a.tmp` under `root-1`.
fn claimed_project_store() -> JobStore {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &["proj-x"],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
    let job1 = completed_job(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "root-1",
        })],
    );
    claim(
        &store,
        ClaimCall {
            job_id: &job1,
            pairing: "pairing-a",
            key: "exec-1",
            now: 1000,
        },
    )
    .expect("first claim");
    store
}

/// Scenario: the same item path under a different root blocks (Item).
fn assert_item_overlap_blocks(store: &JobStore) {
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-b",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope b");
    let item_job = completed_job(
        store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: "fp-item",
        },
        vec![item(ItemCall {
            id: "i2",
            category: "user-temp",
            path: "a.tmp",
            root: "root-2",
        })],
    );
    assert!(
        matches!(
            claim(
                store,
                ClaimCall {
                    job_id: &item_job,
                    pairing: "pairing-b",
                    key: "exec-2",
                    now: 1001
                }
            ),
            Err(JobError::ExecutionInProgress { .. })
        ),
        "same item path must block"
    );
    let item_leases = store
        .job_leases(&item_job, Some("pairing-b"), 1001)
        .expect("item leases");
    assert_eq!(item_leases[0].scope, LeaseScope::Item);
}

/// Scenario: a shared project label blocks (Repository scope) even
/// with disjoint roots.
fn assert_repository_overlap_blocks(store: &JobStore) {
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-c",
                roots: &["*"],
                projects: &["proj-x"],
                revision: 0,
            }),
            900,
        )
        .expect("scope c");
    let repo_job = completed_job(
        store,
        JobCall {
            pairing: "pairing-c",
            fingerprint: "fp-repo",
        },
        vec![item(ItemCall {
            id: "i3",
            category: "user-temp",
            path: "c.tmp",
            root: "root-3",
        })],
    );
    // pairing-c's job snapshot carries proj-x; claim must be denied.
    let denied = claim(
        store,
        ClaimCall {
            job_id: &repo_job,
            pairing: "pairing-c",
            key: "exec-3",
            now: 1001,
        },
    );
    assert!(
        matches!(denied, Err(JobError::ExecutionInProgress { .. })),
        "shared project must block: {denied:?}"
    );
    let repo_leases = store
        .job_leases(&repo_job, Some("pairing-c"), 1001)
        .expect("repo leases");
    assert_eq!(repo_leases[0].scope, LeaseScope::Repository);
}

#[test]
fn lease_scopes_cover_item_and_repository_overlaps() {
    let store = claimed_project_store();
    assert_item_overlap_blocks(&store);
    assert_repository_overlap_blocks(&store);
}

/// Round 2 (#4): a lease on an invisible job is marked not visible so
/// serializers redact its identifiers; a lease on the caller's own
/// visible job stays visible.
#[test]
fn lease_on_invisible_job_is_marked_for_redaction() {
    let store = JobStore::new_in_memory();
    register_wildcard_pairings(&store);
    let job_a = completed_job(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        })],
    );
    let job_b = completed_job(
        &store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: "fp-other",
        },
        vec![item(ItemCall {
            id: "i2",
            category: "user-temp",
            path: "b.tmp",
            root: "shared-root",
        })],
    );
    claim(
        &store,
        ClaimCall {
            job_id: &job_b,
            pairing: "pairing-b",
            key: "exec-b",
            now: 1000,
        },
    )
    .expect("claim b");
    assert_lease_redaction(&store, &job_a);
}

/// Assert pairing-a's lookup redacts b's lease identifiers while the
/// GUI lookup keeps them visible.
fn assert_lease_redaction(store: &JobStore, job_a: &str) {
    let leases = store
        .job_leases(job_a, Some("pairing-a"), 1001)
        .expect("leases");
    assert_eq!(leases.len(), 1);
    assert!(!leases[0].visible, "invisible job lease must be redacted");
    // The GUI (no pairing restriction) sees full lease details.
    let gui_leases = store.job_leases(job_a, None, 1001).expect("gui leases");
    assert!(gui_leases[0].visible, "GUI lease stays visible");
}

/// Round 3 (#2634): a plain in-progress claim whose lease expired
/// with a provably dead owner reclaims on the ORIGINAL-key retry —
/// while unexpired (or live-owner) retries keep failing closed.
#[test]
fn expired_dead_plain_claim_reclaims_on_original_key_retry() {
    let store = JobStore::new_in_memory();
    let job_id = completed_job(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "root-a",
        })],
    );
    let call = |now| {
        claim(
            &store,
            ClaimCall {
                job_id: &job_id,
                pairing: "pairing-a",
                key: "exec-retry",
                now,
            },
        )
    };
    let claimed = call(1000).expect("first claim");
    assert!(matches!(
        claimed,
        crate::jobs::ExecutionClaim::Claimed { .. }
    ));
    let blocked = call(1001);
    assert!(
        matches!(blocked, Err(JobError::ExecutionInProgress { .. })),
        "live original-key claim stays in progress: {blocked:?}"
    );
    store.tamper_claim_owner_for_test(0, 0);
    let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
    let reclaimed = call(late).expect("dead-owner retry reclaims under the same key");
    assert!(matches!(
        reclaimed,
        crate::jobs::ExecutionClaim::Claimed { .. }
    ));
}

/// Run one lease reclamation pass inside a locked section.
fn reclaim_once(store: &JobStore, now: u64) -> bool {
    store
        .with_locked_state(
            super::super::super::store::LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                let moved = super::super::reclaim_expired_leases(
                    state,
                    super::super::LeaseContest {
                        now,
                        contender_pairing: "pairing-b",
                    },
                );
                (Ok(moved), moved)
            },
        )
        .expect("reclaim transaction")
}

/// Round 3 (#2603): one liveness probe drives transition, audit, and
/// the dirty flag together — the reclaim is reported, audited once,
/// and a second pass moves nothing.
#[test]
fn reclaim_expired_leases_audits_and_reports_the_transition() {
    let store = JobStore::new_in_memory();
    let job_id = completed_job(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "root-a",
        })],
    );
    claim(
        &store,
        ClaimCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-1",
            now: 1000,
        },
    )
    .expect("claim");
    store.tamper_claim_owner_for_test(0, 0);
    let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
    assert!(reclaim_once(&store, late), "dead expired lease reclaims");
    assert_eq!(
        audit_events(&store, "execution_lease_expired", "pairing-a"),
        1
    );
    assert!(!reclaim_once(&store, late), "second pass moves nothing");
}

/// Arrange: A holds an item-path lease, B holds a worktree lease, and
/// C overlaps both (item path with A, root with B) but A and B do not
/// overlap each other. Returns the candidate job id.
fn three_way_overlap_candidate(store: &JobStore) -> String {
    let job_a = completed_job(
        store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: "fp-a",
        },
        vec![item(ItemCall {
            id: "i-a",
            category: "user-temp",
            path: "a.tmp",
            root: "root-a",
        })],
    );
    let job_b = completed_job(
        store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: "fp-b",
        },
        vec![item(ItemCall {
            id: "i-b",
            category: "user-temp",
            path: "b.tmp",
            root: "shared-root",
        })],
    );
    claim(
        store,
        ClaimCall {
            job_id: &job_a,
            pairing: "pairing-a",
            key: "exec-a",
            now: 1000,
        },
    )
    .expect("claim a");
    claim(
        store,
        ClaimCall {
            job_id: &job_b,
            pairing: "pairing-b",
            key: "exec-b",
            now: 2000,
        },
    )
    .expect("claim b");
    completed_job(
        store,
        JobCall {
            pairing: "pairing-c",
            fingerprint: "fp-c",
        },
        vec![item(ItemCall {
            id: "i-c",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        })],
    )
}

/// Round 3 (#2618): when the first-ranked blocker (A) is expired with
/// a dead owner, the second, still-live blocker (B) must still deny
/// the claim — proof for one holder never clears another's lease.
#[test]
fn expired_first_blocker_does_not_hide_live_second_blocker() {
    let store = JobStore::new_in_memory();
    let candidate = three_way_overlap_candidate(&store);
    store.tamper_claim_owner_for_test(0, 0);
    // A (claimed 1000) is expired at 2801; B (claimed 2000) is not.
    let denied = claim(
        &store,
        ClaimCall {
            job_id: &candidate,
            pairing: "pairing-c",
            key: "exec-c",
            now: 1000 + EXECUTION_LEASE_TTL_SECS + 1,
        },
    );
    assert!(
        matches!(denied, Err(JobError::ExecutionInProgress { .. })),
        "second live blocker must still deny: {denied:?}"
    );
}

/// Assert the lease lookup for `candidate` succeeds with exactly one
/// indeterminate (`Unknown`) lease.
fn assert_unknown_lease(store: &JobStore, candidate: &str, pairing: &str) {
    let leases = store
        .job_leases(candidate, Some(pairing), 1001)
        .expect("lookup survives unreadable report");
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].scope, LeaseScope::Unknown);
}

/// Arrange: a file-backed store holding two completed plans on one
/// shared root, pairing-a's lease claimed. Returns the tempdir guard,
/// the metadata path, the store, and the two job ids.
fn indeterminate_lease_store() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    JobStore,
    String,
    String,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("daemon-jobs.json");
    let store = JobStore::with_path(path.clone());
    let job_a = completed_job(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: "fp-a",
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        })],
    );
    let job_b = completed_job(
        &store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: "fp-b",
        },
        vec![item(ItemCall {
            id: "i2",
            category: "user-temp",
            path: "b.tmp",
            root: "shared-root",
        })],
    );
    claim(
        &store,
        ClaimCall {
            job_id: &job_a,
            pairing: "pairing-a",
            key: "exec-a",
            now: 1000,
        },
    )
    .expect("claim a");
    (dir, path, store, job_a, job_b)
}

/// Overwrite one job's items file with malformed content.
fn corrupt_items_file(path: &std::path::Path, job_id: &str) {
    let items_path = JobStore::items_path_for(path, job_id).expect("items path");
    std::fs::write(&items_path, "not-json\n").expect("corrupt items file");
}

/// Round 3 (#2611/#2613): an unreadable candidate or holder report
/// surfaces an indeterminate lease in read-only lookups (never a
/// definitive empty list, never a failed status/report read), while
/// claim admission still fails closed on the same error.
#[test]
fn unreadable_reports_yield_indeterminate_leases_without_failing_lookup() {
    let (_dir, path, store, job_a, job_b) = indeterminate_lease_store();

    // Candidate report unreadable: indeterminate, not empty.
    corrupt_items_file(&path, &job_b);
    assert_unknown_lease(&store, &job_b, "pairing-b");

    // Holder report unreadable: indeterminate; claims fail closed.
    let b_items = JobStore::items_path_for(&path, &job_b).expect("b items path");
    let valid_b = serde_json::to_string(&item(ItemCall {
        id: "i2",
        category: "user-temp",
        path: "b.tmp",
        root: "shared-root",
    }))
    .expect("serialize restored item");
    std::fs::write(&b_items, valid_b).expect("restore candidate items");
    corrupt_items_file(&path, &job_a);
    assert_unknown_lease(&store, &job_b, "pairing-b");
    let denied = claim(
        &store,
        ClaimCall {
            job_id: &job_b,
            pairing: "pairing-b",
            key: "exec-b",
            now: 1002,
        },
    );
    assert_eq!(
        denied.err(),
        Some(JobError::PersistFailed),
        "claim admission fails closed on unreadable holder report"
    );
}
