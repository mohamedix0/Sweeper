//! Generalized execution lease tests (#195), grouped by concern:
//! overlap dimensions, expiry/reclamation, redaction of invisible
//! holders, and unreadable/incomplete report handling. The shared
//! two-completed-jobs arrangement lives in one configurable fixture
//! (`shared_root_completed_jobs`) so every concern arranges the same
//! plans instead of re-stating them.

use super::*;

/// One configurable arrangement: pairing-a's plan and pairing-b's plan
/// under distinct fingerprints, both completed on one shared target
/// root (worktree overlap between them).
fn shared_root_completed_jobs(
    store: &JobStore,
    fingerprint_a: &str,
    fingerprint_b: &str,
) -> (String, String) {
    let job_a = completed_job(
        store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: fingerprint_a,
        },
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        })],
    );
    let job_b = completed_job(
        store,
        JobCall {
            pairing: "pairing-b",
            fingerprint: fingerprint_b,
        },
        vec![item(ItemCall {
            id: "i2",
            category: "user-temp",
            path: "b.tmp",
            root: "shared-root",
        })],
    );
    (job_a, job_b)
}

/// The arrangement pairing-a/b fingerprints most scenarios share.
fn default_shared_root_jobs(store: &JobStore) -> (String, String) {
    let fp_a = fingerprint();
    shared_root_completed_jobs(store, &fp_a, "fp-other")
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

/// Overlap-dimension scenarios: a live lease blocks a contending
/// claim, and the lookup reports each blocking dimension.
mod overlap {
    use super::*;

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
}

/// Expiry and reclamation scenarios: a lease expires into a contention
/// hint (never proof of death), a provably dead owner reclaims, and
/// original-key retries recover the matching record in one probe.
mod reclamation {
    use super::*;

    #[test]
    fn lease_expires_and_expired_lease_is_reclaimable_by_another_plan() {
        let store = JobStore::new_in_memory();
        let (job1, job2) = default_shared_root_jobs(&store);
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
        assert_eq!(
            audit_events(&store, "execution_lease_expired", "pairing-a"),
            1,
            "one probe, one reclaim audit"
        );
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

    /// Round 4 (#195): a co-owner's reclaim audit names the CLAIMING
    /// pairing (the lease owner), never the plan owner.
    #[test]
    fn reclaim_audit_names_claiming_pairing_not_plan_owner() {
        let store = JobStore::new_in_memory();
        let job_id = coalesced_two_item_job(&store);
        claim(
            &store,
            ClaimCall {
                job_id: &job_id,
                pairing: "pairing-b",
                key: "exec-b",
                now: 1000,
            },
        )
        .expect("co-owner claim");
        store.tamper_claim_owner_for_test(0, 0);
        let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
        assert!(reclaim_once(&store, late), "dead expired lease reclaims");
        assert_eq!(
            audit_events(&store, "execution_lease_expired", "pairing-b"),
            1,
            "audit names the claimant"
        );
        assert_eq!(
            audit_events(&store, "execution_lease_expired", "pairing-a"),
            0,
            "audit must not name the plan owner"
        );
    }

    /// Arrange one claimed plan and mark its removal started; when
    /// `checkpoint` is set, outcomes are recorded on the claim too.
    fn removal_started_claim(store: &JobStore, job_id: &str, checkpoint: bool) {
        claim(
            store,
            ClaimCall {
                job_id,
                pairing: "pairing-a",
                key: "exec-retry",
                now: 1000,
            },
        )
        .expect("claim");
        store
            .mark_execution_removal_started(crate::jobs::MarkRemovalStartedParams {
                job_id,
                pairing_id: "pairing-a",
                idempotency_key: "exec-retry",
                lock_deadline: None,
                authorized_item_ids: &["i1".to_string()],
                scope_pairing_id: Some("pairing-a"),
            })
            .expect("mark removal started");
        if checkpoint {
            store
                .record_execution_outcomes(crate::jobs::RecordExecutionOutcomesParams {
                    job_id: job_id.to_string(),
                    pairing_id: "pairing-a".to_string(),
                    idempotency_key: "exec-retry".to_string(),
                    results: vec![crate::jobs::ItemExecutionResult {
                        item_id: "i1".to_string(),
                        status: crate::jobs::ItemOutcomeStatus::Deleted,
                        reason: None,
                    }],
                    lock_deadline: None,
                })
                .expect("checkpoint outcomes");
        }
    }

    /// Arrange one completed single-item plan for pairing-a.
    fn single_item_job(store: &JobStore) -> String {
        completed_job(
            store,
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
        )
    }

    /// Round 4 (#195): an expired dead-owner claim whose removal ran
    /// WITHOUT a checkpoint recovers on the original-key retry as the
    /// terminal `OutcomesUnrecorded` (never a fresh re-run, never a
    /// plain in-progress rejection), audited exactly once.
    #[test]
    fn expired_dead_removal_ran_claim_recovers_as_outcomes_unrecorded() {
        let store = JobStore::new_in_memory();
        let job_id = single_item_job(&store);
        removal_started_claim(&store, &job_id, false);
        store.tamper_claim_owner_for_test(0, 0);
        let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
        let retry = claim(
            &store,
            ClaimCall {
                job_id: &job_id,
                pairing: "pairing-a",
                key: "exec-retry",
                now: late,
            },
        );
        assert!(
            matches!(&retry, Err(JobError::OutcomesUnrecorded)),
            "dead removal-ran retry is terminal, not in-progress: {retry:?}"
        );
        assert_eq!(
            audit_events(&store, "execution_lease_expired", "pairing-a"),
            1,
            "one probe reclaims and audits exactly once"
        );
    }

    /// Round 4 (#195): the same recovery with a checkpoint replays the
    /// preserved outcomes (unfinalized) instead of rejecting the retry.
    #[test]
    fn expired_dead_checkpointed_claim_recovers_as_preserved_replay() {
        let store = JobStore::new_in_memory();
        let job_id = single_item_job(&store);
        removal_started_claim(&store, &job_id, true);
        store.tamper_claim_owner_for_test(0, 0);
        let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
        let retry = claim(
            &store,
            ClaimCall {
                job_id: &job_id,
                pairing: "pairing-a",
                key: "exec-retry",
                now: late,
            },
        )
        .expect("checkpointed retry replays preserved outcomes");
        match retry {
            crate::jobs::ExecutionClaim::Replay {
                results, finalized, ..
            } => {
                assert!(!finalized, "preserved replay is unfinalized");
                assert_eq!(results.len(), 1);
                assert_eq!(results[0].item_id, "i1");
            }
            other => panic!("expected preserved replay, got {other:?}"),
        }
        assert_eq!(
            audit_events(&store, "execution_lease_expired", "pairing-a"),
            1
        );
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
}

/// Redaction scenarios: leases on jobs the contender cannot see are
/// marked for serializer redaction; visible leases keep identifiers.
mod redaction {
    use super::*;

    /// Round 2 (#4): a lease on an invisible job is marked not visible so
    /// serializers redact its identifiers; a lease on the caller's own
    /// visible job stays visible.
    #[test]
    fn lease_on_invisible_job_is_marked_for_redaction() {
        let store = JobStore::new_in_memory();
        register_wildcard_pairings(&store);
        let (job_a, job_b) = default_shared_root_jobs(&store);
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
}

/// Unreadable and incomplete report scenarios: completed jobs with a
/// missing/short committed report stay indeterminate on read-only
/// lookups and fail claim admission closed; unfinished jobs with no
/// retained completion fabricate no overlap warning.
mod unreadable_reports {
    use super::*;

    /// Arrange: a file-backed store holding the shared-root plans,
    /// pairing-a's lease claimed. Returns the tempdir guard, the
    /// metadata path, the store, and the two job ids.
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
        let (job_a, job_b) = shared_root_completed_jobs(&store, "fp-a", "fp-other");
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

    /// Assert the lease lookup for `candidate` succeeds with exactly one
    /// indeterminate (`Unknown`) lease.
    fn assert_unknown_lease(store: &JobStore, candidate: &str, pairing: &str) {
        let leases = store
            .job_leases(candidate, Some(pairing), 1001)
            .expect("lookup survives unreadable report");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].scope, LeaseScope::Unknown);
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

    /// Round 4 (#195): a holder/candidate report that PARSES but is
    /// short of the committed row count is unreadable for lease
    /// purposes — indeterminate read-only, fail-closed admission.
    #[test]
    fn truncated_reports_are_indeterminate_and_fail_admission_closed() {
        let (_dir, path, store, job_a, job_b) = indeterminate_lease_store();
        // Holder report parses cleanly but holds zero of its one
        // committed row.
        let a_items = JobStore::items_path_for(&path, &job_a).expect("a items path");
        std::fs::write(&a_items, "").expect("truncate holder items");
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
            "claim admission fails closed on truncated holder report"
        );
        // Candidate report short: strict admission refuses its slice.
        let valid_a = serde_json::to_string(&item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "shared-root",
        }))
        .expect("serialize restored holder item");
        std::fs::write(&a_items, valid_a).expect("restore holder items");
        let b_items = JobStore::items_path_for(&path, &job_b).expect("b items path");
        std::fs::write(&b_items, "").expect("truncate candidate items");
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
            "claim admission fails closed on truncated candidate report"
        );
    }

    /// Round 4 (#195): an UNFINISHED candidate scan has no retained
    /// completion, so its absent report is not an indeterminate
    /// overlap — read-only lookups emit no lease for it here.
    #[test]
    fn unfinished_candidate_without_report_yields_no_unknown_lease() {
        let (_dir, path, store, _job_a, _job_b) = indeterminate_lease_store();
        let candidate = create_active(
            &store,
            JobCall {
                pairing: "pairing-c",
                fingerprint: "fp-c",
            },
            1000,
        );
        let items_path = JobStore::items_path_for(&path, &candidate).expect("candidate items path");
        // Rename away rather than remove: `remove_file` is Gate-A-banned
        // in this crate; the expected path is equally absent afterwards
        // and the tempdir owns cleanup of the stash.
        if items_path.exists() {
            std::fs::rename(&items_path, items_path.with_extension("stashed"))
                .expect("rename candidate items file away");
        }
        let leases = store
            .job_leases(&candidate, Some("pairing-c"), 1001)
            .expect("lookup survives absent unfinished report");
        assert!(
            leases.is_empty(),
            "unfinished scan must not surface an unknown-scope lease: {leases:?}"
        );
    }

    /// Round 4 (#195): a valid ZERO-item completion passes count
    /// validation and claims normally (empty is not incomplete).
    #[test]
    fn zero_item_completion_passes_lease_admission() {
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            JobCall {
                pairing: "pairing-a",
                fingerprint: &fingerprint(),
            },
            Vec::new(),
        );
        let claimed = claim(
            &store,
            ClaimCall {
                job_id: &job_id,
                pairing: "pairing-a",
                key: "exec-zero",
                now: 1000,
            },
        )
        .expect("zero-item completion claims");
        assert!(matches!(
            claimed,
            crate::jobs::ExecutionClaim::Claimed { .. }
        ));
    }
}
