//! Scope coverage and scan coalescing tests (#195).

use super::*;

/// Item-scope coverage: empty scope and the item's own root cover it;
/// a different root does not.
fn assert_item_scope_coverage(temp: &StoredReportItem) {
    assert!(item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &[],
            projects: &[],
            revision: 0
        }),
        temp
    ));
    assert!(item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &["root-a"],
            projects: &[],
            revision: 0
        }),
        temp
    ));
    assert!(!item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &["root-b"],
            projects: &[],
            revision: 0
        }),
        temp
    ));
}

#[test]
fn scope_coverage_empty_is_unrestricted_and_wildcard_covers_all() {
    let store = JobStore::new_in_memory();
    let job_id = create_active(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    let job = store.get(&job_id, None).expect("job");
    assert_job_scope_granted(&job);
    assert_job_scope_outside(&job);
    let temp = item(ItemCall {
        id: "i",
        category: "user-temp",
        path: "a.tmp",
        root: "root-a",
    });
    assert_item_scope_coverage(&temp);
}

#[test]
fn coalesce_key_is_deterministic_and_scope_sensitive() {
    let labels = vec!["C:".to_string(), "configured-locations".to_string()];
    let mut reversed = labels.clone();
    reversed.reverse();
    assert_eq!(
        scan_coalesce_key("full", &labels, "fp"),
        scan_coalesce_key("full", &reversed, "fp"),
        "scope label order must not split the key"
    );
    assert_ne!(
        scan_coalesce_key("full", &labels, "fp"),
        scan_coalesce_key("full", &labels, "other-fp")
    );
    assert_ne!(
        scan_coalesce_key("full", &labels, "fp"),
        scan_coalesce_key("developer-caches", &labels, "fp")
    );
}

/// Pairing-b start of the same profile/configuration at `now`.
fn coalesced_pair_start(store: &JobStore, now: u64) -> (crate::jobs::StoredJob, bool) {
    store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: now,
        })
        .expect("pairing-b start")
}

/// Scenario: an identical active scan coalesces across principals and
/// the co-principal can read the shared job.
fn assert_coalesced_shared(store: &JobStore, first: &str) {
    let (again, deduped) = coalesced_pair_start(store, 1002);
    assert!(
        deduped,
        "identical active scan must coalesce across principals"
    );
    assert_eq!(again.job_id, first);
    // The co-principal can now read the shared job.
    store
        .get(first, Some("pairing-b"))
        .expect("co-owner reads shared job");
}

/// Scenario: after completion the same start is a fresh job.
fn assert_completed_not_coalesced(store: &JobStore, first: &str) {
    let (fresh, deduped_after) = coalesced_pair_start(store, 1003);
    assert!(!deduped_after, "completed scans are never coalesced");
    assert_ne!(fresh.job_id, first);
}

#[test]
fn cross_principal_coalesce_shares_active_job_and_completed_job_is_not_coalesced() {
    let store = JobStore::new_in_memory();
    register_wildcard_pairings(&store);
    let first = create_active(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    assert_coalesced_shared(&store, &first);

    finish_completed(
        &store,
        &first,
        vec![item(ItemCall {
            id: "i1",
            category: "user-temp",
            path: "a.tmp",
            root: "root-a",
        })],
    );
    assert_completed_not_coalesced(&store, &first);
}

/// Scenario: a different configuration fingerprint never coalesces.
fn assert_different_fingerprint_starts_fresh(store: &JobStore, first: &str) {
    let (other_fp, deduped) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: "different-fingerprint".to_string(),
            now_unix_secs: 1001,
        })
        .expect("different fingerprint start");
    assert!(!deduped);
    assert_ne!(other_fp.job_id, first);
}

/// Scenario: a caller whose current grants do not cover the profile
/// is denied inside the store transaction (#195 round 3) — it can
/// neither coalesce onto nor freshly start the scan.
fn assert_disjoint_scope_start_denied(store: &JobStore) {
    let denied = store.create_or_existing(CreateJobParams {
        pairing_id: "pairing-c".to_string(),
        principal_name: "Host C".to_string(),
        profile: profile_by_name("full").expect("full profile"),
        fingerprint: fingerprint(),
        now_unix_secs: 1002,
    });
    assert_eq!(denied.err(), Some(JobError::NotFound));
}

#[test]
fn differing_fingerprint_and_disjoint_scope_do_not_coalesce() {
    let store = JobStore::new_in_memory();
    register_wildcard_pairings(&store);
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-c",
                roots: &["developer-caches"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope c");
    let first = create_active(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    assert_different_fingerprint_starts_fresh(&store, &first);
    assert_disjoint_scope_start_denied(&store);
}

/// Round 3 (#2587): the store re-checks CURRENT profile coverage in
/// the create transaction — a narrowed mirror denies a fresh start
/// the service-side check admitted moments earlier, and a covering
/// revision admits it again.
#[test]
fn current_grant_gates_create_inside_the_store_transaction() {
    let store = JobStore::new_in_memory();
    let params = |now| CreateJobParams {
        pairing_id: "pairing-x".to_string(),
        principal_name: "Host".to_string(),
        profile: profile_by_name("full").expect("full profile"),
        fingerprint: fingerprint(),
        now_unix_secs: now,
    };
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-x",
                roots: &["developer-caches"],
                projects: &[],
                revision: 1,
            }),
            900,
        )
        .expect("register narrow rev1");
    assert_eq!(
        store.create_or_existing(params(1000)).err(),
        Some(JobError::NotFound),
        "grant without profile coverage must deny inside the store"
    );

    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-x",
                roots: &["full"],
                projects: &[],
                revision: 2,
            }),
            901,
        )
        .expect("register covering rev2");
    let (job, deduped) = store
        .create_or_existing(params(1002))
        .expect("covering grant admits the start");
    assert!(!deduped);
    assert_eq!(job.pairing_id, "pairing-x");
}
