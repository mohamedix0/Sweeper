//! Access denial, grant revisions, deadlines, and denial auditing
//! tests (#195).

use super::*;

/// Scenario: an unrelated pairing is denied on every handle surface
/// and each denial is audited (4 events).
fn assert_cross_principal_denied_and_audited(store: &JobStore, job_id: &str) {
    // pairing-c is neither owner nor co-owner: every handle surface denies.
    assert_cross_principal_reads_denied(store, job_id);
    assert_cross_principal_mutations_denied(store, job_id);
    assert_eq!(
        audit_events(store, "cross_principal_access_denied", "pairing-c"),
        4
    );
}

/// Scenario: the owner whose grants no longer cover the job scope is
/// denied too (audited), while the local GUI user still sees it.
fn assert_restricted_owner_denied(store: &JobStore, job_id: &str) {
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["developer-caches"],
                projects: &[],
                revision: 0,
            }),
            1600,
        )
        .expect("restrict owner");
    assert_eq!(
        store.get(job_id, Some("pairing-a")).err(),
        Some(JobError::NotFound)
    );
    assert_eq!(audit_events(store, "scope_access_denied", "pairing-a"), 1);
    // The local GUI user (no principal) still sees the job.
    store.get(job_id, None).expect("local user reads any job");
}

#[test]
fn out_of_scope_and_cross_principal_handles_are_denied_and_audited() {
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
    assert_cross_principal_denied_and_audited(&store, &job_id);
    assert_restricted_owner_denied(&store, &job_id);
}

/// Round 2 (#2): a registration carrying an OLDER grant revision than
/// the mirror must be rejected and leave the newer (narrower) scope in
/// place — an older authenticated request cannot restore wider grants.
#[test]
fn stale_grant_revision_cannot_restore_wider_scope() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["user-temp"],
                projects: &[],
                revision: 2,
            }),
            900,
        )
        .expect("register narrow rev2");
    let stale = store.set_principal_scope(
        scope(ScopeCall {
            pairing: "pairing-a",
            roots: &["*"],
            projects: &[],
            revision: 1,
        }),
        901,
    );
    assert_eq!(stale.err(), Some(JobError::NotFound));
    let mirrored = store
        .principal_scope("pairing-a")
        .expect("mirror")
        .expect("registered");
    assert_eq!(mirrored.granted_roots, vec!["user-temp".to_string()]);
    assert_eq!(mirrored.revision, 2);
}

/// Round 2 (#1): deadline-carrying store calls fail immediately on an
/// already-expired original deadline instead of starting a fresh lock
/// budget — the mirror stays untouched.
#[test]
fn expired_deadline_fails_scope_and_lease_lookups_without_mutating() {
    let store = JobStore::new_in_memory();
    let expired = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("instant arithmetic");
    let err = store
        .set_principal_scope_with_deadline(SetPrincipalScopeParams {
            scope: scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["user-temp"],
                projects: &[],
                revision: 0,
            }),
            now: 900,
            lock_deadline: Some(expired),
        })
        .err();
    assert_eq!(err, Some(JobError::PersistFailed));
    assert!(
        store
            .principal_scope("pairing-a")
            .expect("mirror read")
            .is_none(),
        "expired-deadline registration must not persist a scope"
    );
    let err = store
        .job_leases_with_deadline(LeaseLookupQuery {
            job_id: "job-x",
            pairing_id: Some("pairing-a"),
            now: 1000,
            lock_deadline: Some(expired),
        })
        .err();
    assert_eq!(err, Some(JobError::PersistFailed));
}

/// Capture pairing-a's denial for `job_id` inside one locked section,
/// exactly as get/report do.
fn capture_denial_for(store: &JobStore, job_id: &str) -> super::super::CapturedDenial {
    let captured = store
        .with_locked_state(
            super::super::super::store::LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(capture_denial(state, job_id, "pairing-a")), false),
        )
        .expect("capture transaction")
        .expect("denial captured");
    assert_eq!(captured.event, "scope_access_denied");
    captured
}

/// Round 2 (#6): a denial captured at the original visibility check is
/// audited verbatim even after a grant refresh makes the job visible
/// before the audit write — the audit never re-checks visibility.
#[test]
fn captured_denial_audits_original_classification_after_grants_widen() {
    let store = JobStore::new_in_memory();
    // The job is created while pairing-a is unrestricted, then the
    // operator narrows its grants to exclude the job's profile.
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
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["developer-caches"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("narrow scope a");
    let captured = capture_denial_for(&store, &job_id);
    // The operator widens the grants before the audit write lands.
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            950,
        )
        .expect("widened scope");
    store.audit_captured_denial(&captured, None);
    assert_eq!(audit_events(&store, "scope_access_denied", "pairing-a"), 1);
}

/// Round 3 (#2593): the conflict lookup itself captures and audits
/// denials — a scope change landing after the earlier status lookup
/// must not leave this branch's denial unaudited.
#[test]
fn conflict_lookup_denial_is_audited() {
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
    assert_eq!(
        store.job_conflicts(&job_id, Some("pairing-b")).err(),
        Some(JobError::NotFound),
        "unrelated pairing reads conflicts as NotFound"
    );
    assert_eq!(
        audit_events(&store, "cross_principal_access_denied", "pairing-b"),
        1
    );

    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["developer-caches"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("narrow owner scope");
    assert_eq!(
        store.job_conflicts(&job_id, Some("pairing-a")).err(),
        Some(JobError::NotFound),
        "out-of-scope owner reads conflicts as NotFound"
    );
    assert_eq!(audit_events(&store, "scope_access_denied", "pairing-a"), 1);
}
