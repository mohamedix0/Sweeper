use super::super::decisions::{ClaimExecutionParams, DecisionKind, ItemDecisionInput};
use super::super::model::{JobError, JobOutcome, JobProgress, StoredReportItem};
use super::super::profile::profile_by_name;
use super::super::store::JobStore;
use super::{
    capture_denial, item_in_scope, scan_coalesce_key, scope_covers_job, LeaseLookupQuery,
    LeaseScope, PrincipalScope, SetPrincipalScopeParams, EXECUTION_LEASE_TTL_SECS,
};
use crate::jobs::{config_fingerprint, CreateJobParams, FinishJobParams, ReportPageQuery};
use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

/// One principal-scope registration call (keeps string-heavy
/// argument bundles out of helper signatures).
struct ScopeCall<'a> {
    pairing: &'a str,
    roots: &'a [&'a str],
    projects: &'a [&'a str],
    revision: u64,
}

fn scope(call: ScopeCall<'_>) -> PrincipalScope {
    PrincipalScope {
        pairing_id: call.pairing.to_string(),
        granted_roots: call.roots.iter().map(|s| s.to_string()).collect(),
        granted_projects: call.projects.iter().map(|s| s.to_string()).collect(),
        revision: call.revision,
    }
}

/// One report-item fixture call.
struct ItemCall<'a> {
    id: &'a str,
    category: &'a str,
    path: &'a str,
    root: &'a str,
}

fn item(call: ItemCall<'_>) -> StoredReportItem {
    let ItemCall {
        id,
        category,
        path,
        root,
    } = call;
    StoredReportItem {
        item_id: id.to_string(),
        category: category.to_string(),
        label: "Label".to_string(),
        risk: Risk::Safe,
        size_bytes: 10,
        reason_codes: vec!["eligible".to_string()],
        eligible: true,
        local_path: path.to_string(),
        target_root: root.to_string(),
        mtime_unix_secs: None,
        file_identity: None,
    }
}

fn fingerprint() -> String {
    config_fingerprint("full", &SweeperSettings::default())
}

/// One job-creation fixture call (pairing + configuration fingerprint).
struct JobCall<'a> {
    pairing: &'a str,
    fingerprint: &'a str,
}

fn create_active(store: &JobStore, call: JobCall<'_>, now: u64) -> String {
    let JobCall {
        pairing,
        fingerprint,
    } = call;
    let (job, _) = store
        .create_or_existing(CreateJobParams {
            pairing_id: pairing.to_string(),
            principal_name: "Host".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint.to_string(),
            now_unix_secs: now,
        })
        .expect("create job");
    store.mark_running(&job.job_id, now).expect("mark running");
    job.job_id
}

fn finish_completed(store: &JobStore, job_id: &str, items: Vec<StoredReportItem>) {
    store
        .finish(FinishJobParams {
            job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items,
            },
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        })
        .expect("finish job");
}

fn completed_job(store: &JobStore, call: JobCall<'_>, items: Vec<StoredReportItem>) -> String {
    let job_id = create_active(store, call, 1000);
    finish_completed(store, &job_id, items);
    job_id
}

/// One decision-submission attempt against a test store.
struct SubmitCall<'a> {
    job_id: &'a str,
    pairing: &'a str,
    version: u64,
    key: &'a str,
    decisions: Vec<ItemDecisionInput>,
}

fn submit(
    store: &JobStore,
    call: SubmitCall<'_>,
) -> Result<crate::jobs::DecisionSubmissionResult, JobError> {
    store.submit_decisions(crate::jobs::SubmitDecisionsParams {
        job_id: call.job_id,
        pairing_id: call.pairing,
        principal_name: "Host",
        expected_plan_version: call.version,
        idempotency_key: call.key,
        decisions: call.decisions,
        now_unix_secs: 2000,
        lock_deadline: None,
    })
}

fn decide(id: &str, kind: DecisionKind) -> ItemDecisionInput {
    ItemDecisionInput {
        item_id: id.to_string(),
        decision: kind,
    }
}

/// One execution-claim attempt against a test store.
struct ClaimCall<'a> {
    job_id: &'a str,
    pairing: &'a str,
    key: &'a str,
    now: u64,
}

fn claim(store: &JobStore, call: ClaimCall<'_>) -> Result<crate::jobs::ExecutionClaim, JobError> {
    store.claim_execution(ClaimExecutionParams {
        job_id: call.job_id,
        pairing_id: Some(call.pairing),
        expected_plan_version: 1,
        idempotency_key: call.key,
        now_unix_secs: call.now,
        lock_deadline: None,
        settings_read_failed: false,
    })
}

fn audit_events(store: &JobStore, event: &str, pairing: &str) -> usize {
    store
        .audit_trail()
        .expect("audit trail")
        .iter()
        .filter(|record| record.event == event && record.pairing_id == pairing)
        .count()
}

/// Empty and wildcard scopes, and the profile name itself, cover a job.
fn assert_job_scope_granted(job: &super::super::model::StoredJob) {
    assert!(scope_covers_job(
        &scope(ScopeCall {
            pairing: "pairing-a",
            roots: &[],
            projects: &[],
            revision: 0
        }),
        job
    ));
    assert!(scope_covers_job(
        &scope(ScopeCall {
            pairing: "pairing-a",
            roots: &["*"],
            projects: &[],
            revision: 0
        }),
        job
    ));
    assert!(scope_covers_job(
        &scope(ScopeCall {
            pairing: "pairing-a",
            roots: &["full"],
            projects: &[],
            revision: 0
        }),
        job
    ));
}

/// A scope naming a different profile does not cover the job.
fn assert_job_scope_outside(job: &super::super::model::StoredJob) {
    assert!(!scope_covers_job(
        &scope(ScopeCall {
            pairing: "pairing-a",
            roots: &["developer-caches"],
            projects: &[],
            revision: 0
        }),
        job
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
    assert!(item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &[],
            projects: &[],
            revision: 0
        }),
        &temp
    ));
    assert!(item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &["root-a"],
            projects: &[],
            revision: 0
        }),
        &temp
    ));
    assert!(!item_in_scope(
        &scope(ScopeCall {
            pairing: "p",
            roots: &["root-b"],
            projects: &[],
            revision: 0
        }),
        &temp
    ));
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

#[test]
fn cross_principal_coalesce_shares_active_job_and_completed_job_is_not_coalesced() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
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
    let first = create_active(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    let (again, deduped) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: 1002,
        })
        .expect("coalesced start");
    assert!(
        deduped,
        "identical active scan must coalesce across principals"
    );
    assert_eq!(again.job_id, first);
    // The co-principal can now read the shared job.
    store
        .get(&first, Some("pairing-b"))
        .expect("co-owner reads shared job");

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
    let (fresh, deduped_after) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: 1003,
        })
        .expect("post-completion start");
    assert!(!deduped_after, "completed scans are never coalesced");
    assert_ne!(fresh.job_id, first);
}

#[test]
fn differing_fingerprint_and_disjoint_scope_do_not_coalesce() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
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
    let (disjoint, deduped_disjoint) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-c".to_string(),
            principal_name: "Host C".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: 1002,
        })
        .expect("disjoint scope start");
    assert!(!deduped_disjoint, "out-of-scope starts must not coalesce");
    assert_ne!(disjoint.job_id, first);
}

/// Read handles deny an unrelated pairing as `NotFound`.
fn assert_cross_principal_reads_denied(store: &JobStore, job_id: &str) {
    assert_eq!(
        store.get(job_id, Some("pairing-c")).err(),
        Some(JobError::NotFound)
    );
    assert_eq!(
        store
            .report_page_query(ReportPageQuery {
                job_id,
                pairing_id: Some("pairing-c"),
                offset: 0,
                limit: 50,
                lock_deadline: None,
            })
            .err(),
        Some(JobError::NotFound)
    );
}

/// Mutation handles deny an unrelated pairing as `NotFound` too.
fn assert_cross_principal_mutations_denied(store: &JobStore, job_id: &str) {
    assert_eq!(
        submit(
            store,
            SubmitCall {
                job_id,
                pairing: "pairing-c",
                version: 1,
                key: "k-c",
                decisions: vec![decide("i1", DecisionKind::Reject)],
            },
        )
        .err(),
        Some(JobError::NotFound)
    );
    assert_eq!(
        claim(
            store,
            ClaimCall {
                job_id,
                pairing: "pairing-c",
                key: "exec-c",
                now: 1500,
            },
        )
        .err(),
        Some(JobError::NotFound)
    );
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
    // pairing-c is neither owner nor co-owner: every handle surface denies.
    assert_cross_principal_reads_denied(&store, &job_id);
    assert_cross_principal_mutations_denied(&store, &job_id);
    assert_eq!(
        audit_events(&store, "cross_principal_access_denied", "pairing-c"),
        4
    );

    // The owner whose grants no longer cover the job scope is denied too.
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
        store.get(&job_id, Some("pairing-a")).err(),
        Some(JobError::NotFound)
    );
    assert_eq!(audit_events(&store, "scope_access_denied", "pairing-a"), 1);
    // The local GUI user (no principal) still sees the job.
    store.get(&job_id, None).expect("local user reads any job");
}

/// Arrange: pairing-a starts a scan, pairing-b (grants `full` +
/// `user-temp`) coalesces onto it as co-owner, and the job completes
/// with one in-scope and one out-of-scope item for B.
fn coalesced_two_item_job(store: &JobStore) -> String {
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-b",
                roots: &["full", "user-temp"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope b");
    let job_id = create_active(
        store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: 1002,
        })
        .expect("coalesce as co-owner");
    finish_completed(
        store,
        &job_id,
        vec![
            item(ItemCall {
                id: "i1",
                category: "user-temp",
                path: "a.tmp",
                root: "root-a",
            }),
            item(ItemCall {
                id: "i2",
                category: "gradle-cache",
                path: "b.tmp",
                root: "root-b",
            }),
        ],
    );
    job_id
}

#[test]
fn co_owner_decides_only_in_scope_items_and_reject_wins_across_principals() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    // B's report is filtered to its granted category.
    let page = store
        .report_page_query(ReportPageQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-b"),
            offset: 0,
            limit: 50,
            lock_deadline: None,
        })
        .expect("co-owner report");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].item_id, "i1");
    assert_eq!(page.total_item_count, 1);
    // A approves i1; B rejects i1 (in scope) -> reject wins.
    let approved = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-a",
            version: 1,
            key: "k-a",
            decisions: vec![decide("i1", DecisionKind::Approve)],
        },
    )
    .expect("owner approve");
    assert_eq!(approved.outcomes[0].effective, "approve");
    let rejected = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-b",
            version: 2,
            key: "k-b",
            decisions: vec![decide("i1", DecisionKind::Reject)],
        },
    )
    .expect("co-owner reject");
    assert_eq!(rejected.outcomes[0].effective, "reject");
    // B deciding the out-of-scope item is denied and audited.
    let denied = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-b",
            version: 3,
            key: "k-b2",
            decisions: vec![decide("i2", DecisionKind::Approve)],
        },
    );
    assert_eq!(denied.err(), Some(JobError::InvalidInput));
    assert_eq!(
        audit_events(&store, "decision_denied_out_of_scope", "pairing-b"),
        1
    );
    // The conflict is visible to both principals and the local user.
    let conflicts = store.job_conflicts(&job_id, None).expect("conflicts");
    assert_conflict_identity(&conflicts);
    assert_conflict_kinds_and_pairings(&conflicts);
}

/// The single cross-principal conflict names its item and winner.
fn assert_conflict_identity(conflicts: &[super::ItemConflict]) {
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].item_id, "i1");
    assert_eq!(conflicts[0].effective, "reject");
}

/// The conflict records both deciding kinds and both pairings.
fn assert_conflict_kinds_and_pairings(conflicts: &[super::ItemConflict]) {
    assert!(conflicts[0].kinds.iter().any(|k| k == "approve"));
    assert!(conflicts[0].kinds.iter().any(|k| k == "reject"));
    assert_eq!(conflicts[0].pairings.len(), 2);
}

/// Agent reject and defer each beat an agent approval.
fn assert_agent_blocks_beat_approval(
    approve: &crate::jobs::StoredItemDecision,
    reject: &crate::jobs::StoredItemDecision,
    defer: &crate::jobs::StoredItemDecision,
) {
    use crate::jobs::effective_decision;
    assert_eq!(
        effective_decision(&[approve.clone(), reject.clone()]).label(),
        "reject"
    );
    assert_eq!(
        effective_decision(&[approve.clone(), defer.clone()]).label(),
        "defer"
    );
}

/// A local hold (reject) beats both an agent and a local approval.
fn assert_local_hold_wins(
    agent_approve: &crate::jobs::StoredItemDecision,
    local_approve: &crate::jobs::StoredItemDecision,
    local_hold: &crate::jobs::StoredItemDecision,
) {
    use crate::jobs::effective_decision;
    assert_eq!(
        effective_decision(&[agent_approve.clone(), local_hold.clone()]).label(),
        "reject",
        "local hold wins over agent approval"
    );
    assert_eq!(
        effective_decision(&[local_approve.clone(), local_hold.clone()]).label(),
        "reject",
        "local hold wins even over a local approval"
    );
}

#[test]
fn precedence_matrix_reject_defer_and_local_hold_win_over_approval() {
    use crate::jobs::{effective_decision, DecisionSource, StoredItemDecision};
    let record = |pairing: &str, source: DecisionSource, kind: DecisionKind| StoredItemDecision {
        job_id: "job".to_string(),
        item_id: "item-1".to_string(),
        pairing_id: pairing.to_string(),
        source,
        decision: kind,
        idempotency_key: "k".to_string(),
        submitted_at_unix_secs: 1,
    };
    let approve_a = record("pairing-a", DecisionSource::Agent, DecisionKind::Approve);
    let reject_b = record("pairing-b", DecisionSource::Agent, DecisionKind::Reject);
    let defer_b = record("pairing-b", DecisionSource::Agent, DecisionKind::Defer);
    let local_hold = record(
        "local-user",
        DecisionSource::LocalUser,
        DecisionKind::Reject,
    );
    let local_approve = record(
        "local-user",
        DecisionSource::LocalUser,
        DecisionKind::Approve,
    );
    assert_agent_blocks_beat_approval(&approve_a, &reject_b, &defer_b);
    assert_local_hold_wins(&approve_a, &local_approve, &local_hold);
    // Documented ADR 0007 exception: a local approval beats an agent defer.
    let defer_b2 = record("pairing-b", DecisionSource::Agent, DecisionKind::Defer);
    assert_eq!(
        effective_decision(&[defer_b2, local_approve]).label(),
        "approve_local"
    );
}

/// The one blocking lease is a worktree lease owned by pairing-a.
fn assert_blocking_worktree_lease(leases: &[super::LeaseInfo]) {
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].scope, LeaseScope::Worktree);
    assert_eq!(leases[0].owner_pairing_id, "pairing-a");
}

#[test]
fn lease_expires_and_expired_lease_is_reclaimable_by_another_plan() {
    let store = JobStore::new_in_memory();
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
            root: "shared-root",
        })],
    );
    let job2 = completed_job(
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
            job_id: &job1,
            pairing: "pairing-a",
            key: "exec-1",
            now: 1000,
        },
    )
    .expect("first claim");
    let blocked = claim(
        &store,
        ClaimCall {
            job_id: &job2,
            pairing: "pairing-b",
            key: "exec-2",
            now: 1001,
        },
    );
    assert!(
        matches!(blocked, Err(JobError::ExecutionInProgress { .. })),
        "overlapping worktree lease must block: {blocked:?}"
    );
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
    let still_blocked = claim(
        &store,
        ClaimCall {
            job_id: &job2,
            pairing: "pairing-b",
            key: "exec-2",
            now: late,
        },
    );
    assert!(
        matches!(still_blocked, Err(JobError::ExecutionInProgress { .. })),
        "expired-but-live-owner lease must still block: {still_blocked:?}"
    );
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

/// Round 2 (#6): a denial captured at the original visibility check is
/// audited verbatim even after a grant refresh makes the job visible
/// before the audit write — the audit never re-checks visibility.
#[test]
fn captured_denial_audits_original_classification_after_grants_widen() {
    let store = JobStore::new_in_memory();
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
    // Capture inside one locked section, exactly as get/report do.
    let captured = store
        .with_locked_state(
            super::super::store::LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| (Ok(capture_denial(state, &job_id, "pairing-a")), false),
        )
        .expect("capture transaction")
        .expect("denial captured");
    assert_eq!(captured.event, "scope_access_denied");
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

/// Round 2 (#4): a lease on an invisible job is marked not visible so
/// serializers redact its identifiers; a lease on the caller's own
/// visible job stays visible.
#[test]
fn lease_on_invisible_job_is_marked_for_redaction() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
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
    let leases = store
        .job_leases(&job_a, Some("pairing-a"), 1001)
        .expect("leases");
    assert_eq!(leases.len(), 1);
    assert!(!leases[0].visible, "invisible job lease must be redacted");
    // The GUI (no pairing restriction) sees full lease details.
    let gui_leases = store.job_leases(&job_a, None, 1001).expect("gui leases");
    assert!(gui_leases[0].visible, "GUI lease stays visible");
}

/// Round 2 (#12): the execution decision context applies the CALLER's
/// item scope — a restricted co-owner's context carries only in-scope
/// items (so execution cannot reach out-of-scope items), while the
/// owner/GUI context is complete.
#[test]
fn decision_context_filters_items_to_caller_scope() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["*"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope a");
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-b",
                roots: &["full", "user-temp"],
                projects: &[],
                revision: 0,
            }),
            900,
        )
        .expect("scope b");
    let job_id = create_active(
        &store,
        JobCall {
            pairing: "pairing-a",
            fingerprint: &fingerprint(),
        },
        1000,
    );
    // Admit pairing-b as co-owner straight in metadata via coalesce:
    // start the same scan as pairing-b while it is active.
    let (shared, deduped) = store
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-b".to_string(),
            principal_name: "Host B".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: fingerprint(),
            now_unix_secs: 1001,
        })
        .expect("coalesced start");
    assert!(deduped);
    assert_eq!(shared.job_id, job_id);
    finish_completed(
        &store,
        &job_id,
        vec![
            item(ItemCall {
                id: "i-temp",
                category: "user-temp",
                path: "a.tmp",
                root: "root-a",
            }),
            item(ItemCall {
                id: "i-gradle",
                category: "developer-caches",
                path: "b.tmp",
                root: "root-b",
            }),
        ],
    );
    let coowner = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-b"),
        })
        .expect("co-owner context");
    let ids: Vec<&str> = coowner
        .items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["i-temp"],
        "restricted co-owner sees only in-scope items"
    );
    let owner = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-a"),
        })
        .expect("owner context");
    assert_eq!(owner.items.len(), 2, "owner context is complete");
}
