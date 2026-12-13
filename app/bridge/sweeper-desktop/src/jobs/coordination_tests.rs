use super::super::decisions::{ClaimExecutionParams, DecisionKind, ItemDecisionInput};
use super::super::model::{JobError, JobOutcome, JobProgress, StoredReportItem};
use super::super::profile::profile_by_name;
use super::super::store::JobStore;
use super::{
    item_in_scope, scan_coalesce_key, scope_covers_job, LeaseScope, PrincipalScope,
    EXECUTION_LEASE_TTL_SECS,
};
use crate::jobs::{config_fingerprint, CreateJobParams, FinishJobParams, ReportPageQuery};
use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

fn scope(pairing: &str, roots: &[&str], projects: &[&str]) -> PrincipalScope {
    PrincipalScope {
        pairing_id: pairing.to_string(),
        granted_roots: roots.iter().map(|s| s.to_string()).collect(),
        granted_projects: projects.iter().map(|s| s.to_string()).collect(),
    }
}

fn item(id: &str, category: &str, path: &str, root: &str) -> StoredReportItem {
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

fn create_active(store: &JobStore, pairing: &str, fingerprint: &str, now: u64) -> String {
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

fn completed_job(
    store: &JobStore,
    pairing: &str,
    fingerprint: &str,
    items: Vec<StoredReportItem>,
) -> String {
    let job_id = create_active(store, pairing, fingerprint, 1000);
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
    assert!(scope_covers_job(&scope("pairing-a", &[], &[]), job));
    assert!(scope_covers_job(&scope("pairing-a", &["*"], &[]), job));
    assert!(scope_covers_job(&scope("pairing-a", &["full"], &[]), job));
}

/// A scope naming a different profile does not cover the job.
fn assert_job_scope_outside(job: &super::super::model::StoredJob) {
    assert!(!scope_covers_job(
        &scope("pairing-a", &["developer-caches"], &[]),
        job
    ));
}

#[test]
fn scope_coverage_empty_is_unrestricted_and_wildcard_covers_all() {
    let store = JobStore::new_in_memory();
    let job_id = create_active(&store, "pairing-a", &fingerprint(), 1000);
    let job = store.get(&job_id, None).expect("job");
    assert_job_scope_granted(&job);
    assert_job_scope_outside(&job);
    let temp = item("i", "user-temp", "a.tmp", "root-a");
    assert!(item_in_scope(&scope("p", &[], &[]), &temp));
    assert!(item_in_scope(&scope("p", &["root-a"], &[]), &temp));
    assert!(!item_in_scope(&scope("p", &["root-b"], &[]), &temp));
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
        .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
        .expect("scope a");
    store
        .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
        .expect("scope b");
    let first = create_active(&store, "pairing-a", &fingerprint(), 1000);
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
        vec![item("i1", "user-temp", "a.tmp", "root-a")],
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
        .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
        .expect("scope a");
    store
        .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
        .expect("scope b");
    store
        .set_principal_scope(scope("pairing-c", &["developer-caches"], &[]), 900)
        .expect("scope c");
    let first = create_active(&store, "pairing-a", &fingerprint(), 1000);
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
        "pairing-a",
        &fingerprint(),
        vec![item("i1", "user-temp", "a.tmp", "root-a")],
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
        .set_principal_scope(scope("pairing-a", &["developer-caches"], &[]), 1600)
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
        .set_principal_scope(scope("pairing-a", &["*"], &[]), 900)
        .expect("scope a");
    store
        .set_principal_scope(scope("pairing-b", &["full", "user-temp"], &[]), 900)
        .expect("scope b");
    let job_id = create_active(store, "pairing-a", &fingerprint(), 1000);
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
            item("i1", "user-temp", "a.tmp", "root-a"),
            item("i2", "gradle-cache", "b.tmp", "root-b"),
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
        "pairing-a",
        &fingerprint(),
        vec![item("i1", "user-temp", "a.tmp", "shared-root")],
    );
    let job2 = completed_job(
        &store,
        "pairing-b",
        "fp-other",
        vec![item("i2", "user-temp", "b.tmp", "shared-root")],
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
    // After expiry the first lease no longer blocks.
    let late = 1000 + EXECUTION_LEASE_TTL_SECS + 1;
    claim(
        &store,
        ClaimCall {
            job_id: &job2,
            pairing: "pairing-b",
            key: "exec-2",
            now: late,
        },
    )
    .expect("expired lease reclaimed");
}

#[test]
fn lease_scopes_cover_item_and_repository_overlaps() {
    let store = JobStore::new_in_memory();
    store
        .set_principal_scope(scope("pairing-a", &["*"], &["proj-x"]), 900)
        .expect("scope a");
    let job1 = completed_job(
        &store,
        "pairing-a",
        &fingerprint(),
        vec![item("i1", "user-temp", "a.tmp", "root-1")],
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
    // Same item path under a different root: Item scope blocks.
    store
        .set_principal_scope(scope("pairing-b", &["*"], &[]), 900)
        .expect("scope b");
    let item_job = completed_job(
        &store,
        "pairing-b",
        "fp-item",
        vec![item("i2", "user-temp", "a.tmp", "root-2")],
    );
    assert!(
        matches!(
            claim(
                &store,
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
    // Shared project label: Repository scope blocks even with disjoint roots.
    store
        .set_principal_scope(scope("pairing-c", &["*"], &["proj-x"]), 900)
        .expect("scope c");
    let repo_job = completed_job(
        &store,
        "pairing-c",
        "fp-repo",
        vec![item("i3", "user-temp", "c.tmp", "root-3")],
    );
    // pairing-c's job snapshot carries proj-x; claim must be denied.
    let denied = claim(
        &store,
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
