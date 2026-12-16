//! Multi-agent coordination tests (#195), split by topic into
//! submodules (scope/coalescing, access/auditing, decisions, leases)
//! over the shared arrange/assert helpers below.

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

#[path = "coordination_tests/access_tests.rs"]
mod access_tests;
#[path = "coordination_tests/decision_tests.rs"]
mod decision_tests;
#[path = "coordination_tests/lease_tests.rs"]
mod lease_tests;
#[path = "coordination_tests/scope_tests.rs"]
mod scope_tests;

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

/// Register wildcard (`*`) scopes for pairing-a and pairing-b.
fn register_wildcard_pairings(store: &JobStore) {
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
}

/// Register pairing-a wildcard and pairing-b (`full` + `user-temp`)
/// scopes — the co-owner arrangement most scenarios share.
fn register_full_and_temp_scopes(store: &JobStore) {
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
        worktree_repository_path: None,
        worktree_branch: None,
        worktree_head_oid: None,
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

/// Arrange: pairing-a starts a scan, pairing-b (grants `full` +
/// `user-temp`) coalesces onto it as co-owner, and the job completes
/// with one in-scope and one out-of-scope item for B.
fn coalesced_two_item_job(store: &JobStore) -> String {
    register_full_and_temp_scopes(store);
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

/// The one blocking lease is a worktree lease owned by pairing-a.
fn assert_blocking_worktree_lease(leases: &[super::LeaseInfo]) {
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].scope, LeaseScope::Worktree);
    assert_eq!(leases[0].owner_pairing_id, "pairing-a");
}
