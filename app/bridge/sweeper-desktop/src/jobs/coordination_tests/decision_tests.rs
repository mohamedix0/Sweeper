//! Decision submission, precedence, execution-context scope, and
//! caller-scoped idempotency tests (#195).

use super::*;

/// Scenario: B's report is filtered to its granted category.
fn assert_coowner_report_filtered(store: &JobStore, job_id: &str) {
    let page = store
        .report_page_query(ReportPageQuery {
            job_id,
            pairing_id: Some("pairing-b"),
            offset: 0,
            limit: 50,
            lock_deadline: None,
        })
        .expect("co-owner report");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].item_id, "i1");
    assert_eq!(page.total_item_count, 1);
}

/// Scenario: A approves i1, B rejects i1 (in scope) — reject wins.
fn assert_reject_wins_across_principals(store: &JobStore, job_id: &str) {
    let approved = submit(
        store,
        SubmitCall {
            job_id,
            pairing: "pairing-a",
            version: 1,
            key: "k-a",
            decisions: vec![decide("i1", DecisionKind::Approve)],
        },
    )
    .expect("owner approve");
    assert_eq!(approved.outcomes[0].effective, "approve");
    let rejected = submit(
        store,
        SubmitCall {
            job_id,
            pairing: "pairing-b",
            version: 2,
            key: "k-b",
            decisions: vec![decide("i1", DecisionKind::Reject)],
        },
    )
    .expect("co-owner reject");
    assert_eq!(rejected.outcomes[0].effective, "reject");
}

/// Scenario: B deciding the out-of-scope item is denied and audited.
fn assert_out_of_scope_decision_denied(store: &JobStore, job_id: &str) {
    let denied = submit(
        store,
        SubmitCall {
            job_id,
            pairing: "pairing-b",
            version: 3,
            key: "k-b2",
            decisions: vec![decide("i2", DecisionKind::Approve)],
        },
    );
    assert_eq!(denied.err(), Some(JobError::InvalidInput));
    assert_eq!(
        audit_events(store, "decision_denied_out_of_scope", "pairing-b"),
        1
    );
}

#[test]
fn co_owner_decides_only_in_scope_items_and_reject_wins_across_principals() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    assert_coowner_report_filtered(&store, &job_id);
    assert_reject_wins_across_principals(&store, &job_id);
    assert_out_of_scope_decision_denied(&store, &job_id);
    // The conflict is visible to both principals and the local user.
    let conflicts = store.job_conflicts(&job_id, None).expect("conflicts");
    assert_conflict_identity(&conflicts);
    assert_conflict_kinds_and_pairings(&conflicts);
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

/// Arrange: pairing-a's active scan coalesces pairing-b as co-owner
/// and completes with one in-scope and one out-of-scope item for B.
fn coowner_scoped_job(store: &JobStore) -> String {
    register_full_and_temp_scopes(store);
    let job_id = create_active(
        store,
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
        store,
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
    job_id
}

/// Assert the co-owner context is caller-filtered and the owner's is
/// complete.
fn assert_context_scopes(store: &JobStore, job_id: &str) {
    let coowner = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id,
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
            job_id,
            pairing_id: Some("pairing-a"),
        })
        .expect("owner context");
    assert_eq!(owner.items.len(), 2, "owner context is complete");
}

/// Round 2 (#12): the execution decision context applies the CALLER's
/// item scope — a restricted co-owner's context carries only in-scope
/// items (so execution cannot reach out-of-scope items), while the
/// owner/GUI context is complete.
#[test]
fn decision_context_filters_items_to_caller_scope() {
    let store = JobStore::new_in_memory();
    let job_id = coowner_scoped_job(&store);
    assert_context_scopes(&store, &job_id);
}

/// Round 3 (#2589): version and conflicts are read from one locked
/// snapshot, so the reported version matches the conflicts it carries.
#[test]
fn conflicts_and_version_come_from_one_snapshot() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    submit(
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
    submit(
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
    let (version, conflicts) = store
        .job_conflicts_and_version_with_deadline(super::super::ConflictsLookupQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-b"),
            lock_deadline: None,
        })
        .expect("combined snapshot");
    assert_eq!(version, 3);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].item_id, "i1");
}

/// Round 3 (#2622): pending-approval creation judges trust under the
/// PLAN OWNER's policy (the identity execution evaluates), not the
/// submitting co-owner's — and still creates the pending when the
/// owner's policy requires confirmation.
#[test]
fn pending_approval_uses_plan_owner_trust_policy() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    store
        .replace_trust_rules(
            vec![crate::jobs::TrustRule {
                pairing_id: "pairing-a".to_string(),
                category: "user-temp".to_string(),
                risk: "*".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            1500,
        )
        .expect("owner trust rules");
    let submitted = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-b",
            version: 1,
            key: "k-owner-trust",
            decisions: vec![decide("i1", DecisionKind::Approve)],
        },
    )
    .expect("co-owner approve");
    assert_eq!(submitted.outcomes[0].effective, "approve");
    let context = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-b"),
        })
        .expect("co-owner context");
    assert!(
        context.pending_notifications.is_empty(),
        "owner-allowed approval needs no pending notification"
    );

    store
        .replace_trust_rules(vec![], 1600)
        .expect("clear trust rules");
    submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-b",
            version: 2,
            key: "k-owner-trust-2",
            decisions: vec![decide("i1", DecisionKind::Approve)],
        },
    )
    .expect("second co-owner approve");
    let context = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-b"),
        })
        .expect("co-owner context after clear");
    assert_eq!(
        context.pending_notifications.len(),
        1,
        "owner policy requiring confirmation still creates the pending"
    );
}

/// Round 3 (#2627): an exact-key decision replay passes through the
/// caller's CURRENT item grants — outcomes for items the current
/// grant excludes are not returned, and the recorded version is
/// untouched.
#[test]
fn decision_replay_filters_outcomes_to_current_grants() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    let decisions = || {
        vec![
            decide("i1", DecisionKind::Approve),
            decide("i2", DecisionKind::Approve),
        ]
    };
    let first = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-a",
            version: 1,
            key: "k-replay",
            decisions: decisions(),
        },
    )
    .expect("owner submit");
    assert!(!first.replayed);
    assert_eq!(first.outcomes.len(), 2);

    // The job stays visible (profile `full` granted) and i1 stays in
    // scope (`user-temp`), but i2 (gradle-cache at root-b) falls out.
    store
        .set_principal_scope(
            scope(ScopeCall {
                pairing: "pairing-a",
                roots: &["full", "user-temp"],
                projects: &[],
                revision: 1,
            }),
            1600,
        )
        .expect("narrow owner grants");
    let replay = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-a",
            version: 999,
            key: "k-replay",
            decisions: decisions(),
        },
    )
    .expect("exact-key replay");
    assert!(replay.replayed);
    assert_eq!(replay.plan_version, first.plan_version);
    assert_eq!(replay.outcomes.len(), 1);
    assert_eq!(replay.outcomes[0].item_id, "i1");
}

/// Complete one claim under `pairing` with deleted results for the
/// given items (the execution settlement the claim path records).
fn complete_claim(
    store: &JobStore,
    job_id: &str,
    pairing: &str,
    key: &str,
    result_ids: &[&str],
    now: u64,
) {
    store
        .complete_execution(crate::jobs::CompleteExecutionParams {
            job_id: job_id.to_string(),
            pairing_id: pairing.to_string(),
            idempotency_key: key.to_string(),
            results: result_ids
                .iter()
                .map(|id| crate::jobs::ItemExecutionResult {
                    item_id: id.to_string(),
                    status: crate::jobs::ItemOutcomeStatus::Deleted,
                    reason: None,
                })
                .collect(),
            now_unix_secs: now,
            lock_deadline: None,
        })
        .expect("complete claim");
}

/// Claim `job_id` as `pairing` under `key` at the current version.
fn claim_at_version(
    store: &JobStore,
    job_id: &str,
    pairing: &str,
    key: &str,
    version: u64,
    now: u64,
) -> Result<crate::jobs::ExecutionClaim, JobError> {
    store.claim_execution(crate::jobs::ClaimExecutionParams {
        job_id,
        pairing_id: Some(pairing),
        expected_plan_version: version,
        idempotency_key: key,
        now_unix_secs: now,
        lock_deadline: None,
        settings_read_failed: false,
    })
}

/// Round 3 (#2619): execution idempotency is scoped to the executing
/// CALLER — the owner presenting the co-owner's completed key gets a
/// fresh claim (full item set), while each caller replays its own
/// recorded results under that key.
#[test]
fn execution_idempotency_is_scoped_to_the_caller() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    let claimed_b = claim_at_version(&store, &job_id, "pairing-b", "exec-shared", 1, 2000)
        .expect("co-owner claim");
    assert!(matches!(
        claimed_b,
        crate::jobs::ExecutionClaim::Claimed { .. }
    ));
    complete_claim(&store, &job_id, "pairing-b", "exec-shared", &["i1"], 2001);

    let version = store.plan_version(&job_id).expect("version after b");
    let claimed_a = claim_at_version(&store, &job_id, "pairing-a", "exec-shared", version, 2002)
        .expect("owner claim must not replay the co-owner record");
    assert!(
        matches!(claimed_a, crate::jobs::ExecutionClaim::Claimed { .. }),
        "owner gets a fresh evaluation, got {claimed_a:?}"
    );
    complete_claim(
        &store,
        &job_id,
        "pairing-a",
        "exec-shared",
        &["i1", "i2"],
        2003,
    );

    let replay_a = claim_at_version(&store, &job_id, "pairing-a", "exec-shared", version, 2004)
        .expect("owner replay");
    match replay_a {
        crate::jobs::ExecutionClaim::Replay {
            results,
            pairing_id,
            ..
        } => {
            assert_eq!(results.len(), 2);
            assert_eq!(pairing_id, "pairing-a");
        }
        other => panic!("expected owner replay, got {other:?}"),
    }
    let replay_b = claim_at_version(&store, &job_id, "pairing-b", "exec-shared", version, 2005)
        .expect("co-owner replay");
    match replay_b {
        crate::jobs::ExecutionClaim::Replay {
            results,
            pairing_id,
            ..
        } => {
            assert_eq!(results.len(), 1);
            assert_eq!(pairing_id, "pairing-b");
        }
        other => panic!("expected co-owner replay, got {other:?}"),
    }
}
