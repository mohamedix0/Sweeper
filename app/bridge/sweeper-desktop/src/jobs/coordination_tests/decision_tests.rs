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
            lock_deadline: None,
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
            lock_deadline: None,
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
            lock_deadline: None,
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
            lock_deadline: None,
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

/// One claim-completion call (keeps the string-heavy bundle named).
struct CompleteClaimCall<'a> {
    job_id: &'a str,
    pairing: &'a str,
    key: &'a str,
    result_ids: &'a [&'a str],
    now: u64,
}

/// Complete one claim under `pairing` with deleted results for the
/// given items (the execution settlement the claim path records).
fn complete_claim(store: &JobStore, call: CompleteClaimCall<'_>) {
    store
        .complete_execution(crate::jobs::CompleteExecutionParams {
            job_id: call.job_id.to_string(),
            pairing_id: call.pairing.to_string(),
            idempotency_key: call.key.to_string(),
            results: call
                .result_ids
                .iter()
                .map(|id| crate::jobs::ItemExecutionResult {
                    item_id: id.to_string(),
                    status: crate::jobs::ItemOutcomeStatus::Deleted,
                    reason: None,
                })
                .collect(),
            now_unix_secs: call.now,
            lock_deadline: None,
        })
        .expect("complete claim");
}

/// One version-pinned claim call.
struct ClaimVersionCall<'a> {
    job_id: &'a str,
    pairing: &'a str,
    key: &'a str,
    version: u64,
    now: u64,
}

/// Claim `job_id` as `pairing` under `key` at the given version.
fn claim_at_version(
    store: &JobStore,
    call: ClaimVersionCall<'_>,
) -> Result<crate::jobs::ExecutionClaim, JobError> {
    store.claim_execution(crate::jobs::ClaimExecutionParams {
        job_id: call.job_id,
        pairing_id: Some(call.pairing),
        expected_plan_version: call.version,
        idempotency_key: call.key,
        now_unix_secs: call.now,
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
    let claimed_b = claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-b",
            key: "exec-shared",
            version: 1,
            now: 2000,
        },
    )
    .expect("co-owner claim");
    assert!(matches!(
        claimed_b,
        crate::jobs::ExecutionClaim::Claimed { .. }
    ));
    complete_claim(
        &store,
        CompleteClaimCall {
            job_id: &job_id,
            pairing: "pairing-b",
            key: "exec-shared",
            result_ids: &["i1"],
            now: 2001,
        },
    );

    let version = store.plan_version(&job_id).expect("version after b");
    let claimed_a = claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-shared",
            version,
            now: 2002,
        },
    )
    .expect("owner claim must not replay the co-owner record");
    assert!(
        matches!(claimed_a, crate::jobs::ExecutionClaim::Claimed { .. }),
        "owner gets a fresh evaluation, got {claimed_a:?}"
    );
    complete_claim(
        &store,
        CompleteClaimCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-shared",
            result_ids: &["i1", "i2"],
            now: 2003,
        },
    );

    let replay_a = claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-shared",
            version,
            now: 2004,
        },
    )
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
    let replay_b = claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-b",
            key: "exec-shared",
            version,
            now: 2005,
        },
    )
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

/// Round 4 (#195): a restricted decision replay rejects an INCOMPLETE
/// report (loaded rows short of the committed count) instead of
/// returning a partial outcome subset — grant filtering and missing
/// rows must never be indistinguishable.
#[test]
fn decision_replay_rejects_incomplete_report() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    let decisions = || {
        vec![
            decide("i1", DecisionKind::Approve),
            decide("i2", DecisionKind::Approve),
        ]
    };
    submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-a",
            version: 1,
            key: "k-incomplete",
            decisions: decisions(),
        },
    )
    .expect("owner submit");
    // Restrict A like the filtered-replay scenario, then simulate a
    // report that parses but is missing the i2 row (committed count 2).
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
    drop_one_report_item(&store, &job_id, "i2");
    let replay = submit(
        &store,
        SubmitCall {
            job_id: &job_id,
            pairing: "pairing-a",
            version: 999,
            key: "k-incomplete",
            decisions: decisions(),
        },
    );
    assert_eq!(
        replay.err(),
        Some(JobError::PersistFailed),
        "incomplete report must reject the replay, never filter silently"
    );
}

/// Remove one item row from the stored report, simulating a truncated
/// items file whose remaining rows still parse.
fn drop_one_report_item(store: &JobStore, job_id: &str, item_id: &str) {
    store
        .with_locked_state(
            crate::jobs::store::LockedStateContext {
                exclusive: true,
                lock_deadline: None,
            },
            |state| {
                if let Some(items) = state.items_by_job.get_mut(job_id) {
                    items.retain(|item| item.item_id != item_id);
                }
                (Ok(()), true)
            },
        )
        .expect("tamper report rows");
}

/// Round 4 (#195): replay reads and retained-denial recovery wait on
/// the caller's ORIGINAL deadline — an expired deadline fails closed
/// and leaves retained denials queued; a live deadline flushes them.
#[test]
fn replay_reads_and_denial_recovery_honor_original_deadline() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    store.retain_denial(crate::jobs::coordination::CapturedDenial {
        job_id: job_id.clone(),
        pairing_id: "pairing-b".to_string(),
        event: "scope_access_denied",
        now: 1700,
        clear_generation: 0,
    });
    assert_eq!(store.retained_denial_count(), 1);
    let expired = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(1))
        .expect("past instant");
    let context = |deadline| {
        store.decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-a"),
            lock_deadline: deadline,
        })
    };
    assert_eq!(context(Some(expired)).err(), Some(JobError::PersistFailed));
    assert_eq!(
        store
            .replay_needs_item_filter(&job_id, "pairing-a", Some(expired))
            .err(),
        Some(JobError::PersistFailed)
    );
    assert_eq!(
        store.retained_denial_count(),
        1,
        "expired deadline must leave retained denials queued"
    );
    context(None).expect("context under live deadline");
    assert_eq!(store.retained_denial_count(), 0, "live deadline flushes");
    assert_eq!(
        audit_events(&store, "scope_access_denied", "pairing-b"),
        1,
        "flushed denial lands in the audit trail"
    );
}

/// Round 4 (#195 nitpick): the removal-start marker revalidates the
/// authorized item set DIRECTLY — narrowing grants after the claim
/// (job still visible, item scope shrunk) fails `StalePlan` and
/// leaves the removal marker unset, even with no snapshot re-check.
#[test]
fn removal_start_marker_revalidates_authorized_items() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-marker",
            version: 1,
            now: 2000,
        },
    )
    .expect("owner claim");
    let context = store
        .decision_context(crate::jobs::DecisionContextQuery {
            job_id: &job_id,
            pairing_id: Some("pairing-a"),
            lock_deadline: None,
        })
        .expect("snapshot context");
    let authorized: Vec<String> = context
        .items
        .iter()
        .map(|item| item.item_id.clone())
        .collect();
    assert_eq!(authorized.len(), 2);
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
    let marked = store.mark_execution_removal_started(crate::jobs::MarkRemovalStartedParams {
        job_id: &job_id,
        pairing_id: "pairing-a",
        idempotency_key: "exec-marker",
        lock_deadline: None,
        authorized_item_ids: &authorized,
        scope_pairing_id: Some("pairing-a"),
    });
    assert_eq!(
        marked.err(),
        Some(JobError::StalePlan { current_version: 1 }),
        "narrowed authorization must fail the marker as stale"
    );
    assert!(
        !removal_marker_set(&store, &job_id),
        "removal marker must remain unset"
    );
}

/// Whether any execution record for `job_id` carries the removal marker.
fn removal_marker_set(store: &JobStore, job_id: &str) -> bool {
    store
        .with_locked_state(
            crate::jobs::store::LockedStateContext {
                exclusive: false,
                lock_deadline: None,
            },
            |state| {
                (
                    Ok(state
                        .executions
                        .iter()
                        .any(|record| record.job_id == job_id && record.removal_ran)),
                    false,
                )
            },
        )
        .expect("read executions")
}

/// Round 4 (#195 outside-diff): preserved-outcome finalization is
/// blocked by ANY live claim on the plan — including another caller's
/// claim under the SAME idempotency key string — while an
/// already-completed replay stays a no-op success.
#[test]
fn finalize_preserved_blocked_by_other_callers_live_same_key_claim() {
    let store = JobStore::new_in_memory();
    let job_id = coalesced_two_item_job(&store);
    claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-shared",
            version: 1,
            now: 2000,
        },
    )
    .expect("owner claim");
    store
        .record_execution_outcomes(crate::jobs::RecordExecutionOutcomesParams {
            job_id: job_id.clone(),
            pairing_id: "pairing-a".to_string(),
            idempotency_key: "exec-shared".to_string(),
            results: deleted_results(&["i1", "i2"]),
            lock_deadline: None,
        })
        .expect("checkpoint outcomes");
    store
        .abandon_execution(crate::jobs::AbandonExecutionParams {
            job_id: &job_id,
            pairing_id: "pairing-a",
            idempotency_key: "exec-shared",
            lock_deadline: None,
        })
        .expect("abandon with preserved outcomes");
    // Caller B holds the plan under the SAME key string.
    claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-b",
            key: "exec-shared",
            version: 1,
            now: 2001,
        },
    )
    .expect("co-owner claim under the same key");
    let finalize_a = |now| {
        store.finalize_preserved_execution(crate::jobs::CompleteExecutionParams {
            job_id: job_id.clone(),
            pairing_id: "pairing-a".to_string(),
            idempotency_key: "exec-shared".to_string(),
            results: Vec::new(),
            now_unix_secs: now,
            lock_deadline: None,
        })
    };
    assert!(
        matches!(finalize_a(2002), Err(JobError::ExecutionInProgress { .. })),
        "finalization must wait for the other caller's live claim"
    );
    assert_eq!(
        store.plan_version(&job_id).expect("version"),
        1,
        "blocked finalization must not bump the version"
    );
    complete_claim(
        &store,
        CompleteClaimCall {
            job_id: &job_id,
            pairing: "pairing-b",
            key: "exec-shared",
            result_ids: &["i1", "i2"],
            now: 2003,
        },
    );
    finalize_a(2004).expect("finalize once the plan is free");
    assert_eq!(store.plan_version(&job_id).expect("version"), 3);
    // Already-completed: a fresh live claim by A under a new key does
    // not turn the no-op finalize into a block.
    claim_at_version(
        &store,
        ClaimVersionCall {
            job_id: &job_id,
            pairing: "pairing-a",
            key: "exec-fresh",
            version: 3,
            now: 2005,
        },
    )
    .expect("fresh claim");
    finalize_a(2006).expect("completed replay stays a no-op");
    assert_eq!(store.plan_version(&job_id).expect("version"), 3);
}

/// Deleted-item results for the given ids (checkpoint payloads).
fn deleted_results(ids: &[&str]) -> Vec<crate::jobs::ItemExecutionResult> {
    ids.iter()
        .map(|id| crate::jobs::ItemExecutionResult {
            item_id: id.to_string(),
            status: crate::jobs::ItemOutcomeStatus::Deleted,
            reason: None,
        })
        .collect()
}
