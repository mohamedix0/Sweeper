//! GUI decision/trust/execution commands (#194): the user-only trust
//! policy matrix, the notification center for sensitive approvals, and
//! local plan execution. All state goes through the shared
//! [`crate::jobs::JobStore`] the daemon writes. No command accepts a
//! path; handles, plan versions, and idempotency keys only. The trust
//! policy is writable HERE (local GUI user) and nowhere over MCP.

use std::collections::HashMap;

use sweeper_contract::{
    ContractError, PendingNotificationDto, PlanExecutionDto, PlanExecutionItemDto, TrustRuleDto,
    U64String,
};

use crate::clock::Clock;
use crate::jobs::{
    execute_plan, production_clean_runner, ExecutePlanParams, ResolvePendingParams, TrustRule,
};
use crate::AppState;

use super::daemon_jobs::map_error;
use super::shared::lock_state_error;

/// Execute-surface error mapping (round-15 #6): an in-progress claim on
/// an EXECUTION retry names the original idempotency key (wait first,
/// then the stuck-restart fallback). All other errors keep the generic
/// mapping shared with keyless operations.
fn map_execute_error(err: crate::jobs::JobError) -> ContractError {
    if let crate::jobs::JobError::ExecutionInProgress { owner_kind } = &err {
        return ContractError::InvalidInput {
            reason: format!(
                "execution already in progress for this plan; {}",
                owner_kind.execution_wait_hint()
            ),
        };
    }
    map_error(err)
}

fn pairing_names<C: Clock>(state: &AppState<C>) -> HashMap<String, String> {
    match state.pairings.list(state.clock.now_unix_secs()) {
        Ok(pairings) => pairings
            .into_iter()
            .map(|pairing| (pairing.pairing_id, pairing.name))
            .collect(),
        Err(_) => HashMap::new(),
    }
}

fn rule_dto(rule: &TrustRule, names: &HashMap<String, String>) -> TrustRuleDto {
    TrustRuleDto {
        pairing_id: rule.pairing_id.clone(),
        principal_name: names.get(&rule.pairing_id).cloned().unwrap_or_default(),
        category: rule.category.clone(),
        risk: rule.risk.clone(),
        scope: rule.scope.clone(),
        agent_approval_sufficient: rule.agent_approval_sufficient,
    }
}

fn rules_with_names<C: Clock>(state: &AppState<C>, rules: &[TrustRule]) -> Vec<TrustRuleDto> {
    let names = pairing_names(state);
    rules.iter().map(|rule| rule_dto(rule, &names)).collect()
}

/// `get_trust_policy` implementation: every rule (GUI matrix). Names are
/// display joins only; authorization reads ids server-side.
pub fn get_trust_policy<C: Clock>(state: &AppState<C>) -> Result<Vec<TrustRuleDto>, ContractError> {
    let rules = state.jobs.trust_rules().map_err(map_error)?;
    Ok(rules_with_names(state, &rules))
}

/// `update_trust_policy` implementation: GUI-only write of the whole
/// matrix. Every rule must name an existing pairing; duplicate
/// (principal, category, risk, scope) rows combine with logical AND so a
/// deny anywhere governs (ties deny) regardless of row order.
pub fn update_trust_policy<C: Clock>(
    state: &AppState<C>,
    rules: Vec<TrustRuleDto>,
) -> Result<Vec<TrustRuleDto>, ContractError> {
    // Round-13 (#7): recover dead-owner claims BEFORE the global
    // in-progress guard judges this local mutation, so a crashed
    // GUI's claim cannot block a trust save after reopening. Live
    // and indeterminate owners are never reclaimed by the sweep.
    let _ = state.jobs.reclaim_dead_owner_claims();
    let now = state.clock.now_unix_secs();
    let pairings = state
        .pairings
        .list(now)
        .map_err(|_| ContractError::Internal {
            reason: "failed to read pairings".into(),
        })?;
    let known: std::collections::HashSet<&str> = pairings
        .iter()
        .map(|pairing| pairing.pairing_id.as_str())
        .collect();
    let mut collected: Vec<TrustRule> = Vec::with_capacity(rules.len());
    for dto in rules {
        if !known.contains(dto.pairing_id.as_str()) {
            return Err(ContractError::InvalidInput {
                reason: "trust rule names an unknown pairing".into(),
            });
        }
        collected.push(TrustRule {
            pairing_id: dto.pairing_id,
            category: dto.category,
            risk: dto.risk,
            scope: dto.scope,
            agent_approval_sufficient: dto.agent_approval_sufficient,
        });
    }
    let deduped = crate::jobs::dedupe_trust_rules(collected);
    let saved = state
        .jobs
        .replace_trust_rules(deduped, now)
        .map_err(map_error)?;
    Ok(rules_with_names(state, &saved))
}

fn pending_dto(pending: &crate::jobs::StoredPendingNotification) -> PendingNotificationDto {
    PendingNotificationDto {
        notification_id: pending.notification_id.clone(),
        job_id: pending.job_id.clone(),
        item_id: pending.item_id.clone(),
        pairing_id: pending.pairing_id.clone(),
        principal_name: pending.principal_name.clone(),
        category: pending.category.clone(),
        label: pending.label.clone(),
        risk: crate::session::risk_to_dto(pending.risk),
        reason: pending.reason.clone(),
        status: pending.status.label().to_string(),
        created_at_unix_secs: U64String(pending.created_at_unix_secs),
        repository_path: pending.worktree_repository_path.clone(),
        worktree_path: pending.worktree_path.clone(),
        branch: pending.worktree_branch.clone(),
        head_oid: pending.worktree_head_oid.clone(),
        reason_codes: pending.reason_codes.clone(),
    }
}

/// `list_pending_notifications` implementation: the notification center.
/// Pending items are never deleted by timeout; this list only changes on
/// explicit local resolution.
pub fn list_pending_notifications<C: Clock>(
    state: &AppState<C>,
) -> Result<Vec<PendingNotificationDto>, ContractError> {
    let pending = state.jobs.list_pending_notifications().map_err(map_error)?;
    Ok(pending.iter().map(pending_dto).collect())
}

/// `resolve_pending_notification` implementation: local approve (then
/// sufficient for execution) or local reject (a hold that wins).
pub fn resolve_pending_notification<C: Clock>(
    state: &AppState<C>,
    notification_id: String,
    approve: bool,
) -> Result<PendingNotificationDto, ContractError> {
    // Round-13 (#7): claim-only dead-owner sweep before the global
    // in-progress guard, so a dead GUI claim does not block local
    // resolution after a crash/reopen. Repeat resolutions stay
    // read-only inside the store; live owners still block.
    let _ = state.jobs.reclaim_dead_owner_claims();
    let resolved = state
        .jobs
        .resolve_pending_notification(ResolvePendingParams {
            notification_id: &notification_id,
            approve,
            now_unix_secs: state.clock.now_unix_secs(),
        })
        .map_err(map_error)?;
    Ok(pending_dto(&resolved))
}

/// `execute_scan_job_plan` implementation: execute a plan locally (the
/// local GUI user is the confirmation authority). Honors the same clean
/// gate and e2e read-only kill-switch as `execute_clean`, revalidates
/// everything at execution time, and records per-item outcomes.
pub fn execute_scan_job_plan<C: Clock>(
    state: &AppState<C>,
    job_id: String,
    plan_version: String,
    idempotency_key: String,
) -> Result<PlanExecutionDto, ContractError> {
    if std::env::var_os("SWEEPER_E2E_READ_ONLY").as_deref() == Some(std::ffi::OsStr::new("1")) {
        return Err(ContractError::Internal {
            reason: "Clean is disabled while SWEEPER_E2E_READ_ONLY=1 is active".into(),
        });
    }
    let _clean_guard = state
        .clean_gate
        .enter()
        .ok_or_else(|| ContractError::Internal {
            reason: "Clean is unavailable while an elevation restart is in progress".into(),
        })?;
    let expected: u64 = plan_version
        .trim()
        .parse()
        .map_err(|_| ContractError::InvalidInput {
            reason: "invalid plan version".into(),
        })?;
    // RAW settings at execution: profile forcing is a SCAN contract only
    // and must never resurrect a disabled tier here (see the daemon
    // service execution path, which does the same). Sampled FRESH from
    // disk at execute time (round-10 #2): a settings.json that became
    // unreadable after GUI startup refuses fresh execution exactly as
    // the daemon path does, while the cached scan snapshot stays
    // untouched. Recorded replay stays exempt inside `execute_plan`.
    let (settings, settings_read_failed) = {
        let settings = state.settings.lock().map_err(|_| lock_state_error())?;
        let sampled = settings.sample_fresh();
        let read_failed = !sampled.warnings.is_empty();
        (sampled.settings, read_failed)
    };
    let runner = production_clean_runner();
    let execution = execute_plan(
        &state.jobs,
        ExecutePlanParams {
            job_id: &job_id,
            pairing_id: None,
            expected_plan_version: expected,
            idempotency_key: &idempotency_key,
            now_unix_secs: state.clock.now_unix_secs(),
            lock_deadline: None,
            settings,
            settings_read_failed,
            runner: &runner,
            journal_base_dir: None,
            before_run_hook: None,
        },
    )
    .map_err(map_execute_error)?;
    Ok(PlanExecutionDto {
        job_id: execution.job_id.clone(),
        plan_version: U64String(execution.plan_version),
        idempotency_key: execution.idempotency_key.clone(),
        replayed: execution.replayed,
        results: execution
            .results
            .iter()
            .map(|result| PlanExecutionItemDto {
                item_id: result.item_id.clone(),
                status: result.status.label().to_string(),
                reason: result.reason.clone(),
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::JobError;

    fn trust_rule_dto(pairing_id: &str, sufficient: bool) -> TrustRuleDto {
        TrustRuleDto {
            pairing_id: pairing_id.to_string(),
            principal_name: String::new(),
            category: "user-temp".to_string(),
            risk: "Safe".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: sufficient,
        }
    }

    /// Round-15 (#6): the GUI EXECUTE mapping adds the original-key
    /// instruction (wait first, stuck-restart fallback second).
    #[test]
    fn execute_error_in_progress_names_original_key_after_wait() {
        use crate::jobs::ClaimOwnerKind;
        for owner_kind in [ClaimOwnerKind::Gui, ClaimOwnerKind::Daemon] {
            let mapped = map_execute_error(JobError::ExecutionInProgress { owner_kind });
            let ContractError::InvalidInput { reason } = mapped else {
                panic!("expected InvalidInput, got {mapped:?}");
            };
            let wait_at = reason
                .find("wait for the running execution")
                .expect("wait first");
            let key_at = reason.find("original idempotency key").expect("key named");
            assert!(
                wait_at < key_at,
                "wait must precede key instruction: {reason}"
            );
            assert!(reason.contains("remains stuck"), "fallback: {reason}");
        }
    }

    #[test]
    fn duplicate_trust_rules_keep_deny_in_both_orders_and_allow_only_allows() {
        let state = AppState::with_clock(crate::clock::FixedClock::new(2000));
        let (pairing, _code) = state
            .pairings
            .create("Host", || 2000)
            .expect("create pairing");
        let deny_then_allow = update_trust_policy(
            &state,
            vec![
                trust_rule_dto(&pairing.pairing_id, false),
                trust_rule_dto(&pairing.pairing_id, true),
            ],
        )
        .expect("deny then allow");
        assert_eq!(deny_then_allow.len(), 1);
        assert!(!deny_then_allow[0].agent_approval_sufficient);

        let allow_then_deny = update_trust_policy(
            &state,
            vec![
                trust_rule_dto(&pairing.pairing_id, true),
                trust_rule_dto(&pairing.pairing_id, false),
            ],
        )
        .expect("allow then deny");
        assert_eq!(allow_then_deny.len(), 1);
        assert!(!allow_then_deny[0].agent_approval_sufficient);

        let allow_only = update_trust_policy(
            &state,
            vec![
                trust_rule_dto(&pairing.pairing_id, true),
                trust_rule_dto(&pairing.pairing_id, true),
            ],
        )
        .expect("allow only");
        assert_eq!(allow_only.len(), 1);
        assert!(allow_only[0].agent_approval_sufficient);
    }

    /// The single (unapproved) stored item of the completed plan below.
    fn unapproved_completed_item() -> crate::jobs::StoredReportItem {
        crate::jobs::StoredReportItem {
            item_id: "item-1".to_string(),
            category: "user-temp".to_string(),
            label: "Label".to_string(),
            risk: sweeper_core::Risk::Safe,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: "item-1-path".to_string(),
            target_root: "root".to_string(),
            mtime_unix_secs: None,
            file_identity: None,
            worktree_repository_path: None,
            worktree_branch: None,
            worktree_head_oid: None,
        }
    }

    /// Create, run, and finish one completed plan holding a single
    /// unapproved item; returns its job id.
    fn completed_plan_job_id(state: &AppState<crate::clock::FixedClock>) -> String {
        use crate::jobs::{
            config_fingerprint, CreateJobParams, FinishJobParams, JobOutcome, JobProgress,
        };

        let (job, _) = state
            .jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: crate::jobs::profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint(
                    "full",
                    &sweeper_core::settings::SweeperSettings::default(),
                ),
                now_unix_secs: 1000,
            })
            .expect("create job");
        state
            .jobs
            .mark_running(&job.job_id, 1000)
            .expect("mark running");
        state
            .jobs
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: JobOutcome::Completed {
                    categories: Vec::new(),
                    items: vec![unapproved_completed_item()],
                },
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
        job.job_id
    }

    /// GUI state over a temp settings file that starts valid, holding
    /// one completed plan. The tempdir is returned so the settings file
    /// outlives the assertions.
    fn corrupted_settings_state() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        AppState<crate::clock::FixedClock>,
        String,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings_path = dir.path().join("settings.json");
        std::fs::write(&settings_path, "{}").expect("write valid settings");
        let mut state = AppState::with_clock(crate::clock::FixedClock::new(2000));
        state.settings = std::sync::Arc::new(std::sync::Mutex::new(
            crate::settings_store::SettingsStore::with_path(settings_path.clone()),
        ));
        let job_id = completed_plan_job_id(&state);
        (dir, settings_path, state, job_id)
    }

    /// Corrupt the settings file, assert GUI execution refuses with the
    /// exact internal error, then restore valid settings and assert the
    /// same key executes FRESH (the refusal left no claim behind).
    fn assert_refusal_leaves_no_claim(
        state: &AppState<crate::clock::FixedClock>,
        job_id: &str,
        settings_path: &std::path::Path,
    ) {
        // Corrupt the settings file AFTER the GUI (store) started clean.
        std::fs::write(settings_path, "{corrupt").expect("corrupt settings");
        let err = execute_scan_job_plan(
            state,
            job_id.to_string(),
            "1".to_string(),
            "exec-1".to_string(),
        )
        .expect_err("corrupt-at-execute settings must refuse GUI execution");
        assert_eq!(
            err,
            ContractError::Internal {
                reason: "settings could not be read; execution refused until settings can be read"
                    .into()
            }
        );
        // No execution claim may be left behind by the refusal: with the
        // settings readable again, the same key executes FRESH (a created
        // claim would replay or finalize instead).
        std::fs::write(settings_path, "{}").expect("restore valid settings");
        let retry = execute_scan_job_plan(
            state,
            job_id.to_string(),
            "1".to_string(),
            "exec-1".to_string(),
        )
        .expect("retry with readable settings executes fresh");
        assert!(!retry.replayed, "refusal must have created no claim");
    }

    /// Round-10 #2: settings.json corrupted AFTER GUI startup must refuse
    /// fresh GUI execution (fresh sample at execute time), leaving no
    /// claim record and running no removal.
    #[test]
    fn gui_execute_refuses_when_settings_corrupted_after_startup() {
        let (_dir, settings_path, state, job_id) = corrupted_settings_state();

        assert_refusal_leaves_no_claim(&state, &job_id, &settings_path);
    }

    /// Round-13 (#1): settings that were saved and then LOST (file
    /// removed, initialization marker remains) refuse fresh GUI
    /// execution exactly like a corrupt file — the fallback defaults
    /// must not silently govern — and saving again (the explicit
    /// reset) restores fresh execution under the same key.
    #[test]
    fn gui_execute_refuses_when_saved_settings_file_is_removed() {
        let (_dir, settings_path, state, job_id) = corrupted_settings_state();
        // The store loaded a present settings file at startup, which
        // stamps the initialization marker; removing the file now is
        // the loss of previously saved settings, not a first run.
        // Lose the settings file by rename (Gate A bans remove_file
        // in these crates, tests included); the marker stays beside it.
        std::fs::rename(&settings_path, settings_path.with_extension("lost"))
            .expect("remove saved settings");
        let err = execute_scan_job_plan(
            &state,
            job_id.clone(),
            "1".to_string(),
            "exec-1".to_string(),
        )
        .expect_err("lost saved settings must refuse GUI execution");
        assert_eq!(
            err,
            ContractError::Internal {
                reason: "settings could not be read; execution refused until settings can be read"
                    .into()
            }
        );
        std::fs::write(&settings_path, "{}").expect("restore settings (explicit reset)");
        let retry = execute_scan_job_plan(&state, job_id, "1".to_string(), "exec-1".to_string())
            .expect("retry with restored settings executes fresh");
        assert!(!retry.replayed, "refusal must have created no claim");
    }

    /// Plant a GUI-owned in-progress execution claim on `state`'s
    /// store; `dead` rewrites the owner to a crashed process (legacy
    /// pid 0, the sweep's confirmed-dead stand-in).
    fn plant_gui_claim(state: &AppState<crate::clock::FixedClock>, job_id: &str, dead: bool) {
        let version = state.jobs.plan_version(job_id).expect("version");
        state
            .jobs
            .claim_execution(crate::jobs::ClaimExecutionParams {
                job_id,
                pairing_id: None,
                expected_plan_version: version,
                idempotency_key: "gui-exec-planted",
                now_unix_secs: 2100,
                lock_deadline: None,
                settings_read_failed: false,
            })
            .expect("plant GUI claim");
        if dead {
            state.jobs.tamper_claim_owner_for_test(0, 0);
        }
    }

    /// Round-13 (#7): a DEAD GUI claim must not block local policy
    /// mutations forever — the GUI command layer runs the claim-only
    /// dead-owner sweep before the trust-policy save (and before
    /// pending resolution), so reopening the GUI recovers. A LIVE
    /// claim still blocks.
    #[test]
    fn trust_policy_save_recovers_dead_gui_claim_but_not_live() {
        let state = AppState::with_clock(crate::clock::FixedClock::new(2000));
        let (pairing, _code) = state
            .pairings
            .create("Host", || 2000)
            .expect("create pairing");
        let job_id = completed_plan_job_id(&state);
        plant_gui_claim(&state, &job_id, true);
        let saved = update_trust_policy(&state, vec![trust_rule_dto(&pairing.pairing_id, true)])
            .expect("dead GUI claim must be swept before the trust save");
        assert_eq!(saved.len(), 1);

        let state2 = AppState::with_clock(crate::clock::FixedClock::new(2000));
        let (pairing2, _code2) = state2
            .pairings
            .create("Host", || 2000)
            .expect("create pairing");
        let job_id2 = completed_plan_job_id(&state2);
        plant_gui_claim(&state2, &job_id2, false);
        let err = update_trust_policy(&state2, vec![trust_rule_dto(&pairing2.pairing_id, true)])
            .expect_err("live GUI claim must still block the trust save");
        assert!(
            matches!(err, ContractError::InvalidInput { .. }),
            "live claim blocks as InvalidInput (wait guidance): {err:?}"
        );
    }

    /// Round-13 (#7): the same recovery applies before pending
    /// resolution — a dead GUI claim is swept, a live one blocks.
    #[test]
    fn pending_resolution_recovers_dead_gui_claim_but_not_live() {
        fn state_with_pending(dead: bool) -> (AppState<crate::clock::FixedClock>, String, String) {
            let state = AppState::with_clock(crate::clock::FixedClock::new(2000));
            let job_id = completed_plan_job_id(&state);
            // Agent approval with no allow rule: sufficient=false, so
            // submission creates the pending notification.
            let version = state.jobs.plan_version(&job_id).expect("version");
            state
                .jobs
                .submit_decisions(crate::jobs::SubmitDecisionsParams {
                    job_id: &job_id,
                    pairing_id: "pairing-1",
                    principal_name: "Host",
                    expected_plan_version: version,
                    idempotency_key: "decide-1",
                    decisions: vec![crate::jobs::ItemDecisionInput {
                        item_id: "item-1".to_string(),
                        decision: crate::jobs::DecisionKind::Approve,
                    }],
                    now_unix_secs: 1500,
                    lock_deadline: None,
                })
                .expect("submit approval");
            let pending = state
                .jobs
                .list_pending_notifications()
                .expect("pending list");
            let notification_id = pending[0].notification_id.clone();
            plant_gui_claim(&state, &job_id, dead);
            (state, job_id, notification_id)
        }

        let (state, _job, nid) = state_with_pending(true);
        let resolved = resolve_pending_notification(&state, nid, true)
            .expect("dead GUI claim must be swept before pending resolution");
        assert_eq!(resolved.status, "approved_locally");

        let (state, _job, nid) = state_with_pending(false);
        let err = resolve_pending_notification(&state, nid, true)
            .expect_err("live GUI claim must still block pending resolution");
        assert!(
            matches!(err, ContractError::InvalidInput { .. }),
            "live claim blocks as InvalidInput (wait guidance): {err:?}"
        );
    }

    #[test]
    fn stale_plan_maps_to_actionable_invalid_input() {
        let mapped = map_error(JobError::StalePlan { current_version: 7 });
        assert_eq!(
            mapped,
            ContractError::InvalidInput {
                reason: "stale plan: current plan version is 7; re-read the report and resubmit"
                    .into()
            }
        );
    }
}
