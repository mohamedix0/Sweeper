//! GUI profile-scan job commands (#193): list durable jobs started by
//! paired hosts, read minimized report pages, and cancel running jobs.
//! All state goes through the shared [`crate::jobs::JobStore`] the daemon
//! writes, so a GUI cancel is persisted immediately and honored by the
//! daemon worker at its next safe boundary. No command accepts a path.

use sweeper_contract::{
    ContractError, ItemConflictDto, ScanJobCategoryDto, ScanJobDto, ScanJobStatusDto,
    ScanReportItemDto, ScanReportPageDto, U64String,
};

use crate::clock::Clock;
use crate::jobs::{JobError, JobStatus, ReportPageQuery, StoredJob};
use crate::AppState;

/// Maximum report page size accepted by the GUI command. Single source
/// lives in the jobs model (`crate::jobs::MAX_REPORT_LIMIT`); this `u32`
/// alias keeps the command-layer shape.
pub const MAX_REPORT_LIMIT: u32 = crate::jobs::MAX_REPORT_LIMIT as u32;

/// Default report page size when the caller passes `0` (single source in
/// the jobs model).
pub const DEFAULT_REPORT_LIMIT: u32 = crate::jobs::DEFAULT_REPORT_LIMIT as u32;

pub(crate) fn map_error(err: JobError) -> ContractError {
    match err {
        JobError::NotFound => ContractError::NotFound {
            reason: "scan job not found".into(),
        },
        JobError::InvalidInput => ContractError::InvalidInput {
            reason: "invalid input".into(),
        },
        JobError::StalePlan { current_version } => ContractError::InvalidInput {
            reason: format!(
                "stale plan: current plan version is {current_version}; re-read the report and resubmit"
            ),
        },
        JobError::IdempotencyConflict => ContractError::InvalidInput {
            reason: "idempotency key already used with a different request".into(),
        },
        JobError::ExecutionInProgress { owner_kind } => ContractError::InvalidInput {
            reason: format!(
                "execution already in progress for this plan; {}",
                owner_kind.wait_hint()
            ),
        },
        JobError::ExecutionFailed => ContractError::Internal {
            reason: "execution failed; retry with the original idempotency key (recorded outcomes may be preserved on the claim)"
                .into(),
        },
        // Round-20 (MINOR-1): the GUI clears its persisted outstanding
        // execution identity on this TERMINAL answer (retrying the key
        // can never replay). `ContractError` has no dedicated variant
        // for a job error — retryable `ExecutionFailed` shares
        // `Internal` — so the anchored `outcomes_unrecorded:` reason
        // prefix is the stable machine signal, the same convention as
        // the `stale plan:` prefix above. The GUI matches the prefix
        // only (never a free-text substring); see ADR 0007.
        JobError::OutcomesUnrecorded => ContractError::Internal {
            reason: "outcomes_unrecorded: execution outcomes were not recorded; removal may have occurred and cannot be replayed; rescan before making a new decision"
                .into(),
        },
        JobError::AbandonFailed { owner_kind } => ContractError::Internal {
            reason: format!(
                "execution failed; the claim may still be held: {}",
                owner_kind.recovery_hint()
            ),
        },
        JobError::SettingsUnavailable => ContractError::Internal {
            reason: "settings could not be read; execution refused until settings can be read"
                .into(),
        },
        JobError::JobNotCompleted => ContractError::InvalidInput {
            reason: "scan job is not completed".into(),
        },
        JobError::PersistFailed => ContractError::Internal {
            reason: "failed to persist scan jobs".into(),
        },
        JobError::RandomUnavailable => ContractError::Internal {
            reason: "secure randomness unavailable".into(),
        },
    }
}

fn status_dto(status: JobStatus) -> ScanJobStatusDto {
    match status {
        JobStatus::Queued => ScanJobStatusDto::Queued,
        JobStatus::Running => ScanJobStatusDto::Running,
        JobStatus::Completed => ScanJobStatusDto::Completed,
        JobStatus::Cancelled => ScanJobStatusDto::Cancelled,
        JobStatus::Failed => ScanJobStatusDto::Failed,
        JobStatus::Interrupted => ScanJobStatusDto::Interrupted,
    }
}

/// The plan-version token the GUI may act on for `job`, derived from the
/// DURABLE store only: a version is handed out when the persisted record
/// yields one (a durably completed job always reports >= 1). A retained
/// terminal overlaying `Completed` while the persisted job is still
/// active reads version 0 there — that is NOT a durable token, so the
/// projection is absent until the write lands. A failed lookup is absent
/// too, never fabricated as version 0.
fn durable_plan_version_token(store: &crate::jobs::JobStore, job: &StoredJob) -> Option<U64String> {
    match store.plan_version(&job.job_id) {
        Ok(version) if version > 0 => Some(U64String(version)),
        Ok(0) if job.status != JobStatus::Completed => Some(U64String(0)),
        _ => None,
    }
}

/// Visible decision conflicts for one job as GUI DTOs (#195). A failed
/// lookup projects as no conflicts rather than failing the whole list;
/// the durable decisions remain untouched either way.
fn conflict_dtos(store: &crate::jobs::JobStore, job_id: &str) -> Vec<ItemConflictDto> {
    store
        .job_conflicts(job_id, None)
        .unwrap_or_default()
        .iter()
        .map(|conflict| ItemConflictDto {
            item_id: conflict.item_id.clone(),
            effective: conflict.effective.clone(),
            kinds: conflict.kinds.clone(),
            pairings: conflict.pairings.clone(),
        })
        .collect()
}

/// Job DTO with the job's current plan version (#194) and visible
/// decision conflicts (#195).
fn job_dto_with_version(
    job: &StoredJob,
    plan_version: Option<U64String>,
    conflicts: Vec<ItemConflictDto>,
) -> ScanJobDto {
    ScanJobDto {
        job_id: job.job_id.clone(),
        principal_name: job.principal_name.clone(),
        profile: job.profile.clone(),
        status: status_dto(job.status),
        includes_c_scan: job.includes_c_scan,
        scope_labels: job.scope_labels.clone(),
        created_at_unix_secs: U64String(job.created_at_unix_secs),
        updated_at_unix_secs: U64String(job.updated_at_unix_secs),
        completed_targets: job.progress.completed_targets,
        total_targets: job.progress.total_targets,
        scanned_items: U64String(job.progress.scanned_items),
        scanned_bytes: U64String(job.progress.scanned_bytes),
        cancel_requested: job.cancel_requested,
        failure_reason: job.failure_reason.clone(),
        total_item_count: U64String(job.total_item_count),
        total_skipped_count: U64String(job.total_skipped_count),
        total_size_bytes: U64String(job.total_size_bytes),
        plan_version,
        conflicts,
        categories: job
            .categories
            .iter()
            .map(|category| ScanJobCategoryDto {
                category: category.category.clone(),
                label: category.label.clone(),
                risk: crate::session::risk_to_dto(category.risk),
                size_bytes: U64String(category.size_bytes),
                item_count: U64String(category.item_count),
                skipped_count: U64String(category.skipped_count),
                skip_reason_codes: category.skip_reason_codes.clone(),
            })
            .collect(),
    }
}

/// `list_scan_jobs` implementation. Newest first; never includes paths.
/// Retention maintenance runs first (#201): expired terminal jobs purge
/// (best effort — a purge failure never hides the live list), so the GUI
/// only ever shows reports inside the user's retention window.
pub fn list_scan_jobs<C: Clock>(state: &AppState<C>) -> Result<Vec<ScanJobDto>, ContractError> {
    // Shared short deadline: the opportunistic purge must stay inside
    // this read's polling budget (its own 1 s lock budget below), never
    // a fresh 10 s lock window on a contended store.
    let purge_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let _ = state.jobs.purge_expired_with_deadline(
        state.clock.now_unix_secs(),
        super::daemon_audit::retention_secs(state),
        Some(purge_deadline),
    );
    state
        .jobs
        .list()
        .map(|jobs| {
            jobs.iter()
                .map(|job| {
                    let version = durable_plan_version_token(&state.jobs, job);
                    let conflicts = conflict_dtos(&state.jobs, &job.job_id);
                    job_dto_with_version(job, version, conflicts)
                })
                .collect()
        })
        .map_err(map_error)
}

/// Parse and validate report pagination: `limit` 0 selects the default,
/// 1..=200 is explicit, anything else is invalid input; `cursor` is the
/// opaque decimal offset from a prior page's `next_cursor`.
fn parse_pagination(limit: u32, cursor: Option<String>) -> Result<(usize, usize), ContractError> {
    let limit = match limit {
        0 => DEFAULT_REPORT_LIMIT as usize,
        1..=MAX_REPORT_LIMIT => limit as usize,
        _ => {
            return Err(ContractError::InvalidInput {
                reason: "invalid limit".into(),
            })
        }
    };
    let offset = match cursor {
        None => 0,
        Some(cursor) => cursor
            .parse::<usize>()
            .map_err(|_| ContractError::InvalidInput {
                reason: "invalid cursor".into(),
            })?,
    };
    Ok((limit, offset))
}

/// `get_scan_job_report` implementation: one minimized page. Unfinished
/// jobs report an empty page with the live total (zero).
pub fn get_scan_job_report<C: Clock>(
    state: &AppState<C>,
    job_id: String,
    limit: u32,
    cursor: Option<String>,
) -> Result<ScanReportPageDto, ContractError> {
    let (limit, offset) = parse_pagination(limit, cursor)?;
    // Bounded read: only this job's page slice is loaded and DTO-cloned.
    let page = state
        .jobs
        .report_page_query(ReportPageQuery {
            job_id: &job_id,
            pairing_id: None,
            offset,
            limit,
            lock_deadline: None,
        })
        .map_err(map_error)?;
    let total = page.total_item_count as usize;
    let items: Vec<ScanReportItemDto> = page
        .items
        .iter()
        .map(|item| ScanReportItemDto {
            item_id: item.item_id.clone(),
            category: item.category.clone(),
            label: item.label.clone(),
            risk: crate::session::risk_to_dto(item.risk),
            size_bytes: U64String(item.size_bytes),
            reason_codes: item.reason_codes.clone(),
        })
        .collect();
    let next_cursor = crate::jobs::next_report_cursor(offset, items.len(), limit, total);
    Ok(ScanReportPageDto {
        job_id: page.job.job_id.clone(),
        status: status_dto(page.job.status),
        items,
        next_cursor,
        total_item_count: U64String(page.total_item_count),
    })
}

/// `cancel_scan_job` implementation. Persists the cancel request (the
/// daemon worker polls it); cancelling a terminal job is idempotent and
/// returns the job unchanged.
pub fn cancel_scan_job<C: Clock>(
    state: &AppState<C>,
    job_id: String,
) -> Result<ScanJobDto, ContractError> {
    let now = state.clock.now_unix_secs();
    let job = state
        .jobs
        .request_cancel(&job_id, None, now)
        .map_err(map_error)?;
    let version = durable_plan_version_token(&state.jobs, &job);
    let conflicts = conflict_dtos(&state.jobs, &job.job_id);
    Ok(job_dto_with_version(&job, version, conflicts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandon_failed_maps_owner_aware_recovery_per_kind() {
        use crate::jobs::ClaimOwnerKind;
        let gui = map_error(JobError::AbandonFailed {
            owner_kind: ClaimOwnerKind::Gui,
        });
        assert_eq!(
            gui,
            ContractError::Internal {
                reason: "execution failed; the claim may still be held: close and reopen the GUI, then retry with the original idempotency key".into()
            }
        );
        let daemon = map_error(JobError::AbandonFailed {
            owner_kind: ClaimOwnerKind::Daemon,
        });
        assert_eq!(
            daemon,
            ContractError::Internal {
                reason: "execution failed; the claim may still be held: restart the daemon, then retry with the original idempotency key".into()
            }
        );
        assert!(
            !format!("{daemon:?}").contains("close and reopen"),
            "daemon-owned recovery must not tell the user to restart the GUI"
        );
    }

    /// Round-16 (#2): the GUI terminal mapping names the unrecorded
    /// outcomes honestly and carries NO original-key retry hint.
    #[test]
    fn outcomes_unrecorded_gui_text_is_terminal_without_retry_hint() {
        let mapped = map_error(JobError::OutcomesUnrecorded);
        let ContractError::Internal { reason } = mapped else {
            panic!("expected Internal, got {mapped:?}");
        };
        assert!(
            reason.starts_with("outcomes_unrecorded:"),
            "anchored terminal prefix is the GUI clear signal: {reason}"
        );
        assert!(reason.contains("not recorded"), "text: {reason}");
        assert!(
            reason.contains("removal may have occurred"),
            "text: {reason}"
        );
        assert!(reason.contains("rescan"), "text: {reason}");
        assert!(
            !reason.to_lowercase().contains("retry"),
            "terminal text must not suggest retrying: {reason}"
        );
        assert!(
            !reason.contains("original idempotency key"),
            "terminal text must not name the original key: {reason}"
        );
    }

    /// Round-13 (#8) + round-15 (#6): a live (possibly healthy) claim
    /// tells callers to WAIT first on the GUI surface too; a stuck-claim
    /// restart fallback follows, still with no key demand (keyless
    /// operations share this generic mapping).
    #[test]
    fn execution_in_progress_gui_text_says_retry_after_finish() {
        use crate::jobs::ClaimOwnerKind;
        let expected = [
            (
                ClaimOwnerKind::Gui,
                "execution already in progress for this plan; wait for the running execution \
                 to finish, then retry; if the claim remains stuck, close and reopen the GUI",
            ),
            (
                ClaimOwnerKind::Daemon,
                "execution already in progress for this plan; wait for the running execution \
                 to finish, then retry; if the claim remains stuck, restart the daemon",
            ),
        ];
        for (owner_kind, want) in expected {
            let mapped = map_error(JobError::ExecutionInProgress { owner_kind });
            let ContractError::InvalidInput { reason } = mapped else {
                panic!("expected InvalidInput, got {mapped:?}");
            };
            assert_eq!(reason, want, "live-claim text for either owner: {reason}");
        }
    }

    #[test]
    fn pagination_zero_limit_selects_default_and_bounds_are_inclusive() {
        assert_eq!(parse_pagination(0, None), Ok((50, 0)));
        assert_eq!(parse_pagination(1, Some("0".to_string())), Ok((1, 0)));
        assert_eq!(
            parse_pagination(MAX_REPORT_LIMIT, Some("199".to_string())),
            Ok((200, 199))
        );
    }

    #[test]
    fn pagination_rejects_oversized_limit_with_invalid_input() {
        assert_eq!(
            parse_pagination(MAX_REPORT_LIMIT + 1, None),
            Err(ContractError::InvalidInput {
                reason: "invalid limit".into()
            })
        );
    }

    /// Every `Risk` variant must map identically on the GUI DTO path
    /// (exhaustive `risk_to_dto`) and the MCP JSON projection, for both
    /// category summaries and report items. A future variant cannot be
    /// added without breaking this table (and the exhaustive match).
    struct RiskCase {
        risk: sweeper_core::Risk,
        dto: sweeper_contract::RiskDto,
        label: &'static str,
    }

    fn risk_cases() -> [RiskCase; 4] {
        use sweeper_contract::RiskDto;
        use sweeper_core::Risk;
        [
            RiskCase {
                risk: Risk::Safe,
                dto: RiskDto::Safe,
                label: "Safe",
            },
            RiskCase {
                risk: Risk::Caution,
                dto: RiskDto::Caution,
                label: "Caution",
            },
            RiskCase {
                risk: Risk::Unknown,
                dto: RiskDto::Unknown,
                label: "Unknown",
            },
            RiskCase {
                risk: Risk::Protected,
                dto: RiskDto::Protected,
                label: "Protected",
            },
        ]
    }

    /// Arrange: a completed job whose categories carry every `Risk` case.
    fn job_with_all_risk_categories(cases: &[RiskCase]) -> StoredJob {
        StoredJob {
            job_id: "job-1".to_string(),
            pairing_id: "pairing-1".to_string(),
            principal_name: "Host".to_string(),
            profile: "full".to_string(),
            status: JobStatus::Completed,
            created_at_unix_secs: 1000,
            updated_at_unix_secs: 1000,
            progress: Default::default(),
            cancel_requested: false,
            includes_c_scan: true,
            scope_labels: Vec::new(),
            shared_pairings: Vec::new(),
            project_labels: Vec::new(),
            config_fingerprint: "fp".to_string(),
            failure_reason: None,
            categories: cases
                .iter()
                .map(|case| crate::jobs::CategorySummary {
                    category: format!("cat-{:?}", case.risk),
                    label: "Label".to_string(),
                    risk: case.risk,
                    size_bytes: 10,
                    item_count: 1,
                    skipped_count: 0,
                    skip_reason_codes: Vec::new(),
                })
                .collect(),
            total_item_count: 4,
            total_skipped_count: 0,
            total_size_bytes: 0,
        }
    }

    /// GUI DTO and MCP category JSON inputs for one `Risk` case, bundled
    /// so the per-variant assertion helper takes one typed context.
    struct RiskAssertions<'a> {
        case: &'a RiskCase,
        index: usize,
        gui: &'a ScanJobDto,
        mcp: &'a serde_json::Value,
    }

    fn assert_gui_and_mcp_category_risk(ctx: &RiskAssertions<'_>) {
        let case = ctx.case;
        assert_eq!(
            ctx.gui.categories[ctx.index].risk, case.dto,
            "GUI category risk for {:?}",
            case.risk
        );
        assert_eq!(
            ctx.mcp["categories"][ctx.index]["risk"],
            serde_json::json!(case.label),
            "MCP category risk for {:?}",
            case.risk
        );
    }

    fn assert_mcp_item_risk(case: &RiskCase, index: usize) {
        let item = crate::jobs::StoredReportItem {
            item_id: format!("item-{index}"),
            category: "cat".to_string(),
            label: "Label".to_string(),
            risk: case.risk,
            size_bytes: 10,
            reason_codes: Vec::new(),
            eligible: true,
            local_path: "fixture.tmp".to_string(),
            target_root: String::new(),
            mtime_unix_secs: None,
            file_identity: None,
            worktree_repository_path: None,
            worktree_branch: None,
            worktree_head_oid: None,
        };
        assert_eq!(
            crate::jobs::minimized_item_json(&item)["risk"],
            serde_json::json!(case.label),
            "MCP item risk for {:?}",
            case.risk
        );
    }

    #[test]
    fn every_risk_variant_maps_identically_on_gui_and_mcp_paths() {
        let cases = risk_cases();
        let job = job_with_all_risk_categories(&cases);
        let gui = job_dto_with_version(&job, Some(U64String(0)), Vec::new());
        let mcp = crate::jobs::job_json(&job, false);
        for (index, case) in cases.iter().enumerate() {
            let ctx = RiskAssertions {
                case,
                index,
                gui: &gui,
                mcp: &mcp,
            };
            assert_gui_and_mcp_category_risk(&ctx);
            assert_mcp_item_risk(case, index);
        }
    }

    #[test]
    fn next_report_cursor_is_null_for_short_or_empty_pages() {
        // Short page against an inflated total: no cursor (no loop).
        assert_eq!(crate::jobs::next_report_cursor(0, 3, 50, 10), None);
        // Empty page: no cursor, even with items supposedly remaining.
        assert_eq!(crate::jobs::next_report_cursor(3, 0, 50, 10), None);
        assert_eq!(crate::jobs::next_report_cursor(0, 0, 50, 0), None);
        // Full page with more remaining advances; full final page ends.
        assert_eq!(
            crate::jobs::next_report_cursor(0, 50, 50, 51).as_deref(),
            Some("50")
        );
        assert_eq!(crate::jobs::next_report_cursor(50, 1, 50, 51), None);
        assert_eq!(crate::jobs::next_report_cursor(0, 50, 50, 50), None);
    }

    /// Arrange one job in `state`'s store, finishing it durably unless
    /// `retain` leaves its terminal write failing (the retained shape:
    /// list renders `Completed` from the overlay while the persisted
    /// record is still active).
    fn job_in_state(state: &AppState<crate::clock::FixedClock>, retain: bool) -> String {
        use crate::jobs::{
            config_fingerprint, profile_by_name, CreateJobParams, FinishJobParams, JobOutcome,
            JobProgress,
        };
        let (job, _) = state
            .jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint(
                    "full",
                    &sweeper_core::settings::SweeperSettings::default(),
                ),
                now_unix_secs: 1000,
            })
            .expect("create job");
        state.jobs.mark_running(&job.job_id, 1000).expect("running");
        if retain {
            state.jobs.inject_finish_failures(1);
        }
        let finished = state.jobs.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items: Vec::new(),
            },
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        });
        if retain {
            assert_eq!(finished.err(), Some(JobError::PersistFailed));
            // Keep every flush failing so the outcome stays retained-only.
            state.jobs.inject_finish_failures(100);
        } else {
            finished.expect("finish durably");
        }
        job.job_id
    }

    #[test]
    fn retained_completed_job_gets_no_plan_version_token_until_durable() {
        let state = AppState::with_clock(crate::clock::FixedClock::new(2000));
        let job_id = job_in_state(&state, true);
        let jobs = list_scan_jobs(&state).expect("list retained");
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].status, ScanJobStatusDto::Completed);
        assert_eq!(jobs[0].plan_version, None, "retained != durable token");
        let cancelled = cancel_scan_job(&state, job_id).expect("cancel projection");
        assert_eq!(cancelled.plan_version, None);
    }

    #[test]
    fn durable_completed_job_gets_its_plan_version_token() {
        let state = AppState::with_clock(crate::clock::FixedClock::new(2000));
        job_in_state(&state, false);
        let jobs = list_scan_jobs(&state).expect("list durable");
        assert_eq!(jobs[0].plan_version, Some(U64String(1)));
    }

    #[test]
    fn pagination_rejects_invalid_cursor_with_invalid_input() {
        for cursor in ["abc", "1.5", "-1", "", " 1"] {
            assert_eq!(
                parse_pagination(50, Some(cursor.to_string())),
                Err(ContractError::InvalidInput {
                    reason: "invalid cursor".into()
                }),
                "cursor {cursor:?} must be rejected"
            );
        }
    }
}
