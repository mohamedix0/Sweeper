#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

//! Sweeper desktop binary (Tauri 2 shell).

use sweeper_contract::{
    AgentSettingsDto, AgentSetupBundleDto, AnalyzerProgressEvent, AuditClearResultDto,
    AuditReviewEntryDto, CleanProgressEvent, CloseReadyResultDto, CloseRequestDto,
    ConfigureAgentScheduleParams, ContractError, CreatePairingResponse, ElevationStatusDto,
    ExecuteCleanResponse, ExplainItemResponse, LogMetadataDto, LogReadResponse, PairingDto,
    PendingNotificationDto, PlanExecutionDto, PreviewCleanResponse, PreviewConfirmationsDto,
    RelaunchResultDto, ScanJobDto, ScanProgressEvent, ScanReportPageDto, ScanResultsDto,
    SettingsDto, StartAnalyzerResponse, StartScanResponse, TierDto, TrustRuleDto,
    ValidateCustomPathResponse, ValidateWorktreeRootResponse, WorktreeDiscoveryDto,
};
use sweeper_desktop::close_gate::{CloseApproval, CloseDecision, CloseRequest};
use sweeper_desktop::{commands_impl, AppState, SystemClock};
use tauri::Emitter;

/// Host-to-webview event asking the app shell to flush/save its draft and decide.
const CLOSE_REQUESTED_EVENT: &str = "CloseRequestedByHost";

fn emit_event<T: serde::Serialize + Clone + Send + 'static>(
    app: &tauri::AppHandle,
    event: &'static str,
    payload: T,
) {
    let _ = app.emit(event, payload);
}

async fn run_blocking<T, F>(
    state: tauri::State<'_, AppState<SystemClock>>,
    f: F,
) -> Result<T, ContractError>
where
    T: Send + 'static,
    F: FnOnce(&AppState<SystemClock>) -> Result<T, ContractError> + Send + 'static,
{
    let state = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || f(&state))
        .await
        .map_err(commands_impl::join_error_to_contract_error)?
}

fn event_cb<T>(app: &tauri::AppHandle, event: &'static str) -> impl Fn(T) + Send + Sync + 'static
where
    T: serde::Serialize + Clone + Send + 'static,
{
    let app = app.clone();
    move |payload: T| emit_event(&app, event, payload)
}

macro_rules! run_cmd {
    ($state:expr, $s:ident => $body:expr) => {
        run_blocking($state, move |$s| $body).await
    };
}

#[tauri::command]
async fn start_scan(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState<SystemClock>>,
    tiers: Option<Vec<TierDto>>,
) -> Result<StartScanResponse, ContractError> {
    let on_progress = event_cb::<ScanProgressEvent>(&app, "ScanProgressEvent");
    run_cmd!(state, s => commands_impl::start_scan(s, tiers, Some(on_progress)))
}

#[tauri::command]
async fn get_scan_results(
    state: tauri::State<'_, AppState<SystemClock>>,
    session_id: String,
) -> Result<ScanResultsDto, ContractError> {
    run_cmd!(state, s => commands_impl::get_scan_results(s, session_id))
}

/// Cancel one in-flight Scan by session id only. Never accepts or forwards a
/// path; the backend flags just the named ScanSession (#94).
#[tauri::command]
async fn cancel_scan(
    state: tauri::State<'_, AppState<SystemClock>>,
    session_id: String,
) -> Result<(), ContractError> {
    run_blocking(state, move |s| commands_impl::cancel_scan(s, session_id)).await
}

#[tauri::command]
async fn preview_clean(
    state: tauri::State<'_, AppState<SystemClock>>,
    session_id: String,
    item_ids: Vec<String>,
    confirmations: Option<PreviewConfirmationsDto>,
) -> Result<PreviewCleanResponse, ContractError> {
    run_cmd!(state, s => commands_impl::preview_clean(s, session_id, item_ids, confirmations))
}

#[tauri::command]
async fn execute_clean(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState<SystemClock>>,
    preview_token: String,
) -> Result<ExecuteCleanResponse, ContractError> {
    let on_progress = event_cb::<CleanProgressEvent>(&app, "CleanProgressEvent");
    run_cmd!(state, s => commands_impl::execute_clean(s, preview_token, None, on_progress))
}

#[tauri::command]
async fn start_analyzer(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState<SystemClock>>,
    root: Option<String>,
) -> Result<StartAnalyzerResponse, ContractError> {
    let on_progress = event_cb::<AnalyzerProgressEvent>(&app, "AnalyzerProgressEvent");
    run_cmd!(state, s => commands_impl::start_analyzer(s, root, Some(on_progress)))
}

#[tauri::command]
async fn cancel_analyzer(
    state: tauri::State<'_, AppState<SystemClock>>,
    session_id: String,
) -> Result<(), ContractError> {
    run_blocking(state, move |s| {
        commands_impl::cancel_analyzer(s, session_id)
    })
    .await
}

#[tauri::command]
async fn explain_item(
    state: tauri::State<'_, AppState<SystemClock>>,
    item_id: String,
) -> Result<ExplainItemResponse, ContractError> {
    run_blocking(state, move |s| commands_impl::explain_item(s, item_id)).await
}

#[tauri::command]
async fn get_settings(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<SettingsDto, ContractError> {
    run_blocking(state, commands_impl::get_settings).await
}

#[tauri::command]
async fn update_settings(
    state: tauri::State<'_, AppState<SystemClock>>,
    settings: SettingsDto,
) -> Result<SettingsDto, ContractError> {
    run_blocking(state, move |s| commands_impl::update_settings(s, settings)).await
}

#[tauri::command]
async fn validate_custom_path(
    state: tauri::State<'_, AppState<SystemClock>>,
    path: String,
) -> Result<ValidateCustomPathResponse, ContractError> {
    run_blocking(state, move |s| commands_impl::validate_custom_path(s, path)).await
}

#[tauri::command]
async fn list_logs(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<LogMetadataDto>, ContractError> {
    run_blocking(state, commands_impl::list_logs).await
}

#[tauri::command]
async fn read_log(
    state: tauri::State<'_, AppState<SystemClock>>,
    log_id: String,
) -> Result<LogReadResponse, ContractError> {
    run_blocking(state, move |s| commands_impl::read_log(s, log_id)).await
}

#[tauri::command]
async fn get_elevation_status(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<ElevationStatusDto, ContractError> {
    run_blocking(state, commands_impl::get_elevation_status).await
}

#[tauri::command]
async fn relaunch_elevated(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<RelaunchResultDto, ContractError> {
    run_blocking(state, commands_impl::relaunch_elevated).await
}

/// Create a named daemon pairing; returns the one-time code exactly once (#192).
#[tauri::command]
async fn create_pairing(
    state: tauri::State<'_, AppState<SystemClock>>,
    name: String,
) -> Result<CreatePairingResponse, ContractError> {
    run_blocking(state, move |s| commands_impl::create_pairing(s, name)).await
}

/// List daemon pairings for management (never includes codes/credentials) (#192).
#[tauri::command]
async fn list_pairings(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<PairingDto>, ContractError> {
    run_blocking(state, commands_impl::list_pairings).await
}

/// Replace one pairing's granted root/project labels (#195 round 2,
/// local GUI only); empty lists explicitly clear back to unrestricted.
#[tauri::command]
async fn set_pairing_grants(
    state: tauri::State<'_, AppState<SystemClock>>,
    pairing_id: String,
    granted_roots: Vec<String>,
    granted_projects: Vec<String>,
) -> Result<PairingDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::set_pairing_grants(s, pairing_id, granted_roots, granted_projects)
    })
    .await
}

/// The scheduling setup bundle (questions + proposed default) (#199).
#[tauri::command]
async fn get_agent_setup_bundle(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<AgentSetupBundleDto, ContractError> {
    run_blocking(state, commands_impl::get_agent_setup_bundle).await
}

/// Inspect one pairing's consented envelopes, active roots, and
/// schedule (#199, local GUI only).
#[tauri::command]
async fn get_agent_settings(
    state: tauri::State<'_, AppState<SystemClock>>,
    pairing_id: String,
) -> Result<AgentSettingsDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::get_agent_settings(s, pairing_id)
    })
    .await
}

/// Consent one pairing's root envelopes (#199, local GUI only):
/// validated real directories; envelope/schedule consent is never
/// available to MCP callers.
#[tauri::command]
async fn set_consented_agent_roots(
    state: tauri::State<'_, AppState<SystemClock>>,
    pairing_id: String,
    consented_scan_roots: Vec<String>,
    consented_worktree_roots: Vec<String>,
) -> Result<AgentSettingsDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::set_consented_agent_roots(
            s,
            pairing_id,
            consented_scan_roots,
            consented_worktree_roots,
        )
    })
    .await
}

/// Apply setup answers to one pairing's schedule (#199, local GUI
/// only); numeric fields travel as decimal strings inside the single
/// grouped params object.
#[tauri::command]
async fn configure_agent_schedule(
    state: tauri::State<'_, AppState<SystemClock>>,
    params: ConfigureAgentScheduleParams,
) -> Result<AgentSettingsDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::configure_agent_schedule(s, params)
    })
    .await
}

/// Revoke a daemon pairing immediately; its credential is rejected (#192).
#[tauri::command]
async fn revoke_pairing(
    state: tauri::State<'_, AppState<SystemClock>>,
    pairing_id: String,
) -> Result<(), ContractError> {
    run_blocking(state, move |s| commands_impl::revoke_pairing(s, pairing_id)).await
}

/// List durable profile-scan jobs started by paired hosts (#193).
#[tauri::command]
async fn list_scan_jobs(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<ScanJobDto>, ContractError> {
    run_blocking(state, commands_impl::list_scan_jobs).await
}

/// Read one minimized, paginated report page for a scan job (#193). Handles
/// and pagination only; never a path.
#[tauri::command]
async fn get_scan_job_report(
    state: tauri::State<'_, AppState<SystemClock>>,
    job_id: String,
    limit: u32,
    cursor: Option<String>,
) -> Result<ScanReportPageDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::get_scan_job_report(s, job_id, limit, cursor)
    })
    .await
}

/// Cancel a running scan job (#193); the request is persisted for the
/// daemon worker and terminal jobs are returned unchanged.
#[tauri::command]
async fn cancel_scan_job(
    state: tauri::State<'_, AppState<SystemClock>>,
    job_id: String,
) -> Result<ScanJobDto, ContractError> {
    run_blocking(state, move |s| commands_impl::cancel_scan_job(s, job_id)).await
}

/// Read the user-only trust policy matrix (#194). GUI-only surface; MCP
/// exposes no write operation for this setting.
#[tauri::command]
async fn get_trust_policy(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<TrustRuleDto>, ContractError> {
    run_blocking(state, commands_impl::get_trust_policy).await
}

/// Replace the user-only trust policy matrix (#194). Local GUI user only.
#[tauri::command]
async fn update_trust_policy(
    state: tauri::State<'_, AppState<SystemClock>>,
    rules: Vec<TrustRuleDto>,
) -> Result<Vec<TrustRuleDto>, ContractError> {
    run_blocking(state, move |s| commands_impl::update_trust_policy(s, rules)).await
}

/// List pending local-confirmation notifications (#194).
#[tauri::command]
async fn list_pending_notifications(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<PendingNotificationDto>, ContractError> {
    run_blocking(state, commands_impl::list_pending_notifications).await
}

/// Resolve one pending notification locally (#194): approve or reject/hold.
#[tauri::command]
async fn resolve_pending_notification(
    state: tauri::State<'_, AppState<SystemClock>>,
    notification_id: String,
    approve: bool,
) -> Result<PendingNotificationDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::resolve_pending_notification(s, notification_id, approve)
    })
    .await
}

/// List sanitized local audit history (#201): outcomes and decisions
/// only, from the job and pairing stores; nothing secret crosses.
#[tauri::command]
async fn list_audit_history(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<Vec<AuditReviewEntryDto>, ContractError> {
    run_blocking(state, commands_impl::list_audit_history).await
}

/// Clear local audit history (#201): the explicit local-user action,
/// scoped to audit entries in both local stores.
#[tauri::command]
async fn clear_audit_history(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<AuditClearResultDto, ContractError> {
    run_blocking(state, commands_impl::clear_audit_history).await
}

/// Execute a decided plan locally (#194). Handles, plan version, and an
/// idempotency key only; never a path.
#[tauri::command]
async fn execute_scan_job_plan(
    state: tauri::State<'_, AppState<SystemClock>>,
    job_id: String,
    plan_version: String,
    idempotency_key: String,
) -> Result<PlanExecutionDto, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::execute_scan_job_plan(s, job_id, plan_version, idempotency_key)
    })
    .await
}

/// Discover/classify Git worktrees under configured roots (#196).
/// Read-only; roots come from validated settings, never from the caller.
#[tauri::command]
async fn discover_git_worktrees(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<WorktreeDiscoveryDto, ContractError> {
    run_blocking(state, commands_impl::discover_git_worktrees).await
}

/// Validate a candidate worktree scan root (#196). Side-effect free.
#[tauri::command]
async fn validate_worktree_root(
    state: tauri::State<'_, AppState<SystemClock>>,
    path: String,
) -> Result<ValidateWorktreeRootResponse, ContractError> {
    run_blocking(state, move |s| {
        commands_impl::validate_worktree_root(s, path)
    })
    .await
}

/// Webview's answer to a deferred close request. The request id is echoed back
/// so a late decision for an older request cannot answer a newer one, and a
/// retried decision is idempotent (#93). Sealing the Clean gate and waiting for
/// in-flight Cleans happens on a blocking worker, never on the async runtime or
/// the window-event thread.
#[tauri::command]
async fn resolve_close(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState<SystemClock>>,
    approved: bool,
    request_id: String,
) -> Result<(), ContractError> {
    let decision = if approved {
        CloseDecision::Approved
    } else {
        CloseDecision::Cancelled
    };
    let approval = run_blocking(state, move |s| {
        Ok(s.close_gate.record_decision(decision, &request_id))
    })
    .await?;
    if approval == CloseApproval::Exit {
        app.exit(0);
    }
    Ok(())
}

/// Registration-time pending-state query. When the webview's close listener
/// becomes ready it calls this; any request that arrived while no listener was
/// registered is returned for immediate delivery (never auto-approved) (#93).
#[tauri::command]
async fn notify_close_listener_ready(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<CloseReadyResultDto, ContractError> {
    run_blocking(state, move |s| {
        Ok(CloseReadyResultDto {
            pending_request: s
                .close_gate
                .pending_request()
                .map(|request_id| CloseRequestDto { request_id }),
        })
    })
    .await
}

/// Clear a pending close left by an unreachable listener. Used after bounded
/// listener-registration retries fail, so a later close is a fresh request and
/// cannot be swallowed as `AlreadyPending` (#93). The native close stays
/// prevented until a decision is actually delivered.
#[tauri::command]
async fn reset_pending_close(
    state: tauri::State<'_, AppState<SystemClock>>,
) -> Result<(), ContractError> {
    run_blocking(state, move |s| {
        s.close_gate.reset_pending();
        Ok(())
    })
    .await
}

fn main() {
    let single_instance_guard = match sweeper_desktop::elevation::acquire_startup_single_instance()
    {
        Ok(guard) => guard,
        Err(_) => {
            eprintln!("another Sweeper instance is already running");
            std::process::exit(1);
        }
    };
    let app_state = AppState::new_default().with_single_instance_guard(single_instance_guard);
    // The close hook shares the #93 handshake state with the managed app state;
    // cloning the Arc-backed state keeps one gate, not a second close path.
    let close_state = app_state.clone();
    #[cfg(has_frontend_dist)]
    let context = tauri::generate_context!();
    #[cfg(not(has_frontend_dist))]
    let context = include!(concat!(env!("OUT_DIR"), "/tauri_context.rs"));

    tauri::Builder::default()
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            start_scan,
            get_scan_results,
            cancel_scan,
            preview_clean,
            execute_clean,
            start_analyzer,
            cancel_analyzer,
            explain_item,
            get_settings,
            update_settings,
            validate_custom_path,
            create_pairing,
            list_pairings,
            set_pairing_grants,
            get_agent_setup_bundle,
            get_agent_settings,
            set_consented_agent_roots,
            configure_agent_schedule,
            revoke_pairing,
            list_scan_jobs,
            get_scan_job_report,
            cancel_scan_job,
            get_trust_policy,
            update_trust_policy,
            list_pending_notifications,
            resolve_pending_notification,
            execute_scan_job_plan,
            list_audit_history,
            clear_audit_history,
            discover_git_worktrees,
            validate_worktree_root,
            list_logs,
            read_log,
            get_elevation_status,
            relaunch_elevated,
            resolve_close,
            notify_close_listener_ready,
            reset_pending_close
        ])
        .on_window_event(move |window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // Always prevent the native close first: an unsaved draft must
                // never be lost just because the OS asked the window to close.
                api.prevent_close();
                if let CloseRequest::DeferAndAsk { request_id } = close_state.begin_close_request()
                {
                    let _ = window.emit(CLOSE_REQUESTED_EVENT, CloseRequestDto { request_id });
                }
            }
        })
        .run(context)
        .expect("error while running tauri application");
}
