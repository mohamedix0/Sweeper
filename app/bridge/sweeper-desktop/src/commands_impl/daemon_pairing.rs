//! GUI pairing-management commands (#192): create a named pairing with a
//! short-lived one-time code, list pairings, and revoke them. All state goes
//! through the shared [`crate::pairing::PairingStore`] the daemon reads, so
//! a revocation here takes effect on the daemon immediately. No command
//! accepts a filesystem path.

use std::time::{Duration, Instant};

use sweeper_contract::{
    AgentScheduleDto, AgentSettingsDto, AgentSetupBundleDto, ConfigureAgentScheduleParams,
    ContractError, CreatePairingResponse, PairingDto, SetupQuestionDto, U64String,
};

use crate::agent_schedule::{
    build_setup_bundle, ScheduleConsent, ScheduleMode, ScheduleSetupError, ScheduleSpec,
    SetupAnswers, StoredAgentSchedule, TriggerCondition, WEEKLY_INTERVAL_SECS,
};
use crate::clock::Clock;
use crate::daemon::{AgentRootKind, AgentSettingsError, DaemonService};
use crate::pairing::{AgentSettingsSnapshot, PairingError};
use crate::AppState;

/// Bound for GUI agent-settings validation walks (#199), mirroring
/// the pairing store's GUI lock-acquire bound: a local operator's
/// console action never walks proposed trees indefinitely.
const AGENT_SETTINGS_VALIDATION_SECS: u64 = 10;

pub(crate) fn map_error(err: PairingError) -> ContractError {
    // Every variant is mapped explicitly with its own fixed, sanitized
    // reason: no catch-all may relabel one failure as another, and no
    // path, OS, or secret detail crosses IPC.
    match err {
        PairingError::CodeInvalid => ContractError::InvalidInput {
            reason: "pairing code invalid".into(),
        },
        PairingError::Unauthorized => ContractError::SessionInvalid {
            reason: "authentication required".into(),
        },
        PairingError::NotFound => ContractError::NotFound {
            reason: "pairing not found".into(),
        },
        PairingError::NameRequired => ContractError::InvalidInput {
            reason: "pairing name is required".into(),
        },
        PairingError::NameTooLong => ContractError::InvalidInput {
            reason: "pairing name is too long".into(),
        },
        // The GUI never applies agent root updates (#199); if the
        // store ever surfaces broadening here it is an input error,
        // never a broadening of GUI authority.
        PairingError::RootBroadeningDenied => ContractError::InvalidInput {
            reason: "root update exceeds consented roots".into(),
        },
        // Persistence failures (including a corrupt or unreadable state
        // file, or no derivable state path) get their own fixed category
        // (mirrors update_settings).
        PairingError::PersistFailed => ContractError::Internal {
            reason: "failed to persist pairings".into(),
        },
        // Randomness failure gets its own fixed reason; it is not a
        // persistence failure.
        PairingError::RandomUnavailable => ContractError::Internal {
            reason: "secure randomness unavailable".into(),
        },
    }
}

/// `create_pairing` implementation. The one-time code is returned exactly
/// once; only its hash is persisted.
pub fn create_pairing<C: Clock>(
    state: &AppState<C>,
    name: String,
) -> Result<CreatePairingResponse, ContractError> {
    // The clock is borrowed by the closure so the store samples it inside
    // the locked transaction (see `PairingStore::create`).
    let (summary, code) = state
        .pairings
        .create(&name, || state.clock.now_unix_secs())
        .map_err(map_error)?;
    Ok(CreatePairingResponse {
        pairing_id: summary.pairing_id,
        name: name.trim().to_string(),
        code,
        expires_at_unix_secs: U64String(summary.expires_at_unix_secs),
    })
}

/// `list_pairings` implementation. Never includes codes or credentials.
pub fn list_pairings<C: Clock>(state: &AppState<C>) -> Result<Vec<PairingDto>, ContractError> {
    state
        .pairings
        .list(state.clock.now_unix_secs())
        .map_err(map_error)
}

/// `set_pairing_grants` implementation (#195 round 2): replace one
/// pairing's granted root/project labels (empty lists are an explicit
/// clear back to unrestricted-by-label) and return the updated DTO.
/// Local GUI only — no daemon/MCP surface writes grants.
///
/// Round 3: the narrowed scope and its new revision are published to
/// the job-store mirror BEFORE success is reported (fail closed when
/// publication fails), so a request authenticated under the previous
/// grants cannot continue under the stale wider mirror after this
/// command succeeds. Explicit clears publish empty lists the same way.
pub fn set_pairing_grants<C: Clock>(
    state: &AppState<C>,
    pairing_id: String,
    granted_roots: Vec<String>,
    granted_projects: Vec<String>,
) -> Result<PairingDto, ContractError> {
    let dto = state
        .pairings
        .set_grants(crate::pairing::SetGrantsParams {
            pairing_id: &pairing_id,
            granted_roots: &granted_roots,
            granted_projects: &granted_projects,
            now: state.clock.now_unix_secs(),
        })
        .map_err(map_error)?;
    let (roots, projects, revision) = state
        .pairings
        .grants_snapshot(&pairing_id)
        .map_err(map_error)?;
    state
        .jobs
        .set_principal_scope(
            crate::jobs::PrincipalScope {
                pairing_id: pairing_id.clone(),
                granted_roots: roots,
                granted_projects: projects,
                revision,
            },
            state.clock.now_unix_secs(),
        )
        .map_err(|_| ContractError::Internal {
            reason: "failed to publish pairing grants".into(),
        })?;
    Ok(dto)
}

/// Map an agent-settings service failure to its fixed GUI category:
/// no catch-all may relabel one failure as another, and no path
/// detail crosses IPC.
fn map_agent_settings_error(err: AgentSettingsError) -> ContractError {
    match err {
        AgentSettingsError::InsufficientScope => ContractError::SessionInvalid {
            reason: "authentication required".into(),
        },
        AgentSettingsError::InvalidRoot => ContractError::InvalidInput {
            reason: "consented root is invalid".into(),
        },
        AgentSettingsError::ProtectedRoot => ContractError::InvalidInput {
            reason: "consented root is a protected path".into(),
        },
        AgentSettingsError::LinkPointRoot => ContractError::InvalidInput {
            reason: "consented root is a link point".into(),
        },
        AgentSettingsError::RootBroadeningDenied => ContractError::InvalidInput {
            reason: "root update exceeds consented roots".into(),
        },
        AgentSettingsError::ValidationTimedOut => ContractError::InvalidInput {
            reason: "root validation timed out".into(),
        },
        AgentSettingsError::TrustPolicyUserOnly => ContractError::InvalidInput {
            reason: "trust policy is writable only by the local user".into(),
        },
        AgentSettingsError::InvalidSchedule(setup) => ContractError::InvalidInput {
            reason: match setup {
                ScheduleSetupError::InvalidInterval => {
                    "schedule interval must be positive".to_string()
                }
                ScheduleSetupError::TriggerRequired => "trigger condition is required".to_string(),
                ScheduleSetupError::InvalidTrigger => "trigger condition is invalid".to_string(),
            },
        },
        AgentSettingsError::Internal => ContractError::Internal {
            reason: "agent settings operation failed".into(),
        },
    }
}

fn schedule_dto(stored: &StoredAgentSchedule) -> AgentScheduleDto {
    let (consent, kind, interval_secs, trigger_path, trigger_threshold_bytes) =
        match &stored.consent {
            ScheduleConsent::Declined => ("declined", None, None, None, None),
            ScheduleConsent::Enabled(ScheduleSpec::Interval { interval_secs }) => (
                "enabled",
                Some("interval".to_string()),
                Some(U64String(*interval_secs)),
                None,
                None,
            ),
            ScheduleConsent::Enabled(ScheduleSpec::Trigger { condition }) => {
                let TriggerCondition::FreeSpaceBelow {
                    path,
                    threshold_bytes,
                } = condition;
                (
                    "enabled",
                    Some("trigger".to_string()),
                    None,
                    Some(path.clone()),
                    Some(U64String(*threshold_bytes)),
                )
            }
        };
    AgentScheduleDto {
        consent: consent.to_string(),
        kind,
        interval_secs,
        trigger_path,
        trigger_threshold_bytes,
        configured_at_unix_secs: U64String(stored.configured_at_unix_secs),
        last_evaluated_at_unix_secs: stored.last_evaluated_at_unix_secs.map(U64String),
        last_due_at_unix_secs: stored.last_due_at_unix_secs.map(U64String),
    }
}

fn settings_dto(snapshot: &AgentSettingsSnapshot) -> AgentSettingsDto {
    AgentSettingsDto {
        consented_scan_roots: snapshot.consented_scan_roots.clone(),
        consented_worktree_roots: snapshot.consented_worktree_roots.clone(),
        scan_roots: snapshot.scan_roots.clone(),
        worktree_roots: snapshot.worktree_roots.clone(),
        roots_revision: U64String(snapshot.roots_revision),
        schedule: schedule_dto(&snapshot.schedule),
    }
}

fn agent_settings<C: Clock>(
    state: &AppState<C>,
    pairing_id: &str,
) -> Result<AgentSettingsDto, ContractError> {
    let snapshot = state
        .pairings
        .agent_settings_snapshot(pairing_id, None)
        .map_err(map_error)?;
    Ok(settings_dto(&snapshot))
}

/// `get_agent_setup_bundle` implementation (#199): the scheduling
/// questions + proposed default the local setup flow asks (pure
/// bundle from `agent_schedule`, no state read).
pub fn get_agent_setup_bundle<C: Clock>(
    _state: &AppState<C>,
) -> Result<AgentSetupBundleDto, ContractError> {
    let bundle = build_setup_bundle();
    let (kind, interval_secs) = match &bundle.proposed_default {
        ScheduleSpec::Interval { interval_secs } => ("interval", *interval_secs),
        ScheduleSpec::Trigger { .. } => ("trigger", WEEKLY_INTERVAL_SECS),
    };
    Ok(AgentSetupBundleDto {
        questions: bundle
            .questions
            .into_iter()
            .map(|question| SetupQuestionDto {
                id: question.id,
                prompt: question.prompt,
            })
            .collect(),
        proposed_default_kind: kind.to_string(),
        proposed_default_interval_secs: U64String(interval_secs),
    })
}

/// `get_agent_settings` implementation (#199): inspect one pairing's
/// consented envelopes, active roots/revision, and schedule.
pub fn get_agent_settings<C: Clock>(
    state: &AppState<C>,
    pairing_id: String,
) -> Result<AgentSettingsDto, ContractError> {
    agent_settings(state, &pairing_id)
}

/// `set_consented_agent_roots` implementation (#199): the local user
/// consents a root envelope through the same validation pipeline as
/// agent updates (real directories, Protected Paths, Link Points;
/// bounded by a GUI validation deadline). Local GUI only — no
/// daemon/MCP surface writes the envelope.
pub fn set_consented_agent_roots<C: Clock>(
    state: &AppState<C>,
    pairing_id: String,
    consented_scan_roots: Vec<String>,
    consented_worktree_roots: Vec<String>,
) -> Result<AgentSettingsDto, ContractError> {
    let deadline = Instant::now() + Duration::from_secs(AGENT_SETTINGS_VALIDATION_SECS);
    let scan_roots = DaemonService::<C>::validate_consented_roots(
        AgentRootKind::Scan,
        &consented_scan_roots,
        Some(deadline),
    )
    .map_err(map_agent_settings_error)?;
    let worktree_roots = DaemonService::<C>::validate_consented_roots(
        AgentRootKind::Worktree,
        &consented_worktree_roots,
        Some(deadline),
    )
    .map_err(map_agent_settings_error)?;
    state
        .pairings
        .set_consented_agent_roots(crate::pairing::SetConsentedRootsParams {
            pairing_id: &pairing_id,
            scan_roots: &scan_roots,
            worktree_roots: &worktree_roots,
            now: state.clock.now_unix_secs(),
        })
        .map_err(map_error)?;
    agent_settings(state, &pairing_id)
}

fn parse_optional_u64(value: &Option<String>, reason: &str) -> Result<Option<u64>, ContractError> {
    match value {
        None => Ok(None),
        Some(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<u64>()
                .map(Some)
                .map_err(|_| ContractError::InvalidInput {
                    reason: reason.to_string(),
                })
        }
    }
}

fn schedule_mode(mode: &Option<String>) -> Result<Option<ScheduleMode>, ContractError> {
    match mode.as_deref() {
        None => Ok(None),
        Some("interval") => Ok(Some(ScheduleMode::Interval)),
        Some("trigger") => Ok(Some(ScheduleMode::Trigger)),
        Some(_) => Err(ContractError::InvalidInput {
            reason: "schedule mode is invalid".into(),
        }),
    }
}

fn schedule_trigger(
    trigger_path: Option<String>,
    trigger_threshold_bytes: Option<u64>,
) -> Option<TriggerCondition> {
    match (trigger_path, trigger_threshold_bytes) {
        (None, None) => None,
        (path, threshold) => Some(TriggerCondition::FreeSpaceBelow {
            path: path.unwrap_or_default(),
            threshold_bytes: threshold.unwrap_or(0),
        }),
    }
}

/// `configure_agent_schedule` implementation (#199): apply the local
/// user's setup answers (the GUI surface of
/// `build_setup_bundle`/`ScheduleConsent::resolve`) through the typed
/// service operation. Schedule consent is the user's decision: no
/// MCP/agent surface reaches this command.
pub fn configure_agent_schedule<C: Clock>(
    state: &AppState<C>,
    params: ConfigureAgentScheduleParams,
) -> Result<AgentSettingsDto, ContractError> {
    let ConfigureAgentScheduleParams {
        pairing_id,
        scheduling_enabled,
        mode,
        interval_secs,
        trigger_path,
        trigger_threshold_bytes,
    } = params;
    // Declining always wins (see `ScheduleConsent::resolve`): when the
    // user clears scheduling, malformed mode/interval/threshold text
    // still sitting in the form must not block recording the decline,
    // so schedule values are parsed only for an enabled schedule.
    let answers = if scheduling_enabled {
        let threshold =
            parse_optional_u64(&trigger_threshold_bytes, "trigger threshold is invalid")?;
        SetupAnswers {
            scheduling_enabled,
            mode: schedule_mode(&mode)?,
            interval_secs: parse_optional_u64(&interval_secs, "schedule interval is invalid")?,
            trigger: schedule_trigger(trigger_path, threshold),
        }
    } else {
        SetupAnswers {
            scheduling_enabled,
            mode: None,
            interval_secs: None,
            trigger: None,
        }
    };
    let service = DaemonService::new(state.pairings.clone(), state.clock.clone());
    service
        .configure_schedule_from_setup(&pairing_id, &answers)
        .map_err(map_agent_settings_error)?;
    agent_settings(state, &pairing_id)
}

/// `revoke_pairing` implementation. Terminal and idempotent for an
/// already-revoked id; unknown ids are `NotFound`.
pub fn revoke_pairing<C: Clock>(
    state: &AppState<C>,
    pairing_id: String,
) -> Result<(), ContractError> {
    state
        .pairings
        .revoke(&pairing_id, state.clock.now_unix_secs())
        .map_err(map_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_error_maps_every_variant_explicitly() {
        assert_eq!(
            map_error(PairingError::CodeInvalid),
            ContractError::InvalidInput {
                reason: "pairing code invalid".into()
            }
        );
        assert_eq!(
            map_error(PairingError::Unauthorized),
            ContractError::SessionInvalid {
                reason: "authentication required".into()
            }
        );
        assert_eq!(
            map_error(PairingError::NotFound),
            ContractError::NotFound {
                reason: "pairing not found".into()
            }
        );
        assert_eq!(
            map_error(PairingError::NameRequired),
            ContractError::InvalidInput {
                reason: "pairing name is required".into()
            }
        );
        assert_eq!(
            map_error(PairingError::NameTooLong),
            ContractError::InvalidInput {
                reason: "pairing name is too long".into()
            }
        );
        assert_eq!(
            map_error(PairingError::PersistFailed),
            ContractError::Internal {
                reason: "failed to persist pairings".into()
            }
        );
        assert_eq!(
            map_error(PairingError::RandomUnavailable),
            ContractError::Internal {
                reason: "secure randomness unavailable".into()
            }
        );
    }
}
