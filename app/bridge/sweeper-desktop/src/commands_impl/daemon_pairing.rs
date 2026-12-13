//! GUI pairing-management commands (#192): create a named pairing with a
//! short-lived one-time code, list pairings, and revoke them. All state goes
//! through the shared [`crate::pairing::PairingStore`] the daemon reads, so
//! a revocation here takes effect on the daemon immediately. No command
//! accepts a filesystem path.

use sweeper_contract::{ContractError, CreatePairingResponse, PairingDto, U64String};

use crate::clock::Clock;
use crate::pairing::PairingError;
use crate::AppState;

fn map_error(err: PairingError) -> ContractError {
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
