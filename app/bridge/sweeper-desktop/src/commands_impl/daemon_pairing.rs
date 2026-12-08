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
    match err {
        PairingError::NameRequired => ContractError::InvalidInput {
            reason: "pairing name is required".into(),
        },
        PairingError::NameTooLong => ContractError::InvalidInput {
            reason: "pairing name is too long".into(),
        },
        PairingError::NotFound => ContractError::NotFound {
            reason: "pairing not found".into(),
        },
        // Randomness failure gets its own fixed reason; it is not a
        // persistence failure.
        PairingError::RandomUnavailable => ContractError::Internal {
            reason: "secure randomness unavailable".into(),
        },
        // Sanitized fixed category: persistence failures (including a
        // corrupt or unreadable state file, or no derivable state path)
        // never leak paths or OS detail across IPC (mirrors update_settings).
        _ => ContractError::Internal {
            reason: "failed to persist pairings".into(),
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
