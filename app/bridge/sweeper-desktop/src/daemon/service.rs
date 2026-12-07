//! Application service over the shared [`PairingStore`]: pairing-code
//! redemption, bearer authentication, and the status payload. Transport
//! independent; the HTTP layer in [`super::http`] is a thin loopback
//! front end over this seam.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::clock::Clock;
use crate::pairing::{AuthenticatedPrincipal, PairingError, PairingStore};

use super::SUPPORTED_PROTOCOL_VERSION;

/// Daemon application service: pairing redemption + MCP tool calls over the
/// shared [`PairingStore`]. Transport-independent at this seam; the HTTP
/// layer in [`super::http`] is a thin loopback front end.
pub struct DaemonService<C: Clock> {
    store: Arc<PairingStore>,
    clock: C,
}

impl<C: Clock> DaemonService<C> {
    /// Create the service over the shared store with an injectable clock.
    pub fn new(store: Arc<PairingStore>, clock: C) -> Self {
        Self { store, clock }
    }

    pub(crate) fn redeem(&self, body: &Value) -> (u16, Value) {
        let code = body.get("code").and_then(Value::as_str).unwrap_or("");
        // The clock is borrowed by the closure so the store samples it
        // inside the locked transaction (see `PairingStore::redeem`).
        match self.store.redeem(code, || self.clock.now_unix_secs()) {
            Ok(redeemed) => (
                200,
                json!({
                    "principal_name": redeemed.principal_name,
                    "credential": redeemed.credential,
                    "scopes": redeemed.scopes,
                }),
            ),
            Err(PairingError::CodeInvalid) => (401, json!({ "error": "pairing code invalid" })),
            Err(_) => (500, json!({ "error": "internal error" })),
        }
    }

    pub(crate) fn authenticate(
        &self,
        authorization: Option<&str>,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        let credential = authorization
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .ok_or_else(unauthorized)?;
        self.store.authenticate(credential).map_err(|e| match e {
            PairingError::Unauthorized => unauthorized(),
            // Store failures (e.g. corrupt state) are a generic 500, never a
            // misleading 401 and never any detail.
            _ => (500, json!({ "error": "internal error" })),
        })
    }

    /// Handle one validated MCP `tools/call` for `sweeper_status`.
    /// Returns the structured status payload: principal name and effective
    /// scopes only — never codes, credentials, or hashes.
    pub fn call_status(&self, principal: &AuthenticatedPrincipal) -> Value {
        json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "protocol_version": SUPPORTED_PROTOCOL_VERSION,
        })
    }
}

fn unauthorized() -> (u16, Value) {
    (401, json!({ "error": "authentication required" }))
}
