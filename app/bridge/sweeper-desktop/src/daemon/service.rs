//! Application service over the shared [`PairingStore`]: pairing-code
//! redemption, bearer authentication, and the status payload. Transport
//! independent; the HTTP layer in [`super::http`] is a thin loopback
//! front end over this seam.

use std::sync::Arc;
use std::time::Instant;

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

    pub(crate) fn redeem(&self, body: &Value, lock_deadline: Instant) -> (u16, Value) {
        let code = body.get("code").and_then(Value::as_str).unwrap_or("");
        // The clock is borrowed by the closure so the store samples it
        // inside the locked transaction (see `PairingStore::redeem`). The
        // connection deadline bounds the lock wait, so a late-body client
        // cannot hold this thread past that deadline on a contended lock.
        match self
            .store
            .redeem(code, || self.clock.now_unix_secs(), Some(lock_deadline))
        {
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
        lock_deadline: Instant,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        let credential = authorization
            .and_then(bearer_credential)
            .ok_or_else(unauthorized)?;
        self.store
            .authenticate(credential, Some(lock_deadline))
            .map_err(|e| match e {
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

/// Extract the credential from a `Bearer` authorization value: the scheme
/// is matched ASCII case-insensitively and separated from the credential by
/// the first whitespace run (spaces, tabs, or a mix, of any length). A
/// missing separator, a different scheme, or an empty credential yields
/// `None` (the caller maps it to the fixed 401).
fn bearer_credential(header: &str) -> Option<&str> {
    let header = header.trim_start();
    let boundary = header.find(|c: char| c.is_whitespace())?;
    let (scheme, rest) = header.split_at(boundary);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let credential = rest.trim();
    (!credential.is_empty()).then_some(credential)
}

fn unauthorized() -> (u16, Value) {
    (401, json!({ "error": "authentication required" }))
}
