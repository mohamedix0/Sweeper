//! Gate F daemon agent-settings surface (#199): typed root updates
//! and schedule reads over MCP, plus the audited denial of agent
//! trust-policy writes. Fixtures are shared through
//! `common::daemon_pairing` (TempDir-isolated state, FixedClock).

mod common;

use common::*;
use sweeper_desktop::commands_impl;
use sweeper_desktop::pairing::SetConsentedRootsParams;

/// Canonical (extended-prefix-stripped) spelling of a fixture path.
fn canonical_text(path: &std::path::Path) -> String {
    let canon = std::fs::canonicalize(path).expect("canonicalize fixture");
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => text.into_owned(),
    }
}

/// Redeem a fresh host credential for the agent-settings checks.
fn redeem_host(fx: &Fixture) -> String {
    let created =
        commands_impl::create_pairing(&fx.state, "Settings Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string()
}

/// The pairing id of the most recently created pairing in the fixture.
fn latest_pairing_id(fx: &Fixture) -> String {
    let pairings = fx.state.pairings.list(T0).expect("list pairings");
    pairings.last().expect("one pairing").pairing_id.clone()
}

/// Consent a worktree envelope root through the local store path,
/// mirroring the GUI/setup writer.
fn consent_worktree_envelope(fx: &Fixture, root: &std::path::Path) {
    let root_text = canonical_text(root);
    fx.state
        .pairings
        .set_consented_agent_roots(SetConsentedRootsParams {
            pairing_id: &latest_pairing_id(fx),
            scan_roots: &[],
            worktree_roots: &[root_text],
            now: T0,
        })
        .expect("consent envelope");
}

/// Call `sweeper_update_agent_roots` for one worktree root list.
fn update_worktree_roots(
    fx: &Fixture,
    credential: &str,
    roots: Vec<String>,
) -> (u16, serde_json::Value) {
    call_tool_args(
        fx.addr,
        Some(credential),
        "sweeper_update_agent_roots",
        serde_json::json!({ "root_kind": "worktree", "roots": roots }),
    )
}

/// The MCP error message of a tools/call response body, when present.
fn error_message(body: &serde_json::Value) -> Option<&str> {
    body["error"]["message"].as_str()
}

/// The structured result of a tools/call response body.
fn structured(body: &serde_json::Value) -> serde_json::Value {
    body["result"]["structuredContent"].clone()
}

#[test]
fn mcp_root_update_persists_within_envelope_and_denies_broadening() {
    let fx = make_fixture();
    let credential = redeem_host(&fx);
    let envelope = fx._dir.path().join("envelope");
    let inner = envelope.join("inner");
    let outside = fx._dir.path().join("outside");
    for dir in [&inner, &outside] {
        std::fs::create_dir_all(dir).expect("fixture dirs");
    }
    consent_worktree_envelope(&fx, &envelope);

    // Happy path: a real worktree root inside the envelope applies.
    let (status, body) = update_worktree_roots(&fx, &credential, vec![canonical_text(&inner)]);
    assert_eq!(status, 200, "update body: {body}");
    let payload = structured(&body);
    assert_eq!(payload["kind"], "worktree");
    assert_eq!(payload["roots_revision"], 1);

    // Broadening: a root outside the consented envelope is denied.
    let (status, body) = update_worktree_roots(&fx, &credential, vec![canonical_text(&outside)]);
    assert_eq!(status, 403, "broadening body: {body}");
    assert_eq!(
        error_message(&body),
        Some("root update exceeds consented roots")
    );

    // Protected paths are denied deterministically, whatever the kind.
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        "sweeper_update_agent_roots",
        serde_json::json!({
            "root_kind": "scan",
            "roots": [format!("{}:\\Windows", 'C')],
        }),
    );
    assert_eq!(
        status, 200,
        "validation denials are JSON-RPC errors: {body}"
    );
    assert_eq!(error_message(&body), Some("root is a protected path"));
}

#[test]
fn mcp_schedule_read_defaults_to_declined_without_wakeup() {
    let fx = make_fixture();
    let credential = redeem_host(&fx);
    let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_get_schedule");
    assert_eq!(status, 200, "schedule body: {body}");
    let payload = structured(&body);
    assert_eq!(payload["consent"], "declined");
    assert_eq!(payload["due"], false);
    assert_eq!(
        payload["next_due_at_unix_secs"],
        serde_json::Value::Null,
        "no schedule exists when declined"
    );
}

#[test]
fn mcp_trust_write_attempt_is_denied_and_audited() {
    let fx = make_fixture();
    let credential = redeem_host(&fx);
    let (status, body) = call_tool_args(
        fx.addr,
        Some(&credential),
        "sweeper_set_trust_policy",
        serde_json::json!({ "rules": [] }),
    );
    assert_eq!(status, 403, "trust write body: {body}");
    assert_eq!(
        error_message(&body),
        Some("trust policy can only be modified by the local user")
    );
    // The attempt is in the durable pairing audit trail.
    let state_text = std::fs::read_to_string(&fx.state_path).expect("state file");
    assert!(
        state_text.contains("trust_policy_write_denied"),
        "attempted trust writes must be audited"
    );
    // And the effective-permissions read still reports the policy as
    // agent-read-only, with the local rule visible only when the
    // local user wrote one.
    let (status, body) = call_tool(
        fx.addr,
        Some(&credential),
        &[],
        "sweeper_get_effective_permissions",
    );
    assert_eq!(status, 200, "permissions body: {body}");
    let payload = structured(&body);
    assert_eq!(payload["trust_policy_writable"], false);
    assert_eq!(payload["schedule"]["consent"], "declined");
}
