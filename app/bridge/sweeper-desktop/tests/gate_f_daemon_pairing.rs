//! Gate F daemon pairing tracer (#192): core pairing lifecycle at the
//! externally visible boundary — create/redeem/replay/expiry/revoke and
//! credential-authenticated status. A test host drives the loopback HTTP
//! daemon; the GUI path is driven through the same command implementations
//! the Tauri shell registers. No internals are asserted.

mod common;

use common::*;
use sweeper_desktop::commands_impl;

#[test]
fn paired_host_redeems_code_once_and_status_returns_principal_and_scopes() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Test Host".to_string())
        .expect("GUI creates pairing");
    assert_eq!(created.name, "Test Host");
    assert!(!created.code.is_empty(), "one-time code issued");

    let listed = commands_impl::list_pairings(&fx.state).expect("GUI lists pairings");
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].status,
        sweeper_contract::PairingStatusDto::PendingRedeem
    );

    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    assert_eq!(redeemed["principal_name"], "Test Host");
    let credential = redeemed["credential"].as_str().expect("credential issued");
    assert!(!credential.is_empty());
    let scopes = redeemed["scopes"].as_array().expect("scopes array");
    assert!(scopes.iter().any(|s| s == "status"), "status scope granted");

    let (status, result) = call_tool(fx.addr, Some(credential), &[], "sweeper_status");
    assert_eq!(status, 200, "status body: {result}");
    let structured = &result["result"]["structuredContent"];
    assert_eq!(structured["principal_name"], "Test Host");
    assert!(structured["scopes"]
        .as_array()
        .expect("status scopes")
        .iter()
        .any(|s| s == "status"));

    // The daemon-side redemption is visible through a fresh GUI-side listing:
    // both paths share the same durable store file.
    let listed = commands_impl::list_pairings(&fx.state).expect("GUI lists after redeem");
    assert_eq!(
        listed[0].status,
        sweeper_contract::PairingStatusDto::Redeemed
    );
}

#[test]
fn replayed_code_is_rejected_after_first_redemption() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Replay Host".to_string())
        .expect("create pairing");
    let (status, _) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200);
    let (status, body) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 401, "replayed code must be rejected: {body}");
}

#[test]
fn expired_code_is_rejected_and_lists_as_expired() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Slow Host".to_string()).expect("create pairing");
    fx.clock.advance_secs(601);
    let (status, body) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 401, "expired code must be rejected: {body}");
    let listed = commands_impl::list_pairings(&fx.state).expect("list after expiry");
    assert_eq!(
        listed[0].status,
        sweeper_contract::PairingStatusDto::Expired
    );
}

#[test]
fn revoked_pairing_credentials_and_codes_are_rejected() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Revoked Host".to_string())
        .expect("create pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200);
    let credential = redeemed["credential"].as_str().expect("credential");

    commands_impl::revoke_pairing(&fx.state, created.pairing_id.clone())
        .expect("GUI revokes pairing");
    let (status, _) = call_tool(fx.addr, Some(credential), &[], "sweeper_status");
    assert_eq!(status, 401, "revoked credential must be rejected");

    // A still-pending pairing revoked before redemption cannot redeem either.
    let pending = commands_impl::create_pairing(&fx.state, "Pending Host".to_string())
        .expect("create second pairing");
    commands_impl::revoke_pairing(&fx.state, pending.pairing_id.clone())
        .expect("GUI revokes pending pairing");
    let (status, _) = redeem_code(fx.addr, &pending.code);
    assert_eq!(status, 401, "code of revoked pairing must be rejected");
}

#[test]
fn status_requires_valid_credential_and_loopback_origin() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Auth Host".to_string()).expect("create pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200);
    let credential = redeemed["credential"].as_str().expect("credential");

    let (status, _) = call_tool(fx.addr, None, &[], "sweeper_status");
    assert_eq!(status, 401, "missing credential must be rejected");
    let (status, _) = call_tool(
        fx.addr,
        Some("not-a-real-credential"),
        &[],
        "sweeper_status",
    );
    assert_eq!(status, 401, "bogus credential must be rejected");

    let (status, _) = call_tool(
        fx.addr,
        Some(credential),
        &[("Origin", "https://evil.example")],
        "sweeper_status",
    );
    assert_eq!(status, 403, "foreign Origin must be rejected");

    // Client self-descriptions never authenticate: a tools/call that claims
    // a trusted clientInfo but carries no credential is still rejected.
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {
            "name": "sweeper_status", "arguments": {},
            "clientInfo": { "name": "Auth Host" }
        }
    })
    .to_string();
    let (status, _) = http_post(fx.addr, "/mcp", &body, &[]);
    assert_eq!(
        status, 401,
        "self-described clientInfo must not authenticate"
    );
}

#[test]
fn happy_path_status_asserts_protocol_version_pairing_id_and_exact_scopes() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Fields Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    // Exact scope set (not merely "contains status") on both surfaces:
    // `status` (#192), the profile-scan scopes (#193), the
    // decision/execution scopes (#194), the settings scope (#199),
    // and the worktrees profile scope (#197) granted by default.
    assert_eq!(
        redeemed["scopes"],
        serde_json::json!([
            "status",
            "scan:full",
            "scan:developer-caches",
            "scan:worktrees",
            "decisions",
            "execute",
            "settings"
        ])
    );
    let credential = redeemed["credential"].as_str().expect("credential");
    let (status, result) = call_tool(fx.addr, Some(credential), &[], "sweeper_status");
    assert_eq!(status, 200, "status body: {result}");
    let structured = &result["result"]["structuredContent"];
    // Headerless status: the stateless HTTP transport assumes the MCP
    // backwards-compatibility revision 2025-03-26 (see ADR 0005).
    assert_eq!(structured["protocol_version"], "2025-03-26");
    assert_eq!(structured["pairing_id"], created.pairing_id);
    assert_eq!(
        structured["scopes"],
        serde_json::json!([
            "status",
            "scan:full",
            "scan:developer-caches",
            "scan:worktrees",
            "decisions",
            "execute",
            "settings"
        ])
    );
}

#[test]
fn redeem_at_599s_succeeds_code_as_bearer_fails_and_credential_survives_replay() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Boundary Host".to_string()).expect("create");

    // The one-time code itself is not a credential.
    let (status, _) = call_tool(fx.addr, Some(&created.code), &[], "sweeper_status");
    assert_eq!(status, 401, "presenting the code as Bearer must fail");

    fx.clock.advance_secs(599);
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "redeem at +599s (inside TTL) must succeed: {redeemed}"
    );
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();
    assert_ne!(credential, created.code, "credential must differ from code");

    // A rejected replay does not disturb the live credential.
    let (status, _) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 401, "replay must be rejected");
    let (status, result) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "original credential must still work: {result}");
}

#[test]
fn expired_redeem_clears_code_hash_and_persists() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Expiry Persist".to_string()).expect("create");
    fx.clock.advance_secs(601);
    let (status, _) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 401);
    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fx.state_path).expect("state readable"))
            .expect("state parses");
    assert_eq!(
        raw["pairings"][0]["code_hash"],
        serde_json::Value::Null,
        "expired redeem attempt must clear the persisted code hash"
    );
}

#[test]
fn bearer_scheme_is_case_insensitive_and_whitespace_run_separated() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Bearer Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"].as_str().expect("credential");

    let tool_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "sweeper_status", "arguments": {} }
    })
    .to_string();

    // Scheme matching is ASCII case-insensitive and the separator is the
    // first whitespace run (spaces or tabs, any length).
    for authorization in [
        format!("bearer {credential}"),
        format!("BEARER   {credential}"),
        format!("Bearer\t{credential}"),
        format!("bEaReR\t  {credential}"),
    ] {
        let (status, result) = http_post(
            fx.addr,
            "/mcp",
            &tool_body,
            &[("Authorization", &authorization)],
        );
        assert_eq!(
            status, 200,
            "valid bearer form {authorization:?} must succeed: {result}"
        );
        assert_eq!(
            result["result"]["structuredContent"]["principal_name"], "Bearer Host",
            "valid bearer form {authorization:?} must authenticate: {result}"
        );
    }

    // Missing, wrong-scheme, or credential-less headers stay 401.
    for authorization in [
        format!("Basic {credential}"),
        "Bearer".to_string(),
        "Bearer   ".trim().to_string(),
        credential.to_string(),
        format!("Bear {credential}"),
    ] {
        let (status, _) = http_post(
            fx.addr,
            "/mcp",
            &tool_body,
            &[("Authorization", &authorization)],
        );
        assert_eq!(
            status, 401,
            "garbage authorization {authorization:?} must be 401"
        );
    }
}

#[test]
fn tools_call_requires_status_scope_in_principal() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Scoped Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();

    // Craft a redeemed pairing whose stored scopes lack `status` by editing
    // the durable state file directly (the daemon reloads it per request).
    let edit_scopes = |scopes: serde_json::Value| {
        let raw = std::fs::read_to_string(&fx.state_path).expect("state readable");
        let mut state: serde_json::Value = serde_json::from_str(&raw).expect("state parses");
        state["pairings"][0]["scopes"] = scopes;
        std::fs::write(
            &fx.state_path,
            serde_json::to_string_pretty(&state).expect("serialize state"),
        )
        .expect("state writable");
    };
    edit_scopes(serde_json::json!(["other"]));

    // Authenticated but unscoped: the tools/call is rejected before dispatch
    // and the status tool never executes (no result payload).
    let (status, result) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(
        status, 403,
        "status-scope-less tools/call must be rejected: {result}"
    );
    assert_eq!(
        result["error"]["code"], -32001,
        "scope rejection must use the JSON-RPC auth error shape: {result}"
    );
    assert_eq!(result["error"]["message"], "insufficient scope");
    assert!(
        result.get("result").is_none(),
        "status tool must not execute: {result}"
    );

    // Restoring the scope makes the same credential succeed again, proving
    // the rejection was the scope check and the normal tracer is unaffected.
    edit_scopes(serde_json::json!(["status"]));
    let (status, result) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "rescoped credential must succeed: {result}");
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Scoped Host"
    );
}

#[test]
fn two_pairings_cross_checked_and_garbage_code_rejected() {
    let fx = make_fixture();
    let a = commands_impl::create_pairing(&fx.state, "Host A".to_string()).expect("create A");
    let b = commands_impl::create_pairing(&fx.state, "Host B".to_string()).expect("create B");

    let (status, _) = redeem_code(fx.addr, "totally-garbage-code");
    assert_eq!(status, 401, "garbage code must be rejected");

    let (status, redeemed_a) = redeem_code(fx.addr, &a.code);
    assert_eq!(status, 200);
    let (status, redeemed_b) = redeem_code(fx.addr, &b.code);
    assert_eq!(status, 200);
    let cred_a = redeemed_a["credential"].as_str().expect("cred a");
    let cred_b = redeemed_b["credential"].as_str().expect("cred b");
    assert_ne!(cred_a, cred_b);

    let (status, result) = call_tool(fx.addr, Some(cred_a), &[], "sweeper_status");
    assert_eq!(status, 200);
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Host A"
    );
    assert_eq!(
        result["result"]["structuredContent"]["pairing_id"],
        a.pairing_id
    );

    let (status, result) = call_tool(fx.addr, Some(cred_b), &[], "sweeper_status");
    assert_eq!(status, 200);
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Host B"
    );
    assert_eq!(
        result["result"]["structuredContent"]["pairing_id"],
        b.pairing_id
    );
}
