//! Gate F daemon pairing tracer (#192): externally visible behaviour at the
//! MCP tool-call boundary. A test host drives the loopback HTTP daemon; the
//! GUI path is driven through the same command implementations the Tauri
//! shell registers. No internals are asserted.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use sweeper_desktop::clock::FixedClock;
use sweeper_desktop::commands_impl;
use sweeper_desktop::daemon::{spawn_loopback, DaemonService};
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::AppState;

const T0: u64 = 1_800_000_000;

struct Fixture {
    _dir: tempfile::TempDir,
    state: AppState<FixedClock>,
    clock: FixedClock,
    addr: SocketAddr,
    state_path: PathBuf,
}

fn make_fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    let clock = FixedClock::new(T0);
    let mut state = AppState::with_clock(clock.clone());
    state.pairings = Arc::new(PairingStore::with_path(state_path.clone()));
    let daemon_store = Arc::new(PairingStore::with_path(state_path.clone()));
    let service = DaemonService::new(daemon_store, clock.clone());
    let (addr, _join) = spawn_loopback(service).expect("daemon binds loopback");
    Fixture {
        _dir: dir,
        state,
        clock,
        addr,
        state_path,
    }
}

/// Minimal raw-HTTP test host: one POST, reads the full response.
fn http_post(
    addr: SocketAddr,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("numeric status");
    let body_start = raw.find("\r\n\r\n").expect("header/body split");
    let json: serde_json::Value =
        serde_json::from_str(raw[body_start + 4..].trim()).expect("JSON response body");
    (status, json)
}

fn redeem_code(addr: SocketAddr, code: &str) -> (u16, serde_json::Value) {
    let body = serde_json::json!({ "code": code }).to_string();
    http_post(addr, "/pairings/redeem", &body, &[])
}

fn call_status(
    addr: SocketAddr,
    credential: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "sweeper_status", "arguments": {} }
    })
    .to_string();
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    let auth;
    if let Some(credential) = credential {
        auth = format!("Bearer {credential}");
        headers.push(("Authorization", &auth));
    }
    http_post(addr, "/mcp", &body, &headers)
}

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

    let (status, result) = call_status(fx.addr, Some(credential), &[]);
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
    let (status, _) = call_status(fx.addr, Some(credential), &[]);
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

    let (status, _) = call_status(fx.addr, None, &[]);
    assert_eq!(status, 401, "missing credential must be rejected");
    let (status, _) = call_status(fx.addr, Some("not-a-real-credential"), &[]);
    assert_eq!(status, 401, "bogus credential must be rejected");

    let (status, _) = call_status(
        fx.addr,
        Some(credential),
        &[("Origin", "https://evil.example")],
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
fn pairing_state_is_durable_across_restart_and_never_stores_plaintext_secrets() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Durable Host".to_string())
        .expect("create pairing");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200);
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();

    // Plaintext secrets never touch disk; audit events do (without secrets).
    let raw = std::fs::read_to_string(&fx.state_path).expect("state file readable");
    assert!(
        !raw.contains(&created.code),
        "one-time code must not be persisted"
    );
    assert!(
        !raw.contains(&credential),
        "credential must not be persisted"
    );
    assert!(raw.contains("pairing_created"), "audit records creation");
    assert!(raw.contains("pairing_redeemed"), "audit records redemption");

    // A brand-new daemon over the same file (simulated restart) still
    // authenticates the previously redeemed credential.
    let restarted_store = Arc::new(PairingStore::with_path(fx.state_path.clone()));
    let service = DaemonService::new(restarted_store, fx.clock.clone());
    let (addr, _join) = spawn_loopback(service).expect("restarted daemon binds");
    let (status, result) = call_status(addr, Some(&credential), &[]);
    assert_eq!(status, 200, "status after restart: {result}");
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Durable Host"
    );

    // Status responses expose no secret material either.
    let status_text = result.to_string();
    assert!(!status_text.contains(&created.code));
    assert!(!status_text.contains(&credential));
}
