//! Gate F daemon pairing tracer (#192): externally visible behaviour at the
//! MCP tool-call boundary. A test host drives the loopback HTTP daemon; the
//! GUI path is driven through the same command implementations the Tauri
//! shell registers. No internals are asserted.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use sweeper_desktop::clock::{FixedClock, SystemClock};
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
    http_post_with_host(HttpPostParams {
        addr,
        path,
        body,
        headers,
        host: Some("127.0.0.1"),
    })
}

/// Parameters for [`http_post_with_host`].
struct HttpPostParams<'a> {
    addr: SocketAddr,
    path: &'a str,
    body: &'a str,
    headers: &'a [(&'a str, &'a str)],
    host: Option<&'a str>,
}

/// Like [`http_post`] but with a caller-controlled `Host` header
/// (`None` omits it entirely, for the Host-header table-drive).
fn http_post_with_host(params: HttpPostParams) -> (u16, serde_json::Value) {
    let (status, raw_body) = http_post_raw(params);
    let json: serde_json::Value =
        serde_json::from_str(raw_body.trim()).expect("JSON response body");
    (status, json)
}

/// Raw variant of [`http_post_with_host`]: returns the status and the exact
/// response body text (so empty-body responses can be asserted directly).
fn http_post_raw(params: HttpPostParams) -> (u16, String) {
    let HttpPostParams {
        addr,
        path,
        body,
        headers,
        host,
    } = params;
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    let mut request = format!("POST {path} HTTP/1.1\r\nContent-Type: application/json\r\n");
    if let Some(host) = host {
        request.push_str(&format!("Host: {host}\r\n"));
    }
    request.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n",
        body.len()
    ));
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
    (status, raw[body_start + 4..].to_string())
}

/// Send raw request bytes (optionally half-closing the write side, to model
/// an EOF-truncated body) and return the complete raw response text.
fn http_raw_full_response(addr: SocketAddr, request: &[u8], half_close: bool) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect daemon");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("read timeout");
    stream.write_all(request).expect("write request");
    if half_close {
        stream
            .shutdown(std::net::Shutdown::Write)
            .expect("half-close write side");
    }
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    raw
}

/// Send raw request bytes (optionally half-closing the write side, to model
/// an EOF-truncated body) and return status + exact response body text.
fn http_raw_request(addr: SocketAddr, request: &[u8], half_close: bool) -> (u16, String) {
    let raw = http_raw_full_response(addr, request, half_close);
    let status: u16 = raw
        .split_whitespace()
        .nth(1)
        .expect("status token")
        .parse()
        .expect("numeric status");
    let body_start = raw.find("\r\n\r\n").expect("header/body split");
    (status, raw[body_start + 4..].to_string())
}

/// Chunked-transfer encoding of `body`, split after `split_at` bytes with a
/// chunk extension on the first chunk and one trailer line.
fn chunked_body(body: &str, split_at: usize) -> String {
    let (first, rest) = body.split_at(split_at);
    format!(
        "{:x};ext=1\r\n{}\r\n{:x}\r\n{}\r\n0\r\nX-Trailer: done\r\n\r\n",
        first.len(),
        first,
        rest.len(),
        rest
    )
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

fn call_initialize(addr: SocketAddr, requested_version: &str) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": requested_version, "capabilities": {}, "clientInfo": { "name": "gate-f-host", "version": "0" } }
    })
    .to_string();
    http_post(addr, "/mcp", &body, &[])
}

#[test]
fn initialize_handshake_echoes_supported_protocol_version() {
    let fx = make_fixture();
    let (status, body) = call_initialize(fx.addr, "2025-11-25");
    assert_eq!(status, 200, "initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");

    // Unsupported-version behaviour is pinned: the tracer negotiates by
    // answering with its single supported revision, never echoing back an
    // unsupported request and never failing the handshake with an error.
    let (status, body) = call_initialize(fx.addr, "1999-01-01");
    assert_eq!(status, 200, "unsupported initialize body: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(body["result"]["serverInfo"]["name"], "sweeper-daemon");
}

#[test]
fn initialized_notification_returns_202_with_empty_body() {
    let fx = make_fixture();
    let body = serde_json::json!({
        "jsonrpc": "2.0", "method": "notifications/initialized", "params": {}
    })
    .to_string();
    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "initialized notification must be accepted");
    assert_eq!(raw_body, "", "initialized notification must have no body");
}

#[test]
fn happy_path_status_asserts_protocol_version_pairing_id_and_exact_scopes() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Fields Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    // Exact scope set (not merely "contains status") on both surfaces.
    assert_eq!(redeemed["scopes"], serde_json::json!(["status"]));
    let credential = redeemed["credential"].as_str().expect("credential");
    let (status, result) = call_status(fx.addr, Some(credential), &[]);
    assert_eq!(status, 200, "status body: {result}");
    let structured = &result["result"]["structuredContent"];
    assert_eq!(structured["protocol_version"], "2025-11-25");
    assert_eq!(structured["pairing_id"], created.pairing_id);
    assert_eq!(structured["scopes"], serde_json::json!(["status"]));
}

#[test]
fn origin_table_drive_on_both_endpoints() {
    let fx = make_fixture();
    let allowed = [
        "http://localhost:43117",
        "http://127.0.0.1:43117",
        "http://[::1]:43117",
        "http://127.0.0.2:43117",
    ];
    let rejected = [
        "https://localhost.evil.example",
        "https://127.0.0.1.evil.example",
        "https://127.0.0.1.evil.example:443",
        "http://a127.0.0.1",
        "http://user@localhost:43117",
        "http://localhost@evil.example",
        "http://[localhost]:43117",
        "http://localhost.:43117",
        "http://evil.example",
        "http://::1",
    ];
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    for origin in allowed {
        // /mcp: a valid loopback Origin proceeds (unauthenticated initialize).
        let (status, _) = http_post(fx.addr, "/mcp", &init_body, &[("Origin", origin)]);
        assert_eq!(status, 200, "allowed Origin must proceed on /mcp: {origin}");
        // /pairings/redeem: proceeds past the gate (401 for a garbage code,
        // which is distinct from a 403 gate rejection).
        let body = serde_json::json!({ "code": "garbage-code" }).to_string();
        let (status, _) = http_post(fx.addr, "/pairings/redeem", &body, &[("Origin", origin)]);
        assert_eq!(
            status, 401,
            "allowed Origin must proceed on redeem: {origin}"
        );
    }
    for origin in rejected {
        let (status, _) = http_post(fx.addr, "/mcp", &init_body, &[("Origin", origin)]);
        assert_eq!(
            status, 403,
            "foreign Origin must be rejected on /mcp: {origin}"
        );
        let body = serde_json::json!({ "code": "garbage-code" }).to_string();
        let (status, _) = http_post(fx.addr, "/pairings/redeem", &body, &[("Origin", origin)]);
        assert_eq!(
            status, 403,
            "foreign Origin must be rejected on redeem: {origin}"
        );
    }
}

#[test]
fn host_header_must_be_present_and_loopback() {
    let fx = make_fixture();
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    for (host, expected, label) in [
        (None, 403u16, "missing Host"),
        (Some("evil.example"), 403, "foreign Host"),
        (Some("localhost.evil.example"), 403, "suffix Host"),
        (Some("a127.0.0.1"), 403, "prefixed Host"),
        (Some("user@localhost:43117"), 403, "userinfo Host"),
        (Some("[localhost]:43117"), 403, "bracketed localhost Host"),
        (Some("localhost:43117"), 200, "localhost Host"),
        (Some("127.0.0.1:43117"), 200, "ipv4 Host"),
        (Some("[::1]:43117"), 200, "ipv6 Host"),
        (Some("127.0.0.2:43117"), 200, "127/8 Host"),
    ] {
        let (status, _) = http_post_with_host(HttpPostParams {
            addr: fx.addr,
            path: "/mcp",
            body: &init_body,
            headers: &[],
            host,
        });
        assert_eq!(status, expected, "{label} must yield {expected}");
    }
    // The requirement applies to the redeem endpoint too.
    let body = serde_json::json!({ "code": "garbage" }).to_string();
    let (status, _) = http_post_with_host(HttpPostParams {
        addr: fx.addr,
        path: "/pairings/redeem",
        body: &body,
        headers: &[],
        host: None,
    });
    assert_eq!(status, 403, "missing Host must be rejected on redeem");
}

#[test]
fn redeem_at_599s_succeeds_code_as_bearer_fails_and_credential_survives_replay() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Boundary Host".to_string()).expect("create");

    // The one-time code itself is not a credential.
    let (status, _) = call_status(fx.addr, Some(&created.code), &[]);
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
    let (status, result) = call_status(fx.addr, Some(&credential), &[]);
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

    let (status, result) = call_status(fx.addr, Some(cred_a), &[]);
    assert_eq!(status, 200);
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Host A"
    );
    assert_eq!(
        result["result"]["structuredContent"]["pairing_id"],
        a.pairing_id
    );

    let (status, result) = call_status(fx.addr, Some(cred_b), &[]);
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

#[test]
fn whitespace_name_rejected_revoked_lists_revoked_and_hashes_cleared() {
    let fx = make_fixture();
    let err = commands_impl::create_pairing(&fx.state, "   ".to_string())
        .expect_err("whitespace-only name must be rejected");
    match err {
        sweeper_contract::ContractError::InvalidInput { reason } => {
            assert_eq!(reason, "pairing name is required");
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }

    let created =
        commands_impl::create_pairing(&fx.state, "Revoke List".to_string()).expect("create");
    let (status, _redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200);
    commands_impl::revoke_pairing(&fx.state, created.pairing_id.clone()).expect("revoke");
    // Idempotent re-revoke is a success, not an error.
    commands_impl::revoke_pairing(&fx.state, created.pairing_id.clone())
        .expect("re-revoke must be idempotent Ok");

    let listed = commands_impl::list_pairings(&fx.state).expect("list after revoke");
    assert_eq!(listed.len(), 1);
    assert_eq!(
        listed[0].status,
        sweeper_contract::PairingStatusDto::Revoked
    );

    let raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fx.state_path).expect("state readable"))
            .expect("state parses");
    assert_eq!(
        raw["pairings"][0]["credential_hash"],
        serde_json::Value::Null,
        "revoke must clear the persisted credential hash"
    );
    assert_eq!(raw["pairings"][0]["code_hash"], serde_json::Value::Null);
}

#[test]
fn overly_long_name_rejected() {
    let fx = make_fixture();
    let long_name = "x".repeat(129);
    let err = commands_impl::create_pairing(&fx.state, long_name)
        .expect_err("name over the cap must be rejected");
    match err {
        sweeper_contract::ContractError::InvalidInput { reason } => {
            assert_eq!(reason, "pairing name is too long");
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    // Nothing was persisted.
    assert!(commands_impl::list_pairings(&fx.state)
        .expect("list")
        .is_empty());
}

#[test]
fn corrupt_state_fails_closed_and_is_not_clobbered() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Corrupt Host".to_string()).expect("create");
    std::fs::write(&fx.state_path, "this is not json {{{").expect("write corrupt state");

    // GUI seam: sanitized Internal error, never a silent empty list.
    let err = commands_impl::list_pairings(&fx.state).expect_err("corrupt state must fail closed");
    match err {
        sweeper_contract::ContractError::Internal { reason } => {
            assert_eq!(reason, "failed to persist pairings");
        }
        other => panic!("expected Internal, got {other:?}"),
    }
    // Daemon seam: generic 500, no detail.
    let (status, body) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 500, "corrupt state redeem must be 500: {body}");
    assert_eq!(body, serde_json::json!({ "error": "internal error" }));

    // The corrupt file is left exactly as found (never overwritten/reset).
    let after = std::fs::read_to_string(&fx.state_path).expect("state readable");
    assert_eq!(
        after, "this is not json {{{",
        "corrupt state must not be clobbered"
    );
}

#[test]
fn concurrent_store_instances_redeem_exactly_once_and_lose_no_creates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("daemon-state.json");
    let store_a = std::sync::Arc::new(PairingStore::with_path(path.clone()));
    let store_b = std::sync::Arc::new(PairingStore::with_path(path.clone()));

    // Interleaved creates from two "process" store instances: none lost.
    let mut handles = Vec::new();
    for (idx, store) in [store_a.clone(), store_b.clone()].into_iter().enumerate() {
        let store = store.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..5 {
                store
                    .create(&format!("Thread{idx} Host{i}"), || T0)
                    .expect("concurrent create");
            }
        }));
    }
    for h in handles {
        h.join().expect("thread joined");
    }
    let listed = store_a.list(T0).expect("list after concurrent creates");
    assert_eq!(listed.len(), 10, "no concurrent create may be lost");

    // Two instances racing to redeem one code: exactly one wins.
    let (_, code) = store_b.create("Race Host", || T0).expect("race create");
    let s1 = store_a.clone();
    let s2 = store_b.clone();
    let code1 = code.clone();
    let t1 = std::thread::spawn(move || s1.redeem(&code1, || T0).is_ok());
    let t2 = std::thread::spawn(move || s2.redeem(&code, || T0).is_ok());
    let wins = [t1.join().expect("t1"), t2.join().expect("t2")]
        .iter()
        .filter(|w| **w)
        .count();
    assert_eq!(wins, 1, "exactly one concurrent redeem may succeed");
}

struct BinaryGuard(std::process::Child);
impl Drop for BinaryGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_daemon_binary(state_path: &std::path::Path, port: u16) -> BinaryGuard {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .env("SWEEPER_DAEMON_STATE", state_path)
        .env("SWEEPER_DAEMON_PORT", port.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sweeper-daemon binary");
    // Guard immediately: if the readiness assertion below panics, dropping
    // the guard kills and waits for the child instead of leaking it.
    let mut guard = BinaryGuard(child);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if TcpStream::connect(addr).is_ok() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon binary did not become ready on port {port}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = guard.0.try_wait().expect("check child");
    guard
}

fn free_loopback_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind probe");
    listener.local_addr().expect("probe addr").port()
}

#[test]
fn real_daemon_binary_survives_restart_with_same_state_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    // The daemon binary uses the system clock, so create its pairing with
    // the same clock; a fixed T0 expiry would lapse once real time passes
    // it. (`FixedClock` stays for the in-process boundary tests above.)
    let mut state = AppState::with_clock(SystemClock);
    state.pairings = Arc::new(PairingStore::with_path(state_path.clone()));
    let created =
        commands_impl::create_pairing(&state, "Binary Host".to_string()).expect("GUI creates");

    let port = free_loopback_port();
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let credential;
    {
        let _daemon = spawn_daemon_binary(&state_path, port);
        let (status, redeemed) = redeem_code(addr, &created.code);
        assert_eq!(status, 200, "binary redeem: {redeemed}");
        credential = redeemed["credential"]
            .as_str()
            .expect("credential")
            .to_string();
        let (status, result) = call_status(addr, Some(&credential), &[]);
        assert_eq!(status, 200, "binary status: {result}");
    } // daemon killed here (BinaryGuard drop)

    let _restarted = spawn_daemon_binary(&state_path, port);
    let (status, result) = call_status(addr, Some(&credential), &[]);
    assert_eq!(status, 200, "status after binary restart: {result}");
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Binary Host"
    );
}

#[test]
fn chunked_initialize_and_redeem_requests_are_decoded() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Chunked Host".to_string()).expect("create");

    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    let init_request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n{}",
        chunked_body(&init_body, 10)
    );
    let (status, raw) = http_raw_request(fx.addr, init_request.as_bytes(), false);
    assert_eq!(status, 200, "chunked initialize must succeed: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("initialize JSON");
    assert_eq!(
        parsed["result"]["protocolVersion"], "2025-11-25",
        "chunked initialize must reach handle_mcp as JSON"
    );

    let redeem_body = serde_json::json!({ "code": created.code }).to_string();
    let redeem_request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{}",
        chunked_body(&redeem_body, 6)
    );
    let (status, raw) = http_raw_request(fx.addr, redeem_request.as_bytes(), false);
    assert_eq!(status, 200, "chunked redeem must succeed: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("redeem JSON");
    assert_eq!(parsed["principal_name"], "Chunked Host");
}

#[test]
fn chunked_body_over_cap_is_rejected_without_waiting_for_data() {
    let fx = make_fixture();
    // One chunk declaring more than the 64 KiB decoded cap: the daemon must
    // fail fast on the size line alone, not buffer or await the data.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        64 * 1024 + 1
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 400,
        "oversized chunked body must be rejected: {raw}"
    );
}

#[test]
fn chunk_size_line_limit_is_enforced_on_the_completed_line() {
    let fx = make_fixture();
    let headers = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    // Exactly at the 8192-byte chunk-size line limit (`0;<extension>`):
    // the terminating zero chunk decodes to an empty body, which routes to
    // a JSON-RPC method-not-found rather than a framing error.
    let at_limit_line = format!("0;{}", "x".repeat(8192 - 2));
    let request = format!("{headers}{at_limit_line}\r\n\r\n");
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 200,
        "8192-byte chunk-size line must be accepted: {raw}"
    );

    // One byte over the limit: the completed line must be rejected no
    // matter how the daemon's 4096-byte reads segment its arrival.
    let over_limit_line = format!("0;{}", "x".repeat(8193 - 2));
    let request = format!("{headers}{over_limit_line}\r\n\r\n");
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 400,
        "8193-byte chunk-size line must be rejected: {raw}"
    );
    assert!(
        raw.contains("invalid chunked body"),
        "over-limit chunk-size line must be a framing error: {raw}"
    );
}

#[test]
fn eof_before_declared_length_fails_closed_and_code_survives() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Truncated Host".to_string()).expect("create");
    let body = serde_json::json!({ "code": created.code }).to_string();
    // Declare one byte more than the complete JSON body, then half-close:
    // the incomplete request must be a framing error, never dispatched.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len() + 1,
        body
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), true);
    assert_eq!(status, 400, "EOF before declared length must fail: {raw}");

    // The truncated attempt must not have consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive the truncated request: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Truncated Host");
}

/// POST one JSON-RPC `tools/call` for `tool` (optionally authenticated).
fn call_tool_by_name(
    addr: SocketAddr,
    credential: Option<&str>,
    tool: &str,
) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": tool, "arguments": {} }
    })
    .to_string();
    let auth;
    let headers: &[(&str, &str)] = match credential {
        Some(credential) => {
            auth = format!("Bearer {credential}");
            &[("Authorization", &auth)]
        }
        None => &[],
    };
    http_post(addr, "/mcp", &body, headers)
}

/// POST one JSON-RPC request with `method` to `/mcp` (optionally authenticated).
fn call_mcp_method(
    addr: SocketAddr,
    credential: Option<&str>,
    method: &str,
) -> (u16, serde_json::Value) {
    let body = serde_json::json!({
        "jsonrpc": "2.0", "id": 12, "method": method, "params": {}
    })
    .to_string();
    let auth;
    let headers: &[(&str, &str)] = match credential {
        Some(credential) => {
            auth = format!("Bearer {credential}");
            &[("Authorization", &auth)]
        }
        None => &[],
    };
    http_post(addr, "/mcp", &body, headers)
}

#[test]
fn tools_list_returns_only_sweeper_status_tool() {
    let fx = make_fixture();

    // Unauthenticated discovery exposes exactly the one tracer tool.
    let (status, body) = call_mcp_method(fx.addr, None, "tools/list");
    assert_eq!(status, 200, "tools/list body: {body}");
    let tools = body["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 1, "exactly one tool may be listed: {body}");
    assert_eq!(tools[0]["name"], "sweeper_status");
    let listed = body["result"]["tools"].to_string();
    for dangerous in ["clean", "delete", "execute"] {
        assert!(
            !listed.to_lowercase().contains(dangerous),
            "tools/list must not advertise a {dangerous} capability: {listed}"
        );
    }

    // Authenticated discovery exposes the same single-tool surface.
    let created =
        commands_impl::create_pairing(&fx.state, "List Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"].as_str().expect("credential");
    let (status, body) = call_mcp_method(fx.addr, Some(credential), "tools/list");
    assert_eq!(status, 200, "authenticated tools/list body: {body}");
    let tools = body["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 1, "exactly one tool may be listed: {body}");
    assert_eq!(tools[0]["name"], "sweeper_status");
}

#[test]
fn dangerous_and_unknown_tool_names_are_rejected_pre_and_post_auth() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Target Host".to_string()).expect("create");
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(status, 200, "redeem body: {redeemed}");
    let credential = redeemed["credential"]
        .as_str()
        .expect("credential")
        .to_string();

    let dangerous = [
        "sweeper_clean",
        "clean",
        "delete",
        "execute_clean",
        "sweeper_delete",
        "scan",
        "unknown_tool",
    ];
    for tool in dangerous {
        // Pre-auth: the unknown-tool rejection fires before authentication.
        let (status, body) = call_tool_by_name(fx.addr, None, tool);
        assert_eq!(status, 200, "pre-auth {tool} body: {body}");
        assert_eq!(
            body["error"]["code"], -32602,
            "pre-auth {tool} must be an unknown-tool error: {body}"
        );
        assert_eq!(body["error"]["message"], "unknown tool");

        // Post-auth: a valid credential does not widen the tool surface.
        let (status, body) = call_tool_by_name(fx.addr, Some(&credential), tool);
        assert_eq!(status, 200, "post-auth {tool} body: {body}");
        assert_eq!(
            body["error"]["code"], -32602,
            "post-auth {tool} must be an unknown-tool error: {body}"
        );
        assert_eq!(body["error"]["message"], "unknown tool");
    }

    // The one real tool still requires authentication.
    let (status, _) = call_tool_by_name(fx.addr, None, "sweeper_status");
    assert_eq!(status, 401, "sweeper_status without credential must be 401");
}

#[test]
fn invalid_content_length_fails_closed_without_dispatching() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Framing Host".to_string()).expect("create");
    let body = serde_json::json!({ "code": created.code }).to_string();

    for bogus in ["abc", "-1", "12x", "99999999999999999999999999"] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
             Content-Length: {bogus}\r\nConnection: close\r\n\r\n{body}"
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 400,
            "invalid Content-Length {bogus:?} must be a framing error: {raw}"
        );
    }

    // None of the malformed attempts dispatched: the code still redeems.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive invalid Content-Length attempts: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Framing Host");
}

#[test]
fn header_block_cap_applies_to_chunk_containing_terminator() {
    let fx = make_fixture();
    // Build a header block whose total length (terminator included) is
    // exactly `total`, then append no body (Content-Length: 0).
    let build = |total: usize| -> Vec<u8> {
        let prefix = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ";
        let suffix = "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let pad_len = total - prefix.len() - suffix.len();
        format!("{prefix}{}{suffix}", "x".repeat(pad_len)).into_bytes()
    };

    // Exactly at the 16 KiB cap: accepted and routed (the empty body is a
    // JSON-RPC parse error over HTTP 200).
    let (status, raw) = http_raw_request(fx.addr, &build(16 * 1024), false);
    assert_eq!(
        status, 200,
        "header block at the 16 KiB cap must be accepted: {raw}"
    );

    // One byte over: the chunk carrying the terminator crosses the cap, so
    // the accumulated header block must still be rejected.
    let (status, raw) = http_raw_request(fx.addr, &build(16 * 1024 + 1), false);
    assert_eq!(
        status, 400,
        "header block one byte over the cap must be rejected: {raw}"
    );
    assert!(
        raw.contains("headers too large"),
        "over-cap header block must be a framing error: {raw}"
    );
}

#[test]
fn conflicting_content_length_is_rejected_and_code_survives() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Duplicate Length Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Conflicting lengths, identical duplicates, and the reverse order are
    // all ambiguous framing: the daemon must fail closed with 400 before
    // dispatch, never let the last field silently win.
    for lengths in [
        (1usize, body.len()),
        (body.len(), 1usize),
        (body.len(), body.len()),
    ] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Content-Length: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            lengths.0, lengths.1
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 400,
            "duplicate Content-Length {:?} must be rejected: {raw}",
            lengths
        );
    }

    // None of the ambiguous attempts consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive duplicate-length attempts: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Duplicate Length Host");
}

#[test]
fn unsupported_transfer_coding_anywhere_is_rejected_501_and_code_survives() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Transfer Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // RFC 9112 §6.1 recommends 501 Not Implemented for unsupported transfer
    // codings. This daemon implements exactly one coding (`chunked`), so a
    // sole `[chunked]` coding is the only supported Transfer-Encoding; any
    // other coding anywhere in the list must be rejected with 501 before
    // body dispatch — stripping only the chunk framing would consume a
    // one-time pairing code without ever handling the preceding coding.
    //
    // Codings before a final `chunked` carry a genuinely chunked body here,
    // so accepting them would decode and redeem: rejection must happen
    // before dispatch for the code to survive.
    for transfer_encoding in ["unknown, chunked", "gzip, chunked"] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {transfer_encoding}\r\nConnection: close\r\n\r\n{}",
            chunked_body(&body, 6)
        );
        let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
        assert!(
            raw.starts_with("HTTP/1.1 501 Not Implemented\r\n"),
            "Transfer-Encoding {transfer_encoding:?} must be 501 with the standard reason phrase: {raw}"
        );
        assert!(
            raw.contains("\r\nConnection: close\r\n"),
            "501 must carry Connection: close semantics: {raw}"
        );
        assert!(
            raw.contains("unsupported transfer-encoding"),
            "501 must carry the fixed sanitized reason: {raw}"
        );
    }

    // A present Transfer-Encoding whose final coding is not `chunked` is
    // likewise unsupported (501, not a framing fall-through), even when a
    // matching Content-Length would otherwise let the plaintext body
    // through to redemption.
    for transfer_encoding in ["gzip", "chunked, gzip", "identity"] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {transfer_encoding}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 501,
            "Transfer-Encoding {transfer_encoding:?} without final chunked must be 501: {raw}"
        );
    }

    // The rejected attempts must not have consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive unsupported transfer codings: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Transfer Host");
}

#[test]
fn multiple_transfer_encoding_fields_with_unsupported_coding_are_rejected_501() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Multi Transfer Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Codings accumulate across ALL Transfer-Encoding fields: an unsupported
    // coding in an earlier field is not absolved by a later `chunked` field
    // (and a duplicated `chunked` is not the sole supported coding). Cases
    // ending in `chunked` carry a chunked body, so anything short of
    // pre-dispatch rejection would redeem the code.
    for (first, second) in [
        ("gzip", "chunked"),
        ("unknown", "chunked"),
        ("chunked", "chunked"),
    ] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {first}\r\nTransfer-Encoding: {second}\r\n\
             Connection: close\r\n\r\n{}",
            chunked_body(&body, 6)
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 501,
            "Transfer-Encoding fields {first:?} + {second:?} must be 501 before dispatch: {raw}"
        );
    }

    // An unsupported final coding in a later field is likewise 501, even
    // over a matching Content-Length plaintext body.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 501,
        "Transfer-Encoding fields \"chunked\" + \"gzip\" must be 501: {raw}"
    );

    // None of the rejected attempts consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive multi-field unsupported transfer codings: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Multi Transfer Host");
}

#[test]
fn sole_uppercase_chunked_coding_is_accepted_and_redeems() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Uppercase Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Transfer codings are case-insensitive tokens: a sole `CHUNKED` is the
    // one supported coding and takes the ordinary chunked path.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: CHUNKED\r\nConnection: close\r\n\r\n{}",
        chunked_body(&body, 6)
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(status, 200, "sole uppercase CHUNKED must redeem: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("redeem JSON");
    assert_eq!(parsed["principal_name"], "Uppercase Host");
}

#[test]
fn get_on_mcp_returns_405_with_allow_post() {
    let fx = make_fixture();

    let request = "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 405 Method Not Allowed"),
        "GET /mcp must be 405 (no SSE stream offered): {raw}"
    );
    assert!(
        raw.contains("\r\nAllow: POST\r\n"),
        "405 for /mcp must advertise Allow: POST: {raw}"
    );

    // Unknown endpoints keep their 404, and POST dispatch is preserved.
    let request = "GET /no-such-endpoint HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                   Connection: close\r\n\r\n";
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 404"),
        "GET on an unknown endpoint must stay 404: {raw}"
    );
    let (status, body) = call_initialize(fx.addr, "2025-11-25");
    assert_eq!(status, 200, "POST /mcp must still dispatch: {body}");
}

#[test]
fn malformed_json_on_mcp_returns_parse_error_not_method_not_found() {
    let fx = make_fixture();

    for bogus in ["{", "not json", ""] {
        let (status, body) = http_post(fx.addr, "/mcp", bogus, &[]);
        assert_eq!(status, 200, "parse error is a JSON-RPC response: {body}");
        assert_eq!(
            body["error"]["code"], -32700,
            "malformed JSON {bogus:?} must be a parse error, not masked: {body}"
        );
        assert_eq!(body["id"], serde_json::Value::Null);
    }

    // Valid JSON on the existing routing path still reaches method dispatch.
    let (status, body) = call_mcp_method(fx.addr, None, "no/such-method");
    assert_eq!(status, 200, "unknown method body: {body}");
    assert_eq!(
        body["error"]["code"], -32601,
        "valid JSON with an unknown method must stay method-not-found: {body}"
    );
    assert_eq!(body["id"], 12);
}

#[test]
fn notifications_without_id_return_202_empty() {
    let fx = make_fixture();

    // A cancelled notification carries no id: it must be accepted with an
    // empty 202, never answered with a JSON-RPC error body.
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": "req-1" }
    })
    .to_string();
    let (status, raw_body) = http_post_raw(HttpPostParams {
        addr: fx.addr,
        path: "/mcp",
        body: &body,
        headers: &[],
        host: Some("127.0.0.1"),
    });
    assert_eq!(status, 202, "cancelled notification must be accepted");
    assert_eq!(raw_body, "", "cancelled notification must have no body");

    // Ordinary requests keep their JSON-RPC responses: unknown methods
    // with an id still get method-not-found carrying that id.
    let (status, body) = call_mcp_method(fx.addr, None, "no/such-method");
    assert_eq!(status, 200, "unknown request body: {body}");
    assert_eq!(body["error"]["code"], -32601);
    assert_eq!(body["id"], 12);
}
