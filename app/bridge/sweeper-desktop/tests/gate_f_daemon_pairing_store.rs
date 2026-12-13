//! Gate F daemon pairing store (#192): durable pairing state at the
//! externally visible boundary — persistence across restart, name
//! validation, corrupt-state fail-closed behaviour, and concurrent store
//! instances. Extracted from `gate_f_daemon_pairing.rs` by theme; fixtures
//! are shared through `common::daemon_pairing`.

mod common;

use std::sync::Arc;

use common::*;
use sweeper_desktop::commands_impl;
use sweeper_desktop::daemon::{spawn_loopback, DaemonService};
use sweeper_desktop::pairing::PairingStore;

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
    let (status, result) = call_tool(addr, Some(&credential), &[], "sweeper_status");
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

/// Round 2 (#13): the local GUI grant editor — set grants through
/// `set_pairing_grants`, inspect them via `list_pairings`, then
/// explicitly clear both lists back to unrestricted-by-label. Unknown
/// pairings are `NotFound`.
#[test]
fn gui_grant_editor_sets_inspects_and_clears_pairing_grants() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Grants Host".to_string()).expect("create");

    let updated = commands_impl::set_pairing_grants(
        &fx.state,
        created.pairing_id.clone(),
        vec![" Full ".to_string(), "user-temp".to_string()],
        vec!["proj-x".to_string()],
    )
    .expect("set grants");
    assert_eq!(
        updated.granted_roots,
        vec!["full".to_string(), "user-temp".to_string()]
    );
    assert_eq!(updated.granted_projects, vec!["proj-x".to_string()]);
    // Round 3: the same successful write publishes the narrowed scope
    // (with its bumped revision) to the job-store mirror immediately —
    // a request authenticated under the old grants must not keep
    // operating under the stale wider mirror.
    let mirrored = fx
        .state
        .jobs
        .principal_scope(&created.pairing_id)
        .expect("mirror read")
        .expect("mirror published");
    assert_eq!(mirrored.granted_roots, updated.granted_roots);
    assert_eq!(mirrored.granted_projects, updated.granted_projects);
    assert_eq!(mirrored.revision, 1);

    let listed = commands_impl::list_pairings(&fx.state).expect("list after set");
    assert_eq!(listed[0].granted_roots, updated.granted_roots);
    assert_eq!(listed[0].granted_projects, updated.granted_projects);

    let cleared = commands_impl::set_pairing_grants(
        &fx.state,
        created.pairing_id.clone(),
        Vec::new(),
        Vec::new(),
    )
    .expect("explicit clear");
    assert!(cleared.granted_roots.is_empty());
    assert!(cleared.granted_projects.is_empty());
    // The explicit clear publishes too (empty lists, next revision).
    let mirrored_clear = fx
        .state
        .jobs
        .principal_scope(&created.pairing_id)
        .expect("mirror read after clear")
        .expect("mirror published after clear");
    assert!(mirrored_clear.granted_roots.is_empty());
    assert!(mirrored_clear.granted_projects.is_empty());
    assert_eq!(mirrored_clear.revision, 2);

    let missing = commands_impl::set_pairing_grants(
        &fx.state,
        "no-such-pairing".to_string(),
        Vec::new(),
        Vec::new(),
    )
    .expect_err("unknown pairing must be NotFound");
    assert_eq!(
        missing,
        sweeper_contract::ContractError::NotFound {
            reason: "pairing not found".into()
        }
    );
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
    let t1 = std::thread::spawn(move || s1.redeem(&code1, || T0, None).is_ok());
    let t2 = std::thread::spawn(move || s2.redeem(&code, || T0, None).is_ok());
    let wins = [t1.join().expect("t1"), t2.join().expect("t2")]
        .iter()
        .filter(|w| **w)
        .count();
    assert_eq!(wins, 1, "exactly one concurrent redeem may succeed");
}
