//! Gate F daemon binary lifecycle (#192): the real `sweeper-daemon`
//! process survives a restart over the same state file. Extracted from
//! `gate_f_daemon_pairing.rs` by theme; the `BinaryGuard` helpers live
//! only here, and fixtures are shared through `common::daemon_pairing`.

mod common;

use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use common::*;
use sweeper_desktop::clock::SystemClock;
use sweeper_desktop::commands_impl;
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::AppState;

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
    assert!(
        guard.0.try_wait().expect("check child").is_none(),
        "daemon binary exited during startup on port {port}"
    );
    guard
}

#[test]
fn daemon_binary_rejects_invalid_port_env_and_exits_nonzero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");
    // Present-but-invalid port values (non-numeric, out of range, empty)
    // must fail fast with a fixed diagnostic and a nonzero exit — never a
    // silent fallback to the default port.
    for invalid in ["abc", "99999", ""] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
            .env("SWEEPER_DAEMON_STATE", &state_path)
            .env("SWEEPER_DAEMON_PORT", invalid)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sweeper-daemon binary");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if child.try_wait().expect("poll child").is_some() {
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                panic!("daemon with invalid port {invalid:?} did not exit promptly");
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let output = child.wait_with_output().expect("collect daemon output");
        assert!(
            !output.status.success(),
            "invalid port {invalid:?} must exit nonzero, got {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("invalid SWEEPER_DAEMON_PORT"),
            "invalid port {invalid:?} must print the fixed diagnostic: {stderr}"
        );
    }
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
        let (status, result) = call_tool(addr, Some(&credential), &[], "sweeper_status");
        assert_eq!(status, 200, "binary status: {result}");
    } // daemon killed here (BinaryGuard drop)

    let _restarted = spawn_daemon_binary(&state_path, port);
    let (status, result) = call_tool(addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "status after binary restart: {result}");
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Binary Host"
    );
}
