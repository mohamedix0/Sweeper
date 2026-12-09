//! Gate F daemon binary lifecycle (#192): the real `sweeper-daemon`
//! process survives a restart over the same state file. Extracted from
//! `gate_f_daemon_pairing.rs` by theme; the `BinaryGuard` helpers live
//! only here, and fixtures are shared through `common::daemon_pairing`.

mod common;

use std::io::BufRead;
use std::net::{SocketAddr, TcpStream};
use std::sync::{mpsc, Arc};

use common::*;
use sweeper_desktop::clock::SystemClock;
use sweeper_desktop::commands_impl;
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::AppState;

struct BinaryGuard {
    child: std::process::Child,
    // Owns the child's stdout on a reader thread so the startup-line read
    // can be bounded by a timeout (see `spawn_daemon_binary`). Kept for the
    // child's lifetime so stdout stays open; joined in `Drop` after the
    // child is killed and reaped, which closes the pipe and ends the read.
    reader: Option<std::thread::JoinHandle<()>>,
}
impl Drop for BinaryGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Spawn the daemon binary on an OS-assigned ephemeral port
/// (`SWEEPER_DAEMON_PORT=0`) and return its guard plus the bound address
/// parsed from the startup line the daemon prints to stdout after bind
/// (`sweeper-daemon listening on http://<addr>/mcp`). The child — never a
/// pre-probed port — owns the listener between probe and connect, so no
/// other process can steal the port in between and the probed address
/// always identifies this child.
fn spawn_daemon_binary(state_path: &std::path::Path) -> (BinaryGuard, SocketAddr) {
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .env("SWEEPER_DAEMON_STATE", state_path)
        .env("SWEEPER_DAEMON_PORT", "0")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sweeper-daemon binary");
    let stdout = child.stdout.take().expect("daemon stdout piped");
    // Read the startup line on a separate thread and receive it with a
    // timeout: `read_line` on the main thread would block until a newline
    // or EOF, so a child that stays alive without completing the line
    // would hang the test past every deadline below and never reach the
    // guard's drop. The reader thread owns stdout for the child's
    // lifetime (after sending the first line it keeps draining until EOF).
    let (tx, rx) = mpsc::channel::<(std::io::Result<usize>, String)>();
    let reader = std::thread::spawn(move || {
        let mut stdout = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let read = stdout.read_line(&mut line);
        let _ = tx.send((read, line));
        // Keep the pipe open until EOF so the daemon's stdout stays valid
        // for its whole lifetime, as the unsplit guard did.
        let mut extra = String::new();
        loop {
            extra.clear();
            match stdout.read_line(&mut extra) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    // Guard immediately: if reading the startup line or the readiness
    // assertion below panics, dropping the guard kills and waits for the
    // child instead of leaking it.
    let mut guard = BinaryGuard {
        child,
        reader: Some(reader),
    };
    let startup_deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let (read, line) = match rx
        .recv_timeout(startup_deadline.saturating_duration_since(std::time::Instant::now()))
    {
        Ok(received) => received,
        Err(error) => {
            // Kill and reap the child first (guard semantics) so the
            // reader thread sees EOF and can be joined, then fail.
            let _ = guard.child.kill();
            let _ = guard.child.wait();
            if let Some(reader) = guard.reader.take() {
                let _ = reader.join();
            }
            panic!("daemon did not print its startup line within 15s: {error}");
        }
    };
    let read = read.expect("read daemon startup line");
    assert!(read > 0, "daemon exited before printing its startup line");
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("sweeper-daemon listening on http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .and_then(|addr| addr.parse().ok())
        .unwrap_or_else(|| panic!("unexpected daemon startup line: {line:?}"));
    assert!(
        addr.ip().is_loopback(),
        "daemon must bind loopback only: {addr}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if TcpStream::connect(addr).is_ok() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "daemon binary did not become ready at {addr}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(
        guard.child.try_wait().expect("check child").is_none(),
        "daemon binary exited during startup at {addr}"
    );
    (guard, addr)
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
                // Same kill-and-wait cleanup as BinaryGuard: dropping a
                // killed `Child` would leave it unreaped.
                let _ = child.kill();
                let _ = child.wait();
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

    // Each child allocates its own ephemeral port (SWEEPER_DAEMON_PORT=0)
    // and reports it on its startup line; the restart reuses the same
    // state file and credential on a NEW port, never a pre-probed one.
    let credential;
    {
        let (_daemon, addr) = spawn_daemon_binary(&state_path);
        let (status, redeemed) = redeem_code(addr, &created.code);
        assert_eq!(status, 200, "binary redeem: {redeemed}");
        credential = redeemed["credential"]
            .as_str()
            .expect("credential")
            .to_string();
        let (status, result) = call_tool(addr, Some(&credential), &[], "sweeper_status");
        assert_eq!(status, 200, "binary status: {result}");
    } // daemon killed here (BinaryGuard drop)

    let (_restarted, restarted_addr) = spawn_daemon_binary(&state_path);
    let (status, result) = call_tool(restarted_addr, Some(&credential), &[], "sweeper_status");
    assert_eq!(status, 200, "status after binary restart: {result}");
    assert_eq!(
        result["result"]["structuredContent"]["principal_name"],
        "Binary Host"
    );
}
