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
use sweeper_desktop::jobs::{profile_by_name, CreateJobParams, JobStatus, JobStore};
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
impl BinaryGuard {
    /// Kill and reap the child, then join the reader thread: killing the
    /// child closes its stdout pipe, so the reader sees EOF and can finish.
    fn terminate(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
impl Drop for BinaryGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Spawn the daemon binary process with piped stdout.
fn spawn_child(state_path: &std::path::Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .env("SWEEPER_DAEMON_STATE", state_path)
        .env("SWEEPER_DAEMON_PORT", "0")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sweeper-daemon binary")
}

/// Own the child's stdout on a reader thread for the child's lifetime:
/// send the first (startup) line over the channel, then keep draining
/// until EOF so the daemon's stdout stays valid for its whole lifetime.
/// Reading on a thread lets the main side bound the wait with a timeout
/// instead of blocking in `read_line` past every deadline.
fn start_line_reader(
    stdout: std::process::ChildStdout,
) -> (
    mpsc::Receiver<(std::io::Result<usize>, String)>,
    std::thread::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel::<(std::io::Result<usize>, String)>();
    let reader = std::thread::spawn(move || {
        let mut stdout = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let read = stdout.read_line(&mut line);
        let _ = tx.send((read, line));
        // Drain to EOF (or read error): discarding each remaining line
        // keeps the pipe open until the child exits.
        for _ in stdout.lines() {}
    });
    (rx, reader)
}

/// Receive the startup line within 15s. On timeout, terminate the guard
/// (kill + reap + join reader, so the reader sees EOF) before panicking.
fn read_startup_line(
    guard: &mut BinaryGuard,
    rx: mpsc::Receiver<(std::io::Result<usize>, String)>,
) -> String {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let (read, line) =
        match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
            Ok(received) => received,
            Err(error) => {
                guard.terminate();
                panic!("daemon did not print its startup line within 15s: {error}");
            }
        };
    let read = read.expect("read daemon startup line");
    assert!(read > 0, "daemon exited before printing its startup line");
    line
}

/// Parse the bound socket address out of the startup line
/// (`sweeper-daemon listening on http://<addr>/mcp`) and require loopback.
fn parse_bound_addr(line: &str) -> SocketAddr {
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
    addr
}

/// Poll until the daemon accepts connections (15s budget), then confirm
/// the child is still running.
fn wait_ready(guard: &mut BinaryGuard, addr: SocketAddr) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while TcpStream::connect(addr).is_err() {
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
}

/// Spawn the daemon binary on an OS-assigned ephemeral port
/// (`SWEEPER_DAEMON_PORT=0`) and return its guard plus the bound address
/// parsed from the startup line the daemon prints to stdout after bind
/// (`sweeper-daemon listening on http://<addr>/mcp`). The child — never a
/// pre-probed port — owns the listener between probe and connect, so no
/// other process can steal the port in between and the probed address
/// always identifies this child.
fn spawn_daemon_binary(state_path: &std::path::Path) -> (BinaryGuard, SocketAddr) {
    let mut child = spawn_child(state_path);
    let stdout = child.stdout.take().expect("daemon stdout piped");
    let (rx, reader) = start_line_reader(stdout);
    // Guard immediately: if reading the startup line or the readiness
    // assertion below panics, dropping the guard kills and waits for the
    // child instead of leaking it.
    let mut guard = BinaryGuard {
        child,
        reader: Some(reader),
    };
    let line = read_startup_line(&mut guard, rx);
    let addr = parse_bound_addr(&line);
    wait_ready(&mut guard, addr);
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

/// Singleton-before-recovery (#193 round 4): a second daemon over the same
/// state (even on ephemeral port 0, where both binds succeed) must fail fast
/// BEFORE the startup recovery sweep, leaving the first daemon's running
/// job untouched.
#[test]
fn second_daemon_binary_fails_fast_without_interrupting_first_daemons_job() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("daemon-state.json");

    let (_first, _addr) = spawn_daemon_binary(&state_path);

    // A running job owned by the first daemon, created after its startup
    // sweep (as its worker would): this is exactly what a second launch's
    // sweep must never see.
    let jobs = JobStore::with_path(JobStore::path_for_state_path(&state_path));
    let profile = profile_by_name("full").expect("full profile");
    let (job, deduped) = jobs
        .create_or_existing(CreateJobParams {
            pairing_id: "pairing-binary-host".to_string(),
            principal_name: "Binary Host".to_string(),
            profile,
            fingerprint: "fingerprint-binary".to_string(),
            now_unix_secs: 1_800_000_000,
        })
        .expect("create running job");
    assert!(!deduped);
    jobs.mark_running(&job.job_id, 1_800_000_001)
        .expect("mark running");

    let mut second = std::process::Command::new(env!("CARGO_BIN_EXE_sweeper-daemon"))
        .env("SWEEPER_DAEMON_STATE", &state_path)
        .env("SWEEPER_DAEMON_PORT", "0")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn second sweeper-daemon binary");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if second.try_wait().expect("poll second child").is_some() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = second.kill();
            let _ = second.wait();
            panic!("second daemon did not fail fast against the same state");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let output = second.wait_with_output().expect("collect second output");
    assert!(
        !output.status.success(),
        "second daemon must exit nonzero, got {output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("already running"),
        "second daemon must print the singleton diagnostic: {stderr}"
    );

    // The first daemon's running job is still Running and still owned.
    let after = jobs.get(&job.job_id, None).expect("job still stored");
    assert_eq!(after.status, JobStatus::Running);
    assert_eq!(after.pairing_id, "pairing-binary-host");
    assert_eq!(after.principal_name, "Binary Host");
}
