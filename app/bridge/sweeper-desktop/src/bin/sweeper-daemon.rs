#![forbid(unsafe_code)]

//! Sweeper per-user local daemon binary (#192): serves the MCP status
//! operation over loopback HTTP without the GUI or administrator rights.
//!
//! Configuration (machine-neutral env vars):
//! - `SWEEPER_DAEMON_PORT`: loopback port (default 43117 when unset). `0`
//!   is valid and asks the OS for an ephemeral port. A present-but-invalid
//!   value (non-numeric, empty, or out of range) fails fast with a fixed
//!   diagnostic and a nonzero exit — it never silently falls back to the
//!   default. After a successful bind the daemon prints exactly one
//!   startup line to **stdout** —
//!   `sweeper-daemon listening on http://<bound-addr>/mcp` — carrying the
//!   bound local address only (the OS-assigned port when `0` was
//!   requested), so the spawning host can learn where to connect without
//!   guessing or probing.
//! - `SWEEPER_DAEMON_STATE`: state file path (default:
//!   `%APPDATA%\Sweeper\daemon-state.json`). Resolved through the same
//!   shared helper the GUI uses, so an override applies to both sides.

use std::net::TcpListener;
use std::sync::Arc;

use sweeper_desktop::clock::Clock;
use sweeper_desktop::daemon::{
    configured_settings_provider, production_scan_runner, serve, DaemonService, JobComponents,
};
use sweeper_desktop::jobs::JobStore;
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::SystemClock;

/// Resolve the listen port: the `SWEEPER_DAEMON_PORT` override when set and
/// valid (`0` parses as a valid `u16` and binds an OS-assigned ephemeral
/// port), the default 43117 when unset, and a fail-fast exit (fixed
/// diagnostic, no echoed value) when present but invalid.
fn daemon_port() -> u16 {
    match std::env::var("SWEEPER_DAEMON_PORT") {
        Ok(value) => value.parse::<u16>().unwrap_or_else(|_| {
            eprintln!(
                "sweeper-daemon: invalid SWEEPER_DAEMON_PORT value; \
                 expected a decimal port between 0 and 65535"
            );
            std::process::exit(1);
        }),
        Err(std::env::VarError::NotPresent) => 43117,
        Err(std::env::VarError::NotUnicode(_)) => {
            eprintln!(
                "sweeper-daemon: invalid SWEEPER_DAEMON_PORT value; \
                 expected a decimal port between 0 and 65535"
            );
            std::process::exit(1);
        }
    }
}

fn main() {
    let port = daemon_port();
    // Fail fast when no durable state path can be derived: never fall back
    // to a CWD-relative file, which would silently diverge from the GUI.
    let state_path = PairingStore::configured_path().unwrap_or_else(|| {
        eprintln!(
            "sweeper-daemon: cannot determine daemon state path; \
                 set SWEEPER_DAEMON_STATE"
        );
        std::process::exit(1);
    });
    let store = Arc::new(PairingStore::with_path(state_path.clone()));
    let jobs = Arc::new(JobStore::with_path(JobStore::path_for_state_path(
        &state_path,
    )));
    // Singleton BEFORE any recovery sweep, held for the daemon's whole
    // lifetime: a second launch against this state fails fast here without
    // touching stored jobs. Binding the port first would not suffice —
    // port 0 lets both processes bind ephemeral ports successfully.
    let _singleton = jobs.try_acquire_singleton().unwrap_or_else(|_| {
        eprintln!(
            "sweeper-daemon: another sweeper-daemon instance is already \
             running for this state"
        );
        std::process::exit(1);
    });
    // Jobs left active by a previous daemon process are interrupted, never
    // blindly resumed (#193 durable lifecycle).
    let clock = SystemClock;
    if jobs
        .mark_interrupted_on_startup(clock.now_unix_secs())
        .is_err()
    {
        eprintln!("sweeper-daemon: cannot initialize scan job state");
        std::process::exit(1);
    }
    let service = DaemonService::with_job_components(
        store,
        clock,
        JobComponents {
            jobs,
            runner: production_scan_runner(),
            // Shared APPDATA settings resolver (same as the GUI): the
            // `SWEEPER_DAEMON_STATE` override relocates state, not settings.
            settings_provider: configured_settings_provider(),
            spawner: sweeper_desktop::daemon::production_thread_spawner(),
            system_anchor_provider: sweeper_desktop::daemon::production_system_anchor_provider(),
        },
    );
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind loopback daemon port");
    if let Ok(addr) = listener.local_addr() {
        println!("sweeper-daemon listening on http://{addr}/mcp");
    }
    serve(listener, service);
}
