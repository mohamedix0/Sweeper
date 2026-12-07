#![forbid(unsafe_code)]

//! Sweeper per-user local daemon binary (#192): serves the MCP status
//! operation over loopback HTTP without the GUI or administrator rights.
//!
//! Configuration (machine-neutral env vars):
//! - `SWEEPER_DAEMON_PORT`: loopback port (default 43117).
//! - `SWEEPER_DAEMON_STATE`: state file path (default:
//!   `%APPDATA%\Sweeper\daemon-state.json`, the same file the GUI uses).

use std::net::TcpListener;
use std::sync::Arc;

use sweeper_desktop::daemon::{serve, DaemonService};
use sweeper_desktop::pairing::PairingStore;
use sweeper_desktop::SystemClock;

fn main() {
    let port: u16 = std::env::var("SWEEPER_DAEMON_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(43117);
    // Fail fast when no durable state path can be derived: never fall back
    // to a CWD-relative file, which would silently diverge from the GUI.
    let state_path = std::env::var_os("SWEEPER_DAEMON_STATE")
        .map(std::path::PathBuf::from)
        .or_else(PairingStore::default_path)
        .unwrap_or_else(|| {
            eprintln!(
                "sweeper-daemon: cannot determine daemon state path; \
                 set SWEEPER_DAEMON_STATE"
            );
            std::process::exit(1);
        });
    let store = Arc::new(PairingStore::with_path(state_path));
    let service = DaemonService::new(store, SystemClock);
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind loopback daemon port");
    if let Ok(addr) = listener.local_addr() {
        println!("sweeper-daemon listening on http://{addr}/mcp");
    }
    serve(listener, service);
}
