#![forbid(unsafe_code)]

//! Sweeper stdio bridge binary (#200): speaks MCP over stdin/stdout
//! (newline-delimited JSON-RPC) and forwards every message to the
//! central loopback daemon, sharing its durable jobs/plans and
//! principal binding (see `daemon::stdio_bridge`).
//!
//! Configuration (machine-neutral env vars):
//! - `SWEEPER_DAEMON_CREDENTIAL` (required): bearer credential minted
//!   by pairing redemption.
//! - `SWEEPER_DAEMON_URL` (optional): daemon MCP endpoint, default
//!   `http://127.0.0.1:43117/mcp`; only an `http` loopback URL ending
//!   in `/mcp` is accepted.

use sweeper_desktop::daemon::{run_stdio_bridge, BridgeConfig};

fn main() {
    let config = BridgeConfig::from_env().unwrap_or_else(|diagnostic| {
        eprintln!("sweeper-stdio-bridge: {diagnostic}");
        std::process::exit(1);
    });
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    if run_stdio_bridge(stdin.lock(), &mut writer, &config).is_err() {
        eprintln!("sweeper-stdio-bridge: bridge I/O failed");
        std::process::exit(1);
    }
}
