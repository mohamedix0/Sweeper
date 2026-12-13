//! Gate F daemon transport compatibility and host onboarding (#200):
//! per-request authentication on every MCP route class, loopback
//! `Origin` policy, both supported MCP protocol revisions (plus the
//! current one), the stdio bridge over the shared daemon store,
//! disconnect/reconnect integrity, and simulated OpenCode / T3 Code
//! onboarding flows (pairing -> initialize -> status -> scan) against
//! temp stores only.
//!
//! Test cases live in topical submodules (round 7): authentication and
//! `Origin` policy, protocol revisions and header rules, batches, the
//! stdio bridge, and disconnect/reconnect plus onboarding. Shared
//! helpers live in `support`.

mod common;

#[path = "gate_f_daemon_transport/auth.rs"]
mod auth;
#[path = "gate_f_daemon_transport/batches.rs"]
mod batches;
#[path = "gate_f_daemon_transport/bridge.rs"]
mod bridge;
#[path = "gate_f_daemon_transport/lifecycle.rs"]
mod lifecycle;
#[path = "gate_f_daemon_transport/revisions.rs"]
mod revisions;
#[path = "gate_f_daemon_transport/support.rs"]
mod support;
