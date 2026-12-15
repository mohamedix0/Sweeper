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
//!
//! Autostart administration (#201) is explicit and per-user:
//! - `--register-autostart`: register the ONLOGON/LIMITED scheduler task
//!   for this executable (refused when a same-named task points at a
//!   different executable). The installer invokes this after copying
//!   files; it never elevates.
//! - `--unregister-autostart`: remove the task, but only when it is
//!   provably ours. The installer invokes this before uninstalling.
//! - `--autostart-status`: print `registered` / `not-registered` /
//!   `foreign` (exit 1 only for foreign).
//! - `--autostart-plan`: print the validated plan (task name + daemon
//!   executable path) without touching the scheduler. Tests use this.
//!
//! On serving startup the daemon also runs retention maintenance
//! (#201): jobs left active are marked Interrupted and old audited
//! history expires per the settings retention window.

use std::net::TcpListener;
use std::sync::Arc;

use sweeper_desktop::autostart::{
    autostart_status, plan_for_exe, register_autostart, unregister_autostart, AutostartError,
    AutostartStatus, SchtasksRunner,
};
use sweeper_desktop::clock::Clock;
use sweeper_desktop::daemon::{
    configured_settings_provider, production_scan_runner, serve, DaemonService, JobComponents,
};
use sweeper_desktop::jobs::{retention_secs, JobStore};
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

/// The validated autostart plan for this running executable.
fn current_plan() -> Result<sweeper_desktop::autostart::AutostartPlan, AutostartError> {
    let exe = std::env::current_exe().map_err(|_| AutostartError::InvalidExe)?;
    plan_for_exe(&exe)
}

/// Handle one explicit autostart-administration flag, if present.
/// Returns the process exit code to use; `None` means serve normally.
/// Unknown flags keep the historical behavior (ignored, serve).
fn autostart_cli() -> Option<i32> {
    let arg = std::env::args().skip(1).find(|a| a.starts_with("--"))?;
    let plan = match current_plan() {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("sweeper-daemon: autostart plan invalid: {error}");
            return Some(1);
        }
    };
    let runner = SchtasksRunner;
    match arg.as_str() {
        "--autostart-plan" => {
            println!(
                "sweeper-daemon autostart plan task={} exe={}",
                plan.task_name,
                plan.daemon_exe.display()
            );
            Some(0)
        }
        "--register-autostart" => match register_autostart(&runner, &plan) {
            Ok(()) => {
                println!("sweeper-daemon autostart registered");
                Some(0)
            }
            Err(error) => {
                eprintln!("sweeper-daemon: autostart registration failed: {error}");
                Some(1)
            }
        },
        "--unregister-autostart" => match unregister_autostart(&runner, &plan) {
            Ok(true) => {
                println!("sweeper-daemon autostart removed");
                Some(0)
            }
            Ok(false) => {
                println!("sweeper-daemon autostart not present");
                Some(0)
            }
            Err(error) => {
                eprintln!("sweeper-daemon: autostart removal failed: {error}");
                Some(1)
            }
        },
        "--autostart-status" => match autostart_status(&runner, &plan) {
            Ok(AutostartStatus::Registered) => {
                println!("sweeper-daemon autostart registered");
                Some(0)
            }
            Ok(AutostartStatus::NotRegistered) => {
                println!("sweeper-daemon autostart not-registered");
                Some(0)
            }
            Ok(AutostartStatus::Foreign) => {
                println!("sweeper-daemon autostart foreign");
                Some(1)
            }
            Err(error) => {
                eprintln!("sweeper-daemon: autostart status failed: {error}");
                Some(1)
            }
        },
        _ => None,
    }
}

/// Retention window from the shared settings file (validated loader;
/// the default when no settings path resolves).
fn configured_retention_secs() -> u64 {
    let days = sweeper_desktop::settings_store::configured_settings_path()
        .map(|path| sweeper_core::settings::SweeperSettings::load_untrusted(&path))
        .map(|loaded| loaded.settings.report_retention_days)
        .unwrap_or(sweeper_core::settings::DEFAULT_REPORT_RETENTION_DAYS);
    retention_secs(days)
}

fn main() {
    if let Some(code) = autostart_cli() {
        std::process::exit(code);
    }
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
    // Retention maintenance (#201): expired terminal jobs/plans and
    // audit entries purge under the same lock discipline as every other
    // store write. Best effort: a purge failure is reported on stderr
    // (fixed text) and never blocks serving.
    let retention = configured_retention_secs();
    let now = clock.now_unix_secs();
    if let Ok(report) = jobs.purge_expired(now, retention) {
        if report.purged_jobs > 0 || report.purged_audit_events > 0 {
            eprintln!(
                "sweeper-daemon: retention purge removed {} job(s), {} audit event(s)",
                report.purged_jobs, report.purged_audit_events
            );
        }
    } else {
        eprintln!("sweeper-daemon: retention purge failed; continuing");
    }
    if let Err(error) = store.purge_audit_expired(now, retention) {
        eprintln!("sweeper-daemon: pairing audit retention purge failed: {error}");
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
