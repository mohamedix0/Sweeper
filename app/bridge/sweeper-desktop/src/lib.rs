//! Tauri desktop shell (Phase 2 read-only bridge).
//! No deletion logic, no `execute_clean`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent_schedule;
pub mod autostart;
pub mod clean_gate;
pub mod clock;
pub mod close_gate;
pub mod commands_impl;
pub mod daemon;
pub mod elevation;
pub mod jobs;
pub mod pairing;
pub mod session;
pub mod settings_store;
#[cfg(test)]
pub(crate) mod test_support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub use clock::{Clock, SystemClock};

use clean_gate::CleanGate;
use close_gate::{CloseGate, CloseRequest};
use elevation::{ElevationProvider, RealElevationProvider, SingleInstanceState};
use session::SessionStore;
use settings_store::SettingsStore;

/// Shared application state for Tauri commands.
#[derive(Clone)]
pub struct AppState<C: Clock = SystemClock> {
    /// Session and preview token store.
    pub sessions: Arc<Mutex<SessionStore>>,
    /// Settings store.
    pub settings: Arc<Mutex<SettingsStore>>,
    /// Durable pairing store shared with the local daemon (#192). The store
    /// reloads its file per operation, so GUI and daemon never diverge.
    pub pairings: Arc<pairing::PairingStore>,
    /// Durable profile-scan job store shared with the daemon (#193).
    pub jobs: Arc<jobs::JobStore>,
    /// Clock for TTL enforcement.
    pub clock: C,
    /// Elevation status/relaunch provider (DI seam; tests can inject fakes).
    pub elevation_provider: Arc<dyn ElevationProvider>,
    /// Single-instance mutex guard holder for relaunch handoff.
    pub single_instance: Arc<SingleInstanceState>,
    /// App exit hook (DI seam; default exits process after successful relaunch handoff).
    pub app_exit: Arc<dyn Fn(i32) + Send + Sync>,
    /// Tracks in-flight Cleans so an Elevate restart can defer exit until they settle.
    pub clean_gate: CleanGate,
    /// Coordinates window-close requests with the webview draft handshake.
    pub close_gate: CloseGate,
}

/// GUI startup claim sweep with a short bounded lock attempt
/// (round-15 #7): contention defers the sweep to the execute/policy
/// paths (which sweep again) instead of blocking startup.
fn startup_claim_sweep(jobs: &jobs::JobStore) -> Result<(), jobs::JobError> {
    jobs.reclaim_dead_owner_claims_with_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_millis(250),
    ))
}

/// Backoff schedule for the deferred startup-sweep recovery
/// (round-16 #5): five attempts (250ms doubling to 4s, ~7.75s total).
/// The bound is the schedule itself — after it the background thread
/// ends, startup paths keep their own sweeps, and app exit simply
/// terminates the short-lived thread (the "stop" lifecycle allows).
const STARTUP_SWEEP_RETRY_DELAYS: &[std::time::Duration] = &[
    std::time::Duration::from_millis(250),
    std::time::Duration::from_millis(500),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(2),
    std::time::Duration::from_secs(4),
];

/// Retry `attempt` after each scheduled sleep until it succeeds;
/// bounded by `delays.len()` attempts, never unbounded spinning.
/// Returns whether any attempt succeeded.
fn retry_deferred_startup_sweep_with<A, S>(
    delays: &[std::time::Duration],
    mut attempt: A,
    mut sleep: S,
) -> bool
where
    A: FnMut() -> Result<(), jobs::JobError>,
    S: FnMut(std::time::Duration),
{
    for delay in delays {
        sleep(*delay);
        if attempt().is_ok() {
            return true;
        }
    }
    false
}

/// Background recovery loop for a deferred startup sweep: re-run the
/// short-budget sweep on the bounded backoff schedule so a
/// confirmed-dead claim reclaims once the jobs lock frees — with no
/// GUI action. The sweep's tri-state liveness rules are unchanged:
/// live and indeterminate owners are never reclaimed.
fn retry_deferred_startup_sweep(jobs: &jobs::JobStore) -> bool {
    retry_deferred_startup_sweep_with(
        STARTUP_SWEEP_RETRY_DELAYS,
        || startup_claim_sweep(jobs),
        std::thread::sleep,
    )
}

/// Schedule the bounded deferred-sweep recovery on a short-lived
/// background thread. Returns the thread handle (`None` if the spawn
/// fails — the execute/policy paths still sweep again, so recovery
/// merely falls back to those).
fn schedule_deferred_startup_sweep(
    jobs: Arc<jobs::JobStore>,
) -> Option<std::thread::JoinHandle<bool>> {
    std::thread::Builder::new()
        .name("sweeper-startup-sweep-retry".to_string())
        .spawn(move || retry_deferred_startup_sweep(&jobs))
        .ok()
}

fn default_settings_path() -> Option<PathBuf> {
    // Shared with the daemon binary: one APPDATA resolver for both, so a
    // daemon-state override can never make the two processes read different
    // `settings.json` files.
    settings_store::configured_settings_path()
}

impl AppState<SystemClock> {
    /// Create state with system clock and persisted settings (if available).
    pub fn new_default() -> Self {
        let settings = match default_settings_path() {
            Some(path) => SettingsStore::with_path(path),
            None => SettingsStore::new_default(),
        };
        // Same shared helper the daemon binary uses: honours
        // `SWEEPER_DAEMON_STATE` when set, else the app-data default.
        let pairings = match pairing::PairingStore::configured_path() {
            Some(path) => Arc::new(pairing::PairingStore::with_path(path)),
            // No derivable durable path: fail closed like the daemon binary
            // (which refuses to start) instead of silently falling back to
            // an in-memory or CWD-relative store that would diverge.
            None => Arc::new(pairing::PairingStore::unconfigured()),
        };
        let jobs = match pairing::PairingStore::configured_path() {
            Some(path) => Arc::new(jobs::JobStore::with_path(
                jobs::JobStore::path_for_state_path(&path),
            )),
            None => Arc::new(jobs::JobStore::unconfigured()),
        };
        // Round-13 (#2) + round-15 (#7): GUI STARTUP runs the
        // claim-only dead-owner sweep (never the scan-interruption
        // sweep), so reopening the GUI after a crash actually releases
        // a dead GUI-owned claim — including for a later MCP retry with
        // the original key. The startup sweep uses a SHORT lock budget:
        // a daemon-held lock defers it (the sweep also runs on execute
        // and local-mutation paths) instead of stalling window creation
        // for up to the store's full lock timeout. A failed sweep never
        // fabricates recovery: claims still fail closed on a
        // live/indeterminate owner. Round-16 (#5): a deferred sweep is
        // no longer discarded — a bounded background retry (see
        // `schedule_deferred_startup_sweep`) reclaims confirmed-dead
        // claims once the lock frees, so an MCP original-key retry can
        // proceed without waiting for another GUI action.
        if startup_claim_sweep(&jobs).is_err() {
            let _ = schedule_deferred_startup_sweep(Arc::clone(&jobs));
        }
        let clean_gate = CleanGate::default();
        Self {
            sessions: Arc::new(Mutex::new(SessionStore::new())),
            settings: Arc::new(Mutex::new(settings)),
            pairings,
            jobs,
            clock: SystemClock,
            elevation_provider: Arc::new(RealElevationProvider),
            single_instance: Arc::new(SingleInstanceState::new()),
            app_exit: Arc::new(elevation::default_exit),
            close_gate: CloseGate::new(clean_gate.clone()),
            clean_gate,
        }
    }

    /// Attach a startup-acquired single-instance guard.
    pub fn with_single_instance_guard(
        mut self,
        guard: sweeper_core::elevation::SingleInstanceGuard,
    ) -> Self {
        self.single_instance = Arc::new(SingleInstanceState::with_guard(guard));
        self
    }
}

impl<C: Clock> AppState<C> {
    /// Create state with a custom clock (for tests).
    pub fn with_clock(clock: C) -> Self {
        let clean_gate = CleanGate::default();
        Self {
            sessions: Arc::new(Mutex::new(SessionStore::new())),
            settings: Arc::new(Mutex::new(SettingsStore::new_default())),
            pairings: Arc::new(pairing::PairingStore::new_in_memory()),
            jobs: Arc::new(jobs::JobStore::new_in_memory()),
            clock,
            elevation_provider: Arc::new(RealElevationProvider),
            single_instance: Arc::new(SingleInstanceState::new()),
            app_exit: Arc::new(|_| {}),
            close_gate: CloseGate::new(clean_gate.clone()),
            clean_gate,
        }
    }

    /// Override elevation provider, single-instance holder, and exit hook (test seam).
    pub fn with_elevation_test_hooks(
        mut self,
        provider: Arc<dyn ElevationProvider>,
        single_instance: Arc<SingleInstanceState>,
        app_exit: Arc<dyn Fn(i32) + Send + Sync>,
    ) -> Self {
        self.elevation_provider = provider;
        self.single_instance = single_instance;
        self.app_exit = app_exit;
        self
    }

    /// Begin the #93 close handshake and, on a fresh request, flag in-flight
    /// Scans for cooperative cancellation. No session, token, or Clean is
    /// dropped here: the draft decision and Clean gate remain authoritative,
    /// so a close still waits for in-flight Cleans (#94).
    pub fn begin_close_request(&self) -> CloseRequest {
        let request = self.close_gate.begin_close();
        if matches!(request, CloseRequest::DeferAndAsk { .. }) {
            // Match the poison-recovery convention used by close_gate/clean_gate:
            // a poisoned sessions mutex must not silently skip cancelling scans.
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.cancel_all_active_scans();
        }
        request
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// Round-16 (#5): the deferred-sweep retry is BOUNDED — a
    /// persistently failing sweep stops after exactly the scheduled
    /// attempts, sleeping the backoff schedule (no unbounded spinning).
    #[test]
    fn deferred_startup_sweep_retry_is_bounded_with_backoff() {
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let recorded_sleep = {
            let sleeps = Arc::clone(&sleeps);
            move |delay: Duration| sleeps.lock().expect("sleeps lock").push(delay)
        };
        let counting_attempt = {
            let attempts = Arc::clone(&attempts);
            move || {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(jobs::JobError::PersistFailed)
            }
        };
        let recovered = retry_deferred_startup_sweep_with(
            STARTUP_SWEEP_RETRY_DELAYS,
            counting_attempt,
            recorded_sleep,
        );
        assert!(!recovered, "persistent failure never fabricates recovery");
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            STARTUP_SWEEP_RETRY_DELAYS.len(),
            "attempt count is capped by the schedule"
        );
        assert_eq!(
            *sleeps.lock().expect("sleeps lock"),
            STARTUP_SWEEP_RETRY_DELAYS.to_vec(),
            "backoff schedule slept exactly once per attempt"
        );
    }

    /// Round-16 (#5): the retry stops at the first successful sweep —
    /// no further attempts or sleeps after recovery.
    #[test]
    fn deferred_startup_sweep_retry_stops_on_first_success() {
        let delays = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(40),
        ];
        let sleeps = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let recorded_sleep = {
            let sleeps = Arc::clone(&sleeps);
            move |delay: Duration| sleeps.lock().expect("sleeps lock").push(delay)
        };
        let fail_twice_then_ok = {
            let attempts = Arc::clone(&attempts);
            move || {
                if attempts.fetch_add(1, Ordering::SeqCst) >= 2 {
                    Ok(())
                } else {
                    Err(jobs::JobError::PersistFailed)
                }
            }
        };
        let recovered =
            retry_deferred_startup_sweep_with(&delays, fail_twice_then_ok, recorded_sleep);
        assert!(recovered);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(
            *sleeps.lock().expect("sleeps lock"),
            delays.to_vec(),
            "sleeps precede each attempt up to the first success"
        );
    }
}
