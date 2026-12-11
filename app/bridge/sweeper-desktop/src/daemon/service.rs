//! Application service over the shared [`PairingStore`]: pairing-code
//! redemption, bearer authentication, the status payload, and the
//! durable profile-scan job operations (`sweeper_start_profile_scan`,
//! `sweeper_get_scan_job`, `sweeper_get_scan_report`,
//! `sweeper_cancel_scan_job`) over the shared [`JobStore`]. Transport
//! independent; the HTTP layer in [`super::http`] is a thin loopback
//! front end over this seam.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Value};
use sweeper_core::scanner::{ScanError, ScanProgressCallback, ScanReport, ScanRunControl};
use sweeper_core::settings::{SanitizedSettings, SweeperSettings};

use crate::clock::Clock;
use crate::jobs::{
    config_fingerprint, decision_submission_json, effective_settings_with_system_anchor,
    execute_plan, job_json, minimized_item_json, plan_execution_json, production_clean_runner,
    profile_by_name, trust_rule_json, CancelJobRequest, CategorySummary, CleanRunner,
    CreateJobParams, ExecutePlanParams, FinishJobParams, ItemDecisionInput, JobError, JobOutcome,
    JobProgress, JobStore, PlanExecution, ReportPageQuery, StoredFileIdentity, StoredReportItem,
};
use crate::pairing::{AuthenticatedPrincipal, PairingError, PairingStore};

use super::SUPPORTED_PROTOCOL_VERSION;

/// Injected scan execution seam (production runner in the daemon binary,
/// canned/blocking runners in tests). Arguments are the profile-effective
/// settings, the cooperative cancellation flag, and an optional progress
/// callback — exactly what the existing scanner consumes.
pub type ScanRunner = Arc<
    dyn Fn(
            &SweeperSettings,
            Arc<AtomicBool>,
            Option<ScanProgressCallback>,
        ) -> Result<ScanReport, ScanError>
        + Send
        + Sync,
>;

/// Injected settings source: each job start samples the user's current
/// settings (the daemon reloads the GUI `settings.json` on every start).
/// The full sanitized load (settings + warnings) is returned so the
/// execution path can fail closed when the read reported a failure or
/// an invalid-field fallback, instead of silently using defaults.
pub type SettingsProvider = Arc<dyn Fn() -> SanitizedSettings + Send + Sync>;

/// A clean sanitized load of `settings` (no warnings): the test/default
/// provider value.
fn clean_sanitized(settings: SweeperSettings) -> SanitizedSettings {
    SanitizedSettings {
        settings,
        warnings: Vec::new(),
    }
}

/// Injected system-drive anchor source (#193): each job start samples the
/// guaranteed Full-profile anchor path from the bridge's system-drive
/// resolver seam (production reads `SystemDrive` via
/// `crate::jobs::resolve_system_drive_anchor_path`; tests fake it).
pub type SystemAnchorProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The production anchor provider: resolves the anchor from the current
/// process `SystemDrive` environment value.
pub fn production_system_anchor_provider() -> SystemAnchorProvider {
    Arc::new(crate::jobs::configured_system_drive_anchor_path)
}

/// Injected worker-thread spawner seam: production uses the real
/// `std::thread::Builder`; tests inject a failing spawner to drive the
/// genuine `spawned.is_err()` arm of `spawn_worker`. The job body arrives
/// boxed so a failing spawner can drop it without running it.
pub type ThreadSpawner = Arc<
    dyn Fn(Box<dyn FnOnce() + Send>) -> std::io::Result<std::thread::JoinHandle<()>> + Send + Sync,
>;

/// The production spawner: a real named worker thread per scan job.
pub fn production_thread_spawner() -> ThreadSpawner {
    Arc::new(|job| {
        std::thread::Builder::new()
            .name("sweeper-scan-job".to_string())
            .spawn(job)
    })
}

/// Settings provider reading one explicit settings file through the existing
/// validated loader. Warnings are preserved (missing/invalid file yields
/// safe defaults PLUS a warning): scan starts keep the defaults, fresh
/// execution refuses on any warning.
pub fn settings_provider_for_path(path: std::path::PathBuf) -> SettingsProvider {
    Arc::new(move || SweeperSettings::load_untrusted(&path))
}

/// The daemon binary's settings provider: resolves `settings.json` through
/// the same shared APPDATA resolver the GUI uses
/// ([`crate::settings_store::configured_settings_path`]), never beside the
/// daemon state file — a `SWEEPER_DAEMON_STATE` override relocates state,
/// not settings, so GUI Custom Paths always reach profile scans. When no
/// settings path can be derived the provider yields safe defaults with a
/// warning (scan starts proceed on defaults; fresh execution refuses).
pub fn configured_settings_provider() -> SettingsProvider {
    match crate::settings_store::configured_settings_path() {
        Some(path) => settings_provider_for_path(path),
        None => Arc::new(|| SanitizedSettings {
            settings: SweeperSettings::default(),
            warnings: vec!["settings path unavailable; using safe defaults".to_string()],
        }),
    }
}

/// The production scan runner: the existing settings-driven scanner with
/// progress/cancellation, unchanged.
pub fn production_scan_runner() -> ScanRunner {
    Arc::new(|settings, cancel, progress_cb| {
        sweeper_core::scanner::scan_with_settings_options_current_elevation_with_progress(
            settings,
            sweeper_core::scanner::ScanSettingsOptions::default(),
            ScanRunControl {
                cancel,
                progress_cb,
            },
        )
    })
}

/// Outcome of starting a profile scan (job projection + dedupe flag).
pub struct StartedScan {
    /// The (possibly pre-existing) job to report.
    pub job: crate::jobs::StoredJob,
    /// Whether an equivalent active job was returned instead of a new one.
    pub deduped: bool,
}

/// Injected job-execution components for [`DaemonService::with_job_components`]:
/// the durable job store, the scan runner, and the settings provider sampled
/// at each job start.
pub struct JobComponents {
    /// Durable (or test in-memory) scan-job store.
    pub jobs: Arc<JobStore>,
    /// Scan execution seam (production runner in the daemon binary).
    pub runner: ScanRunner,
    /// Settings source sampled when a job starts.
    pub settings_provider: SettingsProvider,
    /// Worker-thread spawner seam (real threads in production; a failing
    /// spawner in the spawn-failure test).
    pub spawner: ThreadSpawner,
    /// System-drive anchor source for the guaranteed Full-profile target
    /// (production resolver in the daemon binary; faked in tests).
    pub system_anchor_provider: SystemAnchorProvider,
}

/// Request to submit per-item decisions for one owned completed plan (#194).
pub struct SubmitDecisionsRequest<'a> {
    /// Durable job (plan) handle.
    pub job_id: &'a str,
    /// Plan version the caller observed.
    pub expected_plan_version: u64,
    /// Client idempotency key.
    pub idempotency_key: &'a str,
    /// Per-item decisions (approve/reject/defer by opaque item id).
    pub decisions: Vec<ItemDecisionInput>,
    /// Original MCP connection deadline bounding store lock waits.
    pub lock_deadline: Instant,
}

/// Request to execute one owned, decided plan (#194).
pub struct ExecutePlanRequest<'a> {
    /// Durable job (plan) handle.
    pub job_id: &'a str,
    /// Plan version the caller observed.
    pub expected_plan_version: u64,
    /// Client idempotency key for the execution.
    pub idempotency_key: &'a str,
    /// Original MCP connection deadline bounding store lock waits.
    pub lock_deadline: Instant,
}

/// Why a decision/execution service operation failed (fixed categories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionServiceError {
    /// The principal lacks the required scope (`decisions`/`execute`).
    InsufficientScope,
    /// Store-level failure (stale plan, conflict, not found, ...).
    Job(JobError),
}

impl From<JobError> for DecisionServiceError {
    fn from(error: JobError) -> Self {
        Self::Job(error)
    }
}

/// Request for one minimized, paginated report page of an owned job.
pub struct ScanReportPageRequest<'a> {
    /// Authenticated principal owning the job.
    pub principal: &'a AuthenticatedPrincipal,
    /// Durable job handle.
    pub job_id: &'a str,
    /// Maximum items on the page (already range-checked by the caller).
    pub limit: usize,
    /// Zero-based item offset (cursor already decoded by the caller).
    pub offset: usize,
    /// Original MCP connection deadline: bounds every job-store lock wait
    /// for this request instead of granting a fresh window per operation.
    pub lock_deadline: Instant,
}

/// Daemon application service: pairing redemption + MCP tool calls over the
/// shared [`PairingStore`]. Transport-independent at this seam; the HTTP
/// layer in [`super::http`] is a thin loopback front end.
pub struct DaemonService<C: Clock> {
    store: Arc<PairingStore>,
    clock: C,
    jobs: Arc<JobStore>,
    runner: ScanRunner,
    settings_provider: SettingsProvider,
    spawner: ThreadSpawner,
    system_anchor_provider: SystemAnchorProvider,
    clean_runner: CleanRunner,
    cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

impl<C: Clock> DaemonService<C> {
    /// Create the service over the shared store with an injectable clock.
    /// Job operations use an in-memory job store and the production scan
    /// runner; the daemon binary and job tests use
    /// [`DaemonService::with_job_components`] instead.
    pub fn new(store: Arc<PairingStore>, clock: C) -> Self {
        Self::with_job_components(
            store,
            clock,
            JobComponents {
                jobs: Arc::new(JobStore::new_in_memory()),
                runner: production_scan_runner(),
                settings_provider: Arc::new(|| clean_sanitized(SweeperSettings::default())),
                spawner: production_thread_spawner(),
                system_anchor_provider: production_system_anchor_provider(),
            },
        )
    }

    /// Create the service with injected job components (daemon binary
    /// wiring and tests).
    pub fn with_job_components(
        store: Arc<PairingStore>,
        clock: C,
        components: JobComponents,
    ) -> Self {
        let JobComponents {
            jobs,
            runner,
            settings_provider,
            spawner,
            system_anchor_provider,
        } = components;
        Self {
            store,
            clock,
            jobs,
            runner,
            settings_provider,
            spawner,
            system_anchor_provider,
            clean_runner: production_clean_runner(),
            cancels: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Override the plan-execution removal seam (tests inject a fake
    /// runner; production uses the handle-based remover). Consuming builder.
    pub fn with_clean_runner(mut self, runner: CleanRunner) -> Self {
        self.clean_runner = runner;
        self
    }

    /// The durable job store behind this service.
    pub fn job_store(&self) -> &Arc<JobStore> {
        &self.jobs
    }

    pub(crate) fn redeem(&self, body: &Value, lock_deadline: Instant) -> (u16, Value) {
        let code = body.get("code").and_then(Value::as_str).unwrap_or("");
        // The clock is borrowed by the closure so the store samples it
        // inside the locked transaction (see `PairingStore::redeem`). The
        // connection deadline bounds the lock wait, so a late-body client
        // cannot hold this thread past that deadline on a contended lock.
        match self
            .store
            .redeem(code, || self.clock.now_unix_secs(), Some(lock_deadline))
        {
            Ok(redeemed) => (
                200,
                json!({
                    "principal_name": redeemed.principal_name,
                    "credential": redeemed.credential,
                    "scopes": redeemed.scopes,
                }),
            ),
            Err(PairingError::CodeInvalid) => (401, json!({ "error": "pairing code invalid" })),
            Err(_) => (500, json!({ "error": "internal error" })),
        }
    }

    pub(crate) fn authenticate(
        &self,
        authorization: Option<&str>,
        lock_deadline: Instant,
    ) -> Result<AuthenticatedPrincipal, (u16, Value)> {
        let credential = authorization
            .and_then(bearer_credential)
            .ok_or_else(unauthorized)?;
        self.store
            .authenticate(credential, Some(lock_deadline))
            .map_err(|e| match e {
                PairingError::Unauthorized => unauthorized(),
                // Store failures (e.g. corrupt state) are a generic 500, never a
                // misleading 401 and never any detail.
                _ => (500, json!({ "error": "internal error" })),
            })
    }

    /// Handle one validated MCP `tools/call` for `sweeper_status`.
    /// Returns the structured status payload: principal name and effective
    /// scopes only — never codes, credentials, or hashes.
    pub fn call_status(&self, principal: &AuthenticatedPrincipal) -> Value {
        json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "protocol_version": SUPPORTED_PROTOCOL_VERSION,
        })
    }

    /// Start an authorized profile scan as a durable background job and
    /// return its handle immediately. Equivalent concurrent requests
    /// (same principal, profile, configuration fingerprint) coalesce onto
    /// the active job. The worker thread runs independently of any client
    /// connection, so status stays queryable after a disconnect.
    pub fn start_profile_scan(
        &self,
        principal: &AuthenticatedPrincipal,
        profile_name: &str,
        lock_deadline: Instant,
    ) -> Result<StartedScan, JobStartError> {
        let profile = profile_by_name(profile_name).ok_or(JobStartError::InvalidProfile)?;
        if !principal
            .scopes
            .iter()
            .any(|scope| scope == profile.required_scope)
        {
            return Err(JobStartError::InsufficientScope);
        }
        // Scan starts keep the loader's safe-defaults behavior on a
        // failed read (unchanged); only fresh EXECUTION refuses.
        let sampled = (self.settings_provider)();
        let settings = effective_settings_with_system_anchor(
            profile,
            &sampled.settings,
            (self.system_anchor_provider)(),
        );
        let fingerprint = config_fingerprint(profile.name, &settings);
        let now = self.clock.now_unix_secs();
        let (job, deduped) = self
            .jobs
            .create_or_existing_with_deadline(
                CreateJobParams {
                    pairing_id: principal.pairing_id.clone(),
                    principal_name: principal.principal_name.clone(),
                    profile,
                    fingerprint,
                    now_unix_secs: now,
                },
                Some(lock_deadline),
            )
            .map_err(|_| JobStartError::Internal)?;
        if !deduped {
            self.spawn_worker(job.job_id.clone(), settings);
        }
        Ok(StartedScan { job, deduped })
    }

    /// Fetch one owned job for status/progress polling.
    pub fn get_scan_job(
        &self,
        principal: &AuthenticatedPrincipal,
        job_id: &str,
        lock_deadline: Instant,
    ) -> Result<Value, JobError> {
        let job = self.jobs.get_with_deadline(
            job_id,
            Some(&principal.pairing_id),
            Some(lock_deadline),
        )?;
        let mut value = job_json(&job, false);
        value["plan_version"] = json!(self.jobs.plan_version(&job.job_id).unwrap_or(0));
        Ok(value)
    }

    /// One minimized, paginated report page for an owned job.
    pub fn scan_report_page(&self, request: ScanReportPageRequest<'_>) -> Result<Value, JobError> {
        let ScanReportPageRequest {
            principal,
            job_id,
            limit,
            offset,
            lock_deadline,
        } = request;
        // Bounded read: the store loads only this job's items and slices
        // the requested page; ownership is enforced inside the store.
        let page = self.jobs.report_page_query(ReportPageQuery {
            job_id,
            pairing_id: Some(&principal.pairing_id),
            offset,
            limit,
            lock_deadline: Some(lock_deadline),
        })?;
        let total = page.total_item_count as usize;
        let items: Vec<Value> = page.items.iter().map(minimized_item_json).collect();
        let next_cursor = crate::jobs::next_report_cursor(offset, items.len(), limit, total);
        Ok(json!({
            "job_id": page.job.job_id,
            "status": page.job.status.label(),
            "plan_version": self.jobs.plan_version(&page.job.job_id).unwrap_or(0),
            "items": items,
            "next_cursor": next_cursor,
            "total_item_count": page.total_item_count.to_string(),
        }))
    }

    /// Cancel an owned job: persisted immediately (so the GUI and daemon
    /// agree) and signalled to a same-process worker at once.
    pub fn cancel_scan_job(
        &self,
        principal: &AuthenticatedPrincipal,
        job_id: &str,
        lock_deadline: Instant,
    ) -> Result<Value, JobError> {
        let now = self.clock.now_unix_secs();
        let job = self.jobs.request_cancel_with_deadline(CancelJobRequest {
            job_id,
            pairing_id: Some(&principal.pairing_id),
            now_unix_secs: now,
            lock_deadline: Some(lock_deadline),
        })?;
        self.signal_cancel(job_id);
        Ok(job_json(&job, false))
    }

    /// The caller's effective permissions (#194): scopes plus the trust
    /// rules applying to this principal. Read-only — there is intentionally
    /// no MCP write operation for the user-only trust policy.
    pub fn effective_permissions(
        &self,
        principal: &AuthenticatedPrincipal,
    ) -> Result<Value, JobError> {
        let rules = self.jobs.trust_rules()?;
        let mine: Vec<Value> = rules
            .iter()
            .filter(|rule| rule.pairing_id == principal.pairing_id)
            .map(trust_rule_json)
            .collect();
        Ok(json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "trust_rules": mine,
        }))
    }

    /// Submit per-item approve/reject/defer decisions for an owned plan.
    /// Requires the `decisions` scope, the current plan version, and an
    /// idempotency key; replays return the recorded result.
    pub fn submit_decisions(
        &self,
        principal: &AuthenticatedPrincipal,
        request: SubmitDecisionsRequest<'_>,
    ) -> Result<Value, DecisionServiceError> {
        if !principal.scopes.iter().any(|scope| scope == "decisions") {
            return Err(DecisionServiceError::InsufficientScope);
        }
        let result = self
            .jobs
            .submit_decisions(crate::jobs::SubmitDecisionsParams {
                job_id: request.job_id,
                pairing_id: &principal.pairing_id,
                principal_name: &principal.principal_name,
                expected_plan_version: request.expected_plan_version,
                idempotency_key: request.idempotency_key,
                decisions: request.decisions,
                now_unix_secs: self.clock.now_unix_secs(),
                lock_deadline: Some(request.lock_deadline),
            })?;
        Ok(decision_submission_json(&result))
    }

    /// Execute an owned, decided plan through the handle-based remover.
    /// Requires the `execute` scope; execution revalidates scope,
    /// classification, filesystem identity, Protected Paths, Link Points,
    /// cloud placeholders, and Minimum Age before any removal.
    pub fn execute_plan(
        &self,
        principal: &AuthenticatedPrincipal,
        request: ExecutePlanRequest<'_>,
    ) -> Result<Value, DecisionServiceError> {
        if !principal.scopes.iter().any(|scope| scope == "execute") {
            return Err(DecisionServiceError::InsufficientScope);
        }
        let (settings, settings_read_failed) = self.effective_execution_settings();
        let execution: PlanExecution = execute_plan(
            &self.jobs,
            ExecutePlanParams {
                job_id: request.job_id,
                pairing_id: Some(&principal.pairing_id),
                expected_plan_version: request.expected_plan_version,
                idempotency_key: request.idempotency_key,
                now_unix_secs: self.clock.now_unix_secs(),
                lock_deadline: Some(request.lock_deadline),
                settings,
                settings_read_failed,
                runner: &self.clean_runner,
                journal_base_dir: None,
                before_run_hook: None,
            },
        )?;
        Ok(plan_execution_json(&execution))
    }

    /// RAW settings for execution, sampled fresh: Minimum Age and tier
    /// toggles are re-read at execution time. Profile forcing applies to
    /// SCAN only — applying it here would resurrect tiers the user has
    /// disabled on `full` plans and defeat the execution tier check.
    /// Returns the settings plus whether the load was unfaithful (any
    /// loader warning: a read failure or an invalid-field fallback), in
    /// which case fresh execution must refuse rather than run on the
    /// fallback defaults.
    fn effective_execution_settings(&self) -> (SweeperSettings, bool) {
        let sampled = (self.settings_provider)();
        let read_failed = !sampled.warnings.is_empty();
        (sampled.settings, read_failed)
    }

    fn signal_cancel(&self, job_id: &str) {
        let cancels = self.cancels.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = cancels.get(job_id) {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn spawn_worker(&self, job_id: String, settings: SweeperSettings) {
        let jobs = Arc::clone(&self.jobs);
        let runner = Arc::clone(&self.runner);
        let clock_now = self.clock.clone();
        let tick: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || clock_now.now_unix_secs());
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut cancels = self.cancels.lock().unwrap_or_else(|e| e.into_inner());
            cancels.insert(job_id.clone(), Arc::clone(&cancel));
        }
        let cancels = Arc::clone(&self.cancels);
        let worker_job_id = job_id.clone();
        let spawned = (self.spawner)(Box::new(move || {
            // Drop-guard: the cancel-registry entry is released on EVERY
            // exit path — success, error, or a panic unwinding the worker
            // — never leaked with its dead handle.
            let _registry_guard = CancelRegistryGuard {
                cancels: Arc::clone(&cancels),
                job_id: worker_job_id.clone(),
            };
            run_scan_worker(ScanWorker {
                job_id: &worker_job_id,
                jobs: Arc::clone(&jobs),
                runner: &runner,
                settings: &settings,
                cancel,
                now: Arc::clone(&tick),
            });
        }));
        if spawned.is_err() {
            record_spawn_failure(&self.jobs, &job_id, self.clock.now_unix_secs());
            self.cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&job_id);
        }
    }
}

/// Why a profile scan could not be started (fixed categories only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobStartError {
    /// The named profile does not exist in this build.
    InvalidProfile,
    /// The principal lacks the profile's required scope.
    InsufficientScope,
    /// The job store could not persist the new job.
    Internal,
}

/// Record the terminal outcome for a job whose worker thread could not be
/// spawned by retaining it in memory ONLY: this runs on the start-request
/// thread, which must return the persisted job handle within the caller's
/// deadline even when the store is failing — a durable retry here could
/// stall the request for seconds. Polling reaches the terminal `Failed`
/// state through the retained overlay, dedupe never resurrects the dead
/// handle, and the existing flush-on-next-operation / recovery flush
/// reconciles it durably once the store recovers.
fn record_spawn_failure(jobs: &JobStore, job_id: &str, now_unix_secs: u64) {
    jobs.retain_spawn_failure(job_id, now_unix_secs);
}

/// Releases one cancel-registry entry on drop, including panic unwinds,
/// so a dead worker can never leave its handle registered.
struct CancelRegistryGuard {
    cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    job_id: String,
}

impl Drop for CancelRegistryGuard {
    fn drop(&mut self) {
        self.cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.job_id);
    }
}

/// Raises the watcher stop flag and joins the watcher on drop, including
/// panic unwinds, so the watcher can never outlive its worker polling
/// the store forever.
struct WatcherGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl WatcherGuard {
    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct ScanWorker<'a> {
    job_id: &'a str,
    jobs: Arc<JobStore>,
    runner: &'a ScanRunner,
    settings: &'a SweeperSettings,
    cancel: Arc<AtomicBool>,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// How often the cancellation watcher re-reads the persisted cancel flag
/// while a worker runs. Short enough that a GUI cancel lands promptly even
/// during progress-silent scanner stretches; long enough that the shared
/// (file-locked) reload stays cheap.
const CANCEL_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Spawn the independent cancellation watcher for one worker: it polls the
/// persisted `cancelRequested` flag on its own cadence and sets the
/// scanner's cancellation flag, so a GUI-side cancel in another process is
/// honored even while the scanner emits no progress callbacks (e.g. during
/// stale-project discovery). The watcher stops when `stop` is raised after
/// the runner returns; spawn failure simply leaves the progress-callback
/// poll (below) as the fallback path.
fn spawn_cancellation_watcher(
    jobs: Arc<JobStore>,
    job_id: String,
    cancel_flag: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("sweeper-cancel-watch".to_string())
        .spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if jobs.is_cancel_requested(&job_id) {
                    cancel_flag.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(CANCEL_POLL_INTERVAL);
            }
        })
        .ok()
}

/// Worker body: mark running, scan with progress persisted per callback,
/// then record the terminal outcome. The persisted cancel flag is polled
/// on every (already throttled) progress callback as a fast path, and
/// independently by a watcher thread at [`CANCEL_POLL_INTERVAL`] so a
/// GUI-side cancel in another process is honored at the next safe boundary
/// even during progress-silent stretches.
fn run_scan_worker(worker: ScanWorker<'_>) {
    let now_fn = Arc::clone(&worker.now);
    // Best-effort Queued -> Running: if this write is dropped transiently
    // progress callbacks still land (`update_progress` accepts any active
    // state, Queued included, and its first landed snapshot promotes the
    // job to Running) and the terminal finish records the outcome — a
    // dropped mark_running must never abort the scan, so the discard is
    // deliberate here.
    let _ = worker.jobs.mark_running(worker.job_id, now_fn());
    let jobs = Arc::clone(&worker.jobs);
    let job_id = worker.job_id.to_string();
    let cancel_flag = Arc::clone(&worker.cancel);
    let cb_now = Arc::clone(&now_fn);
    // In-hand copy of the latest progress (`None` until a progress
    // callback fires): the terminal snapshot `summarize_outcome`
    // prefers, because the final callback's persist write may have
    // been dropped transiently while this copy still advanced.
    let last_progress: Arc<Mutex<Option<JobProgress>>> = Arc::new(Mutex::new(None));
    let cb_last_progress = Arc::clone(&last_progress);
    let progress_cb: ScanProgressCallback = Arc::new(move |progress| {
        if jobs.is_cancel_requested(&job_id) {
            cancel_flag.store(true, Ordering::Relaxed);
        }
        let mapped = JobProgress {
            completed_targets: progress.completed_targets,
            total_targets: progress.total_targets,
            scanned_items: progress.scanned_items,
            scanned_bytes: progress.scanned_bytes,
            current_target_name: progress.current_target_name.clone(),
        };
        *cb_last_progress.lock().unwrap_or_else(|e| e.into_inner()) = Some(mapped.clone());
        let _ = jobs.update_progress(&job_id, mapped, cb_now());
    });
    let watcher_stop = Arc::new(AtomicBool::new(false));
    // Drop-guard owns the watcher: its stop flag is raised and the thread
    // joined on every path out of this function (panic included), not
    // only on the happy path below.
    let mut watcher = WatcherGuard {
        stop: Arc::clone(&watcher_stop),
        handle: spawn_cancellation_watcher(
            Arc::clone(&worker.jobs),
            worker.job_id.to_string(),
            Arc::clone(&worker.cancel),
            Arc::clone(&watcher_stop),
        ),
    };
    // A panicking runner must be converted into the ordinary terminal
    // failure path below (watcher stop, bounded finish, registry release
    // by the spawner's guard) instead of unwinding past all of it and
    // stranding the job active. The panic payload is deliberately NOT
    // read: it can carry local detail that must never be persisted or
    // surfaced, and `summarize_outcome` maps every `Targets` error to
    // the fixed `scan_failed` reason.
    let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (worker.runner)(
            worker.settings,
            Arc::clone(&worker.cancel),
            Some(progress_cb),
        )
    })) {
        Ok(result) => result,
        Err(_) => Err(ScanError::Targets("scan runner panicked".to_string())),
    };
    watcher.stop_and_join();
    let in_hand_progress = last_progress
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let (outcome, final_progress) =
        summarize_outcome(&worker.jobs, worker.job_id, result, in_hand_progress);
    // Bounded retry/backoff on the terminal write happens HERE, inside the
    // worker, before ownership (the cancel registry entry) is released by
    // the spawner. If every attempt still fails transiently, the store
    // retains the outcome in memory — polling reaches the terminal state
    // and dedupe will not resurrect this handle.
    let _ = worker.jobs.finish_with_retry(FinishJobParams {
        job_id: worker.job_id,
        outcome,
        progress: final_progress,
        now_unix_secs: now_fn(),
    });
}

fn summarize_outcome(
    jobs: &JobStore,
    job_id: &str,
    result: Result<ScanReport, ScanError>,
    in_hand_progress: Option<JobProgress>,
) -> (JobOutcome, JobProgress) {
    // Prefer the worker's in-hand latest progress whenever a callback
    // supplied one: the final callback's persist write may have failed
    // transiently, and a recovered reread would then return the older
    // persisted snapshot and strand the newer progress. Only scans
    // that emitted no progress fall back to the persisted record
    // (internal worker read: no flush-at-start, see
    // `get_without_flush`); if that reread also fails, default.
    let progress = match in_hand_progress {
        Some(progress) => progress,
        None => match jobs.get_without_flush(job_id, None) {
            Ok(job) => job.progress,
            Err(_) => JobProgress::default(),
        },
    };
    match result {
        Ok(report) => {
            let completed = completed_report(&report);
            (
                JobOutcome::Completed {
                    categories: completed.categories,
                    items: completed.items,
                },
                progress,
            )
        }
        Err(ScanError::Cancelled) => (JobOutcome::Cancelled, progress),
        Err(ScanError::Targets(_)) => (JobOutcome::Failed("scan_failed"), progress),
    }
}

struct CompletedReport {
    categories: Vec<CategorySummary>,
    items: Vec<StoredReportItem>,
}

fn completed_report(report: &ScanReport) -> CompletedReport {
    let mut categories = Vec::new();
    let mut items = Vec::new();
    for target in &report.targets {
        let mut skip_codes: Vec<String> = target.skipped_reasons.keys().cloned().collect();
        // An unscanned target (e.g. a Custom Path that vanished after
        // settings loaded) carries a diagnostic but no skip code; project
        // the fixed `target_not_scanned` reason so report consumers can
        // distinguish it from a successful empty scan. The scanner
        // diagnostic itself is never propagated — it can contain the path.
        if !target.scanned && skip_codes.is_empty() {
            skip_codes.push("target_not_scanned".to_string());
        }
        skip_codes.sort();
        categories.push(CategorySummary {
            category: target.target_id.clone(),
            label: target.target_name.clone(),
            risk: target.risk,
            size_bytes: target.eligible_bytes,
            item_count: target.items.len() as u64,
            skipped_count: target.skipped_count,
            skip_reason_codes: skip_codes,
        });
        // Index the target's resolved roots ONCE (distinct roots parsed
        // a single time): stale-project scans emit one root per item, so
        // re-parsing every root for every item is quadratic.
        let root_index = TargetRootIndex::build(target);
        for item in &target.items {
            items.push(StoredReportItem {
                item_id: opaque_item_id(target, item),
                category: target.target_id.clone(),
                label: target.target_name.clone(),
                risk: target.risk,
                size_bytes: item.size,
                reason_codes: item_reason_codes(item.age_eligible),
                eligible: item.age_eligible,
                local_path: item.path.clone(),
                target_root: root_index.containing_root(&item.path),
                mtime_unix_secs: Some(item.mtime_unix_secs),
                file_identity: item.file_identity.map(|identity| StoredFileIdentity {
                    volume_serial: identity.volume_serial,
                    file_index: identity.file_index,
                }),
            });
        }
    }
    CompletedReport { categories, items }
}

/// Per-target index over the scanner's resolved roots: each DISTINCT
/// root is parsed once at build time (duplicates deduped), exact
/// root==item matches resolve through a hash index, and items below a
/// root fall back to deepest-ancestor selection over the parsed roots.
/// Outcomes are identical to the former per-item re-parse.
struct TargetRootIndex {
    /// Exact root string -> itself (the root==item fast path).
    exact: HashMap<String, String>,
    /// (depth, parsed root, original root string) per distinct root.
    parsed: Vec<(usize, sweeper_core::paths::CanonicalPath, String)>,
}

impl TargetRootIndex {
    fn build(target: &sweeper_core::scanner::TargetScanResult) -> Self {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut exact = HashMap::new();
        let mut parsed = Vec::new();
        for root_str in &target.resolved_paths {
            if !seen.insert(root_str.as_str()) {
                continue;
            }
            exact.insert(root_str.clone(), root_str.clone());
            if let Ok(root) = sweeper_core::paths::CanonicalPath::parse_lexical(root_str) {
                let depth = root.segment_count();
                parsed.push((depth, root, root_str.clone()));
            }
        }
        Self { exact, parsed }
    }

    /// Distinct parsed roots (test observability for the once-per-target
    /// build).
    #[cfg(test)]
    fn parsed_roots(&self) -> &[(usize, sweeper_core::paths::CanonicalPath, String)] {
        &self.parsed
    }

    /// Distinct exact-index entries.
    #[cfg(test)]
    fn exact_roots(&self) -> usize {
        self.exact.len()
    }

    /// Deepest resolved target root containing `item_path` (segment-aware,
    /// case-insensitive via `CanonicalPath`); empty when none contains it, in
    /// which case execution later skips the item fail-closed.
    fn containing_root(&self, item_path: &str) -> String {
        if let Some(root) = self.exact.get(item_path) {
            return root.clone();
        }
        let Ok(item) = sweeper_core::paths::CanonicalPath::parse_lexical(item_path) else {
            return String::new();
        };
        let mut best: Option<&(usize, sweeper_core::paths::CanonicalPath, String)> = None;
        for candidate in &self.parsed {
            let (depth, root, _) = candidate;
            if root.is_self_or_ancestor_of(&item)
                && best.is_none_or(|(best_depth, _, _)| *depth > *best_depth)
            {
                best = Some(candidate);
            }
        }
        best.map(|(_, _, root)| root.clone()).unwrap_or_default()
    }
}

fn opaque_item_id(
    target: &sweeper_core::scanner::TargetScanResult,
    item: &sweeper_core::scanner::ScanItem,
) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{}|{}", target.target_id, item.id).as_bytes());
    format!("item-{}", &hex::encode(digest)[..32])
}

fn item_reason_codes(age_eligible: bool) -> Vec<String> {
    if age_eligible {
        vec!["eligible".to_string()]
    } else {
        vec!["minimum_age".to_string()]
    }
}

/// Extract the credential from a `Bearer` authorization value: the scheme
/// is matched ASCII case-insensitively and separated from the credential by
/// the first whitespace run (spaces, tabs, or a mix, of any length). A
/// missing separator, a different scheme, or an empty credential yields
/// `None` (the caller maps it to the fixed 401).
fn bearer_credential(header: &str) -> Option<&str> {
    let header = header.trim_start();
    let boundary = header.find(|c: char| c.is_whitespace())?;
    let (scheme, rest) = header.split_at(boundary);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let credential = rest.trim();
    (!credential.is_empty()).then_some(credential)
}

fn unauthorized() -> (u16, Value) {
    (401, json!({ "error": "authentication required" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::effective_settings;
    use crate::settings_store::resolve_settings_path;

    /// The daemon samples settings through the same APPDATA resolver the GUI
    /// uses: with the daemon-state override pointing at a different directory
    /// (which holds no `settings.json`), the resolved GUI settings — Custom
    /// Paths included — are still what a `full` job's effective settings see.
    #[test]
    fn daemon_settings_provider_reads_gui_settings_not_state_override_dir() {
        let gui_dir = tempfile::tempdir().expect("gui tempdir");
        let gui_appdata = gui_dir.path().join("AppData");
        let sweeper_dir = gui_appdata.join("Sweeper");
        std::fs::create_dir_all(&sweeper_dir).expect("gui sweeper dir");
        // The validated loader keeps only existing, unprotected Custom
        // Paths (a `%TEMP%`/AppData fixture would be dropped as protected),
        // so the fixture lives under the package `target-fallback/` tree
        // like the other sandbox fixtures, built dynamically — no drive
        // literal in source.
        let custom_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target-fallback")
            .join(format!("daemon-settings-fixture-{}", std::process::id()));
        let custom_dir = custom_root.join("CustomFixture");
        std::fs::create_dir_all(&custom_dir).expect("custom fixture dir");
        let custom_path = custom_dir.to_string_lossy().into_owned();
        let gui_settings = SweeperSettings {
            custom_paths: vec![custom_path.clone()],
            ..Default::default()
        };
        std::fs::write(
            sweeper_dir.join("settings.json"),
            serde_json::to_string_pretty(&gui_settings).expect("serialize gui settings"),
        )
        .expect("write gui settings");

        // A state-override directory with no settings file of its own: the
        // old beside-state resolution would silently fall back to defaults.
        let state_dir = tempfile::tempdir().expect("state tempdir");

        let resolved = resolve_settings_path(Some(gui_appdata.as_os_str().to_os_string()))
            .expect("appdata resolves a settings path");
        assert!(
            !resolved.starts_with(state_dir.path()),
            "settings must not be resolved beside the state override"
        );

        let provider = settings_provider_for_path(resolved);
        let sampled = provider();
        assert!(
            sampled.warnings.is_empty(),
            "clean load: {:?}",
            sampled.warnings
        );
        let sampled = sampled.settings;
        assert_eq!(sampled.custom_paths.len(), 1, "sampled: {sampled:?}");
        assert!(
            sampled.custom_paths[0].ends_with("CustomFixture"),
            "GUI Custom Path sampled: {:?}",
            sampled.custom_paths
        );

        let profile = profile_by_name("full").expect("full profile");
        let effective = effective_settings(profile, &sampled);
        assert_eq!(
            effective.custom_paths, sampled.custom_paths,
            "full effective settings keep the GUI Custom Paths (fixture {custom_path})"
        );
        // No cleanup removal here: Gate A forbids fs removal outside the
        // handle-based remover. The empty fixture dir stays under the
        // gitignored target-fallback tree, like the sandbox fixtures.
    }

    /// Arrange one daemon service whose settings provider reads `content`
    /// (or a missing file when `None`) from a temp settings file, plus one
    /// completed/decided plan. Returns the service, the clean-runner call
    /// counter, the job id, its plan version, and the tempdir guard.
    fn settings_failure_service(
        content: Option<&str>,
    ) -> (
        DaemonService<crate::clock::FixedClock>,
        Arc<std::sync::atomic::AtomicUsize>,
        String,
        u64,
        tempfile::TempDir,
    ) {
        use std::sync::atomic::AtomicUsize;
        let dir = tempfile::tempdir().expect("settings tempdir");
        let path = dir.path().join("settings.json");
        if let Some(text) = content {
            std::fs::write(&path, text).expect("write settings");
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let runner_calls = Arc::clone(&calls);
        let clean_runner: crate::jobs::CleanRunner = Arc::new(move |_items, _opts| {
            runner_calls.fetch_add(1, Ordering::SeqCst);
            Ok(sweeper_core::remover::CleanReport {
                items: Vec::new(),
                bytes_freed: 0,
                skipped_count: 0,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        });
        let service = DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(2000),
            JobComponents {
                jobs: Arc::new(JobStore::new_in_memory()),
                runner: production_scan_runner(),
                settings_provider: settings_provider_for_path(path),
                spawner: production_thread_spawner(),
                system_anchor_provider: Arc::new(|| None),
            },
        )
        .with_clean_runner(clean_runner);
        let jobs = Arc::clone(service.job_store());
        let (job, _) = jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        jobs.mark_running(&job.job_id, 1000).expect("mark running");
        jobs.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items: vec![StoredReportItem {
                    item_id: "item-1".to_string(),
                    category: "user-temp".to_string(),
                    label: "Temp".to_string(),
                    risk: sweeper_core::Risk::Safe,
                    size_bytes: 10,
                    reason_codes: vec!["eligible".to_string()],
                    eligible: true,
                    local_path: "fixture.tmp".to_string(),
                    target_root: String::new(),
                    mtime_unix_secs: None,
                    file_identity: None,
                }],
            },
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        })
        .expect("finish job");
        let _ = jobs.replace_trust_rules(
            vec![crate::jobs::TrustRule {
                pairing_id: "pairing-1".to_string(),
                category: "user-temp".to_string(),
                risk: "Safe".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            1500,
        );
        let version_after_decide = jobs.plan_version(&job.job_id).expect("version");
        jobs.submit_decisions(crate::jobs::SubmitDecisionsParams {
            job_id: &job.job_id,
            pairing_id: "pairing-1",
            principal_name: "Host",
            expected_plan_version: version_after_decide,
            idempotency_key: "decide-1",
            decisions: vec![crate::jobs::ItemDecisionInput {
                item_id: "item-1".to_string(),
                decision: crate::jobs::DecisionKind::Approve,
            }],
            now_unix_secs: 1600,
            lock_deadline: None,
        })
        .expect("submit decisions");
        let version = jobs.plan_version(&job.job_id).expect("version");
        (service, calls, job.job_id.clone(), version, dir)
    }

    #[test]
    fn execute_refuses_when_settings_cannot_be_read_faithfully() {
        let principal = AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: vec!["execute".to_string()],
        };
        // Hard failure (missing file) and warning-invalid (bad field
        // type fell back to a default): both refuse before the runner.
        for content in [None, Some("{\"min_age_hours\": \"oops\"}")] {
            let (service, calls, job_id, version, _dir) = settings_failure_service(content);
            let err = service
                .execute_plan(
                    &principal,
                    ExecutePlanRequest {
                        job_id: &job_id,
                        expected_plan_version: version,
                        idempotency_key: "exec-1",
                        lock_deadline: Instant::now() + std::time::Duration::from_secs(10),
                    },
                )
                .unwrap_err();
            assert_eq!(
                err,
                DecisionServiceError::Job(JobError::SettingsUnavailable),
                "content {content:?} must refuse execution"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "clean runner must not run on fallback settings"
            );
        }
        // Clean load (valid object): execution proceeds (the dummy item
        // skips fail-closed on its empty root, but no refusal occurs).
        let (service, _calls, job_id, version, _dir) = settings_failure_service(Some("{}"));
        service
            .execute_plan(
                &principal,
                ExecutePlanRequest {
                    job_id: &job_id,
                    expected_plan_version: version,
                    idempotency_key: "exec-1",
                    lock_deadline: Instant::now() + std::time::Duration::from_secs(10),
                },
            )
            .expect("clean settings load executes");
    }

    #[test]
    fn completed_report_indexes_distinct_roots_once_per_target() {
        // Stale-project shape: one resolved root per item (root == item
        // path), with duplicates. The index parses each DISTINCT root
        // once per target instead of re-parsing every root per item.
        // Paths assembled at runtime (Gate A machine-neutrality).
        let at_root = |rest: &str| format!("{}:\\{rest}", 'C');
        let mut resolved_paths = vec![at_root("Roots"), at_root("Roots")];
        let mut items = Vec::new();
        for i in 0..200 {
            let root = at_root(&format!("Roots\\Root{i}"));
            resolved_paths.push(root.clone());
            resolved_paths.push(root.clone());
            items.push(sweeper_core::scanner::ScanItem {
                id: format!("item-{i}"),
                target_id: "stale".to_string(),
                path: root,
                file_identity: None,
                size: 1,
                mtime_unix_secs: 1000,
                age_eligible: true,
            });
        }
        items.push(sweeper_core::scanner::ScanItem {
            id: "child".to_string(),
            target_id: "stale".to_string(),
            path: at_root(r"Roots\Root3\junk.tmp"),
            file_identity: None,
            size: 1,
            mtime_unix_secs: 1000,
            age_eligible: true,
        });
        items.push(sweeper_core::scanner::ScanItem {
            id: "outside".to_string(),
            target_id: "stale".to_string(),
            path: format!("{}:\\Elsewhere\\junk.tmp", 'D'),
            file_identity: None,
            size: 1,
            mtime_unix_secs: 1000,
            age_eligible: true,
        });
        let target = sweeper_core::scanner::TargetScanResult {
            target_id: "stale".to_string(),
            target_name: "Stale".to_string(),
            tier: sweeper_core::Tier::Tier3,
            risk: sweeper_core::Risk::Caution,
            resolved_paths,
            scanned: true,
            status_reason: None,
            total_bytes: 0,
            eligible_bytes: 0,
            file_count: 0,
            eligible_count: 0,
            skipped_count: 0,
            skipped_reasons: std::collections::BTreeMap::new(),
            skipped_diagnostics: Vec::new(),
            items,
        };
        let index = TargetRootIndex::build(&target);
        assert_eq!(
            index.parsed_roots().len(),
            201,
            "one parse per distinct root"
        );
        assert_eq!(index.exact_roots(), 201);
        let report = completed_report(&ScanReport {
            started_unix_secs: 1,
            min_age_hours: 24,
            targets: vec![target],
        });
        assert_eq!(report.items.len(), 202);
        for (i, item) in report.items.iter().enumerate().take(200) {
            assert_eq!(
                item.target_root,
                at_root(&format!("Roots\\Root{i}")),
                "item {i}"
            );
        }
        assert_eq!(report.items[200].target_root, at_root(r"Roots\Root3"));
        assert_eq!(report.items[201].target_root, "");
    }

    /// The spawn-failure outcome is retained in memory on the request
    /// path without any durable write attempt: polling shows the
    /// terminal overlay, dedupe does not resurrect the dead handle, and
    /// a later flush reconciles it once the store recovers.
    #[test]
    fn spawn_failure_terminal_write_is_retained_when_store_failing() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let make_params = || CreateJobParams {
            pairing_id: "pairing-1".to_string(),
            principal_name: "Host".to_string(),
            profile: profile_by_name("full").expect("full profile"),
            fingerprint: config_fingerprint("full", &SweeperSettings::default()),
            now_unix_secs: 1000,
        };
        let (job, _) = jobs.create_or_existing(make_params()).expect("create job");
        jobs.inject_finish_failures(100);

        record_spawn_failure(&jobs, &job.job_id, 1001);

        assert_eq!(jobs.pending_terminal_count(), 1, "outcome retained");
        let overlaid = jobs.get(&job.job_id, None).expect("overlaid job");
        assert_eq!(overlaid.status, crate::jobs::JobStatus::Failed);
        assert_eq!(
            overlaid.failure_reason.as_deref(),
            Some("worker_unavailable")
        );

        let (second, deduped) = jobs
            .create_or_existing(make_params())
            .expect("equivalent start");
        assert!(!deduped, "dead handle must not be resurrected");
        assert_ne!(second.job_id, job.job_id);

        jobs.inject_finish_failures(0);
        assert_eq!(jobs.flush_pending_terminals(), 1);
        let persisted = jobs.get(&job.job_id, None).expect("persisted job");
        assert_eq!(persisted.status, crate::jobs::JobStatus::Failed);
    }

    /// Arrange for the anchor-injection test: a capturing runner, the
    /// fake anchor provider, and the marker settings provider.
    fn anchor_service_with_captured_settings(
        seen: Arc<Mutex<Vec<SweeperSettings>>>,
        fake_anchor: String,
    ) -> DaemonService<crate::clock::FixedClock> {
        let runner_seen = Arc::clone(&seen);
        let runner: ScanRunner = Arc::new(move |settings, _cancel, _progress| {
            runner_seen
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(settings.clone());
            Ok(ScanReport {
                started_unix_secs: 1_800_000_000,
                min_age_hours: 24,
                targets: Vec::new(),
            })
        });
        let anchor_provider: SystemAnchorProvider = Arc::new(move || Some(fake_anchor.clone()));
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(1000),
            JobComponents {
                jobs: Arc::new(JobStore::new_in_memory()),
                runner,
                settings_provider: Arc::new(|| {
                    clean_sanitized(SweeperSettings {
                        enable_tier1: false,
                        enable_tier2: false,
                        enable_tier3: false,
                        custom_paths: vec!["configured-marker".to_string()],
                        ..Default::default()
                    })
                }),
                spawner: production_thread_spawner(),
                system_anchor_provider: anchor_provider,
            },
        )
    }

    /// Principal authorized for both profiles in the anchor test.
    fn anchor_test_principal() -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: vec!["scan:full".to_string(), "scan:developer-caches".to_string()],
        }
    }

    /// Poll until the runner has captured `count` settings snapshots.
    fn wait_for_captured_settings(seen: &Arc<Mutex<Vec<SweeperSettings>>>, count: usize) {
        let until = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if seen.lock().unwrap_or_else(|e| e.into_inner()).len() >= count {
                break;
            }
            assert!(Instant::now() < until, "runner never captured settings");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Full jobs carry the resolver-provided system-drive anchor into the
    /// settings the runner receives (configured Custom Paths kept);
    /// developer-caches never does. The anchor provider is the injectable
    /// seam — tests fake it with sandbox-shaped values.
    #[test]
    fn full_start_injects_system_anchor_developer_caches_does_not() {
        let seen: Arc<Mutex<Vec<SweeperSettings>>> = Arc::new(Mutex::new(Vec::new()));
        let service = anchor_service_with_captured_settings(
            Arc::clone(&seen),
            "anchor-from-resolver".to_string(),
        );
        let principal = anchor_test_principal();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);

        service
            .start_profile_scan(&principal, "full", deadline)
            .expect("start full");
        wait_for_captured_settings(&seen, 1);
        let captured = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            captured[0].system_drive_anchor_path,
            Some("anchor-from-resolver".to_string()),
            "Full must inject the system-drive anchor"
        );
        assert_eq!(
            captured[0].custom_paths,
            vec!["configured-marker".to_string()],
            "configured locations kept in the same run"
        );
        assert!(captured[0].enable_tier1 && captured[0].enable_tier3);

        service
            .start_profile_scan(&principal, "developer-caches", deadline)
            .expect("start developer-caches");
        wait_for_captured_settings(&seen, 2);
        let captured = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(
            captured[1].system_drive_anchor_path, None,
            "developer-caches unchanged: no anchor"
        );
        assert!(!captured[1].enable_tier1 && captured[1].enable_tier2);
    }

    fn spawn_failure_service(jobs: &Arc<JobStore>) -> DaemonService<crate::clock::FixedClock> {
        let failing_spawner: ThreadSpawner =
            Arc::new(|_job| Err(std::io::Error::other("test spawn failure")));
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(1000),
            JobComponents {
                jobs: Arc::clone(jobs),
                runner: production_scan_runner(),
                settings_provider: Arc::new(|| clean_sanitized(SweeperSettings::default())),
                spawner: failing_spawner,
                system_anchor_provider: Arc::new(|| None),
            },
        )
    }

    fn spawn_failure_principal() -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: vec!["scan:full".to_string(), "status".to_string()],
        }
    }

    fn assert_cancel_registry_has_no_entry(
        service: &DaemonService<crate::clock::FixedClock>,
        job_id: &str,
    ) {
        assert!(
            !service
                .cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(job_id),
            "cancel registry entry must be cleaned on spawn failure"
        );
    }

    /// Start against the failing spawner; returns the first job handle.
    fn start_with_failing_spawner(
        service: &DaemonService<crate::clock::FixedClock>,
        principal: &AuthenticatedPrincipal,
        deadline: Instant,
    ) -> String {
        let started = service
            .start_profile_scan(principal, "full", deadline)
            .expect("start returns a handle even when spawning fails");
        assert!(!started.deduped);
        let first_id = started.job.job_id.clone();
        assert_cancel_registry_has_no_entry(service, &first_id);
        first_id
    }

    /// Shared arrange context for the spawn-failure assertions below.
    #[derive(Clone, Copy)]
    struct SpawnFailureContext<'a> {
        service: &'a DaemonService<crate::clock::FixedClock>,
        principal: &'a AuthenticatedPrincipal,
        first_id: &'a str,
        deadline: Instant,
        jobs: &'a JobStore,
    }

    /// Polling reaches the retained Failed terminal (never stuck Queued).
    fn assert_spawn_failure_retained_failed(ctx: &SpawnFailureContext<'_>) {
        let polled = ctx
            .service
            .get_scan_job(ctx.principal, ctx.first_id, ctx.deadline)
            .expect("poll spawned-failed job");
        assert_eq!(polled["status"], "failed", "job must not stick Queued");
        assert_eq!(polled["failure_reason"], "worker_unavailable");
        assert_eq!(ctx.jobs.pending_terminal_count(), 1, "outcome retained");
    }

    /// Equivalent start must not resurrect the dead handle.
    fn assert_equivalent_start_does_not_resurrect(
        service: &DaemonService<crate::clock::FixedClock>,
        principal: &AuthenticatedPrincipal,
        first_id: &str,
        deadline: Instant,
    ) {
        let second = service
            .start_profile_scan(principal, "full", deadline)
            .expect("equivalent start");
        assert!(!second.deduped, "dead handle must not be resurrected");
        assert_ne!(second.job.job_id, first_id);
    }

    /// Store recovers: a NORMAL status op flushes (no manual flush) and
    /// the persisted record + cancel registry are exactly as expected.
    fn assert_recovery_flushes_failed_terminal(ctx: &SpawnFailureContext<'_>) {
        let SpawnFailureContext {
            service,
            principal,
            first_id,
            deadline,
            jobs,
        } = *ctx;
        jobs.inject_finish_failures(0);
        let recovered = service
            .get_scan_job(principal, first_id, deadline)
            .expect("poll after recovery");
        assert_eq!(recovered["status"], "failed");
        assert_eq!(
            jobs.pending_terminal_count(),
            0,
            "status op must have flushed retained terminals"
        );
        let persisted = jobs.get(first_id, None).expect("persisted job");
        assert_eq!(persisted.status, crate::jobs::JobStatus::Failed);
        assert_eq!(
            persisted.failure_reason.as_deref(),
            Some("worker_unavailable")
        );
        assert!(
            service
                .cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "no cancel registry entries may leak from failed spawns"
        );
    }

    /// The REAL `spawned.is_err()` arm (not just the helper): with a
    /// failing spawner seam and a failing store, `start_profile_scan`
    /// records the terminal Failed outcome (retained, never stuck
    /// Queued), cleans the cancel registry, and does not resurrect the
    /// dead handle on an equivalent start; once the store recovers, the
    /// next normal status op flushes the retained outcome to disk.
    #[test]
    fn spawn_failure_arm_records_terminal_and_cleans_cancel_registry() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = spawn_failure_service(&jobs);
        let principal = spawn_failure_principal();
        jobs.inject_finish_failures(100);
        // The request thread must return the persisted handle within the
        // caller deadline budget: with a failing store, durable terminal
        // retry (backoff sleeps alone exceed this budget) stays off the
        // request path and the Failed outcome is retained in memory.
        let start_deadline = Instant::now() + std::time::Duration::from_millis(500);
        let started_at = Instant::now();
        let first_id = start_with_failing_spawner(&service, &principal, start_deadline);
        let elapsed = started_at.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "spawn-failure start must return within the caller deadline budget, took {elapsed:?}"
        );
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let ctx = SpawnFailureContext {
            service: &service,
            principal: &principal,
            first_id: &first_id,
            deadline,
            jobs: &jobs,
        };
        assert_spawn_failure_retained_failed(&ctx);
        assert_equivalent_start_does_not_resurrect(&service, &principal, &first_id, deadline);
        assert_recovery_flushes_failed_terminal(&ctx);
    }

    /// Service whose runner panics on its first call and succeeds after.
    fn panicking_runner_service() -> DaemonService<crate::clock::FixedClock> {
        use std::sync::atomic::AtomicUsize;

        let runner_calls = Arc::new(AtomicUsize::new(0));
        let runner: ScanRunner = Arc::new({
            let runner_calls = Arc::clone(&runner_calls);
            move |_settings, _cancel, _progress| {
                if runner_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("test runner panic");
                }
                Ok(ScanReport {
                    started_unix_secs: 1_800_000_000,
                    min_age_hours: 24,
                    targets: Vec::new(),
                })
            }
        });
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(1000),
            JobComponents {
                jobs: Arc::new(JobStore::new_in_memory()),
                runner,
                settings_provider: Arc::new(|| clean_sanitized(SweeperSettings::default())),
                spawner: production_thread_spawner(),
                system_anchor_provider: Arc::new(|| None),
            },
        )
    }

    /// Shared arrange context for the panicking-runner assertions below.
    struct PanickingRunnerContext<'a> {
        service: &'a DaemonService<crate::clock::FixedClock>,
        principal: &'a AuthenticatedPrincipal,
        first_id: &'a str,
        deadline: Instant,
    }

    /// Poll one job until it reaches `expected` status (5 s budget; a
    /// stranded job would time out).
    fn poll_until_status(ctx: &PanickingRunnerContext<'_>, job_id: &str, expected: &str) -> Value {
        let poll_deadline = Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let polled = ctx
                .service
                .get_scan_job(ctx.principal, job_id, ctx.deadline)
                .expect("poll job");
            if polled["status"] == expected {
                return polled;
            }
            assert!(
                Instant::now() < poll_deadline,
                "job never reached {expected}: {polled}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Poll until the cancel registry releases `job_id` (2 s budget).
    fn assert_cancel_registry_cleared_after_panic(
        service: &DaemonService<crate::clock::FixedClock>,
        job_id: &str,
    ) {
        let registry_deadline = Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let still_registered = service
                .cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(job_id);
            if !still_registered {
                break;
            }
            assert!(
                Instant::now() < registry_deadline,
                "cancel registry entry leaked after runner panic"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// The panicked job reaches the terminal Failed state, a cancel
    /// after the panic is a prompt idempotent no-op, and the cancel
    /// registry entry is released (the watcher was joined on the same
    /// path that persisted the terminal outcome).
    fn assert_panicked_job_failed_terminal(ctx: &PanickingRunnerContext<'_>) {
        let polled = poll_until_status(ctx, ctx.first_id, "failed");
        assert_eq!(polled["failure_reason"], "scan_failed");
        let cancel_started = Instant::now();
        let cancelled = ctx
            .service
            .cancel_scan_job(ctx.principal, ctx.first_id, ctx.deadline)
            .expect("cancel after panic");
        assert!(
            cancel_started.elapsed() < std::time::Duration::from_secs(2),
            "cancel after panic must return promptly"
        );
        assert_eq!(cancelled["status"], "failed");
        assert_cancel_registry_cleared_after_panic(ctx.service, ctx.first_id);
    }

    /// An equivalent start must not dedupe onto the dead handle; the
    /// fresh worker (runner no longer panics) completes.
    fn assert_fresh_start_completes(ctx: &PanickingRunnerContext<'_>) {
        let second = ctx
            .service
            .start_profile_scan(ctx.principal, "full", ctx.deadline)
            .expect("equivalent start after panic");
        assert!(!second.deduped, "dead handle must not be resurrected");
        assert_ne!(second.job.job_id, ctx.first_id);
        let polled = poll_until_status(ctx, &second.job.job_id, "completed");
        assert_eq!(polled["status"], "completed");
    }

    /// A panicking runner must not strand the job: the worker converts the
    /// panic into the same terminal `Failed` path, releases the cancel
    /// registry, stops the watcher, and an equivalent start is not deduped
    /// onto the dead handle (it runs to `Completed`).
    #[test]
    fn panicking_runner_reaches_failed_terminal_and_cleans_up() {
        let service = panicking_runner_service();
        let principal = spawn_failure_principal();
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let first = service
            .start_profile_scan(&principal, "full", deadline)
            .expect("start panicking scan");
        assert!(!first.deduped);
        let first_id = first.job.job_id.clone();
        let ctx = PanickingRunnerContext {
            service: &service,
            principal: &principal,
            first_id: &first_id,
            deadline,
        };
        assert_panicked_job_failed_terminal(&ctx);
        assert_fresh_start_completes(&ctx);
    }

    /// An unscanned target (e.g. a Custom Path that vanished after settings
    /// loaded) must be distinguishable from a successfully scanned empty
    /// target in the report projection: it carries the fixed
    /// `target_not_scanned` reason code, and the scanner diagnostic (which
    /// can contain the path) never crosses into the category codes.
    #[test]
    fn unscanned_target_projects_target_not_scanned_without_path_leak() {
        let vanished = sandbox_vanished_custom_path();
        let report = ScanReport {
            started_unix_secs: 1_800_000_000,
            min_age_hours: 24,
            targets: vec![
                sweeper_core::scanner::TargetScanResult {
                    target_id: "custom-path-1".to_string(),
                    target_name: "Custom Path".to_string(),
                    tier: sweeper_core::Tier::Tier2,
                    risk: sweeper_core::Risk::Caution,
                    resolved_paths: Vec::new(),
                    scanned: false,
                    status_reason: Some(format!("custom path missing: {vanished}")),
                    total_bytes: 0,
                    eligible_bytes: 0,
                    file_count: 0,
                    eligible_count: 0,
                    skipped_count: 0,
                    skipped_reasons: std::collections::BTreeMap::new(),
                    skipped_diagnostics: vec![format!("custom path unresolved: {vanished}")],
                    items: Vec::new(),
                },
                sweeper_core::scanner::TargetScanResult {
                    target_id: "user-temp".to_string(),
                    target_name: "User Temp".to_string(),
                    tier: sweeper_core::Tier::Tier1,
                    risk: sweeper_core::Risk::Safe,
                    resolved_paths: vec!["Temp".to_string()],
                    scanned: true,
                    status_reason: None,
                    total_bytes: 0,
                    eligible_bytes: 0,
                    file_count: 0,
                    eligible_count: 0,
                    skipped_count: 0,
                    skipped_reasons: std::collections::BTreeMap::new(),
                    skipped_diagnostics: Vec::new(),
                    items: Vec::new(),
                },
            ],
        };
        let completed = completed_report(&report);
        assert_eq!(completed.categories.len(), 2);
        let unscanned = &completed.categories[0];
        assert_eq!(
            unscanned.skip_reason_codes,
            vec!["target_not_scanned".to_string()],
            "unscanned target must carry the fixed reason: {unscanned:?}"
        );
        assert!(
            !unscanned
                .skip_reason_codes
                .iter()
                .any(|code| code.contains(&vanished)),
            "scanner diagnostic path must never leak into report codes"
        );
        assert!(
            completed.categories[1].skip_reason_codes.is_empty(),
            "scanned-empty target stays distinguishable (no codes): {:?}",
            completed.categories[1]
        );
        assert!(completed.items.is_empty());
    }

    /// A vanished Custom Path fixture string, built segment-by-segment so
    /// tracked source carries no drive-letter path literal.
    fn sandbox_vanished_custom_path() -> String {
        std::path::PathBuf::from("C:")
            .join("SandboxFixture")
            .join("VanishedCustomPath")
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn summarize_outcome_falls_back_to_in_hand_progress_when_reread_fails() {
        let fallback = JobProgress {
            completed_targets: 2,
            total_targets: 3,
            scanned_items: 7,
            scanned_bytes: 70,
            current_target_name: Some("User Temp".to_string()),
        };
        let (outcome, progress) = summarize_outcome(
            &JobStore::unconfigured(),
            "missing-job",
            Err(ScanError::Cancelled),
            Some(fallback.clone()),
        );
        assert!(matches!(outcome, JobOutcome::Cancelled));
        assert_eq!(progress, fallback);
    }

    /// Progress snapshots for the final-write-failure scenario: `v1` is
    /// persisted, `v2` is the worker's latest in-hand snapshot.
    fn latest_in_hand_progress_pair() -> (JobProgress, JobProgress) {
        let v1 = JobProgress {
            completed_targets: 1,
            total_targets: 3,
            scanned_items: 7,
            scanned_bytes: 70,
            current_target_name: Some("User Temp".to_string()),
        };
        let v2 = JobProgress {
            completed_targets: 2,
            total_targets: 3,
            scanned_items: 9,
            scanned_bytes: 90,
            current_target_name: Some("Windows Temp".to_string()),
        };
        (v1, v2)
    }

    fn emit_progress_snapshot(callback: &ScanProgressCallback, progress: &JobProgress) {
        callback(sweeper_core::scanner::ScanProgress {
            completed_targets: progress.completed_targets,
            total_targets: progress.total_targets,
            current_target_id: None,
            current_target_name: progress.current_target_name.clone(),
            scanned_items: progress.scanned_items,
            scanned_bytes: progress.scanned_bytes,
        });
    }

    /// Runner emitting `v1`, then `v2` while the jobs file is corrupted
    /// (so the v2 persist write is dropped), then restoring the file
    /// before returning, so terminal summarization rereads only `v1`.
    fn runner_with_final_write_failure(
        path: std::path::PathBuf,
        v1: JobProgress,
        v2: JobProgress,
    ) -> ScanRunner {
        Arc::new(move |_settings, _cancel, progress_cb| {
            let callback = progress_cb.expect("progress callback");
            // v1 lands in the persisted record.
            emit_progress_snapshot(&callback, &v1);
            // Transient store failure: the backing file is unreadable, so
            // the v2 callback's persist write is dropped while the in-hand
            // copy advances to v2.
            let recovered = std::fs::read(&path).expect("read jobs file");
            std::fs::write(&path, "not json").expect("corrupt jobs file");
            emit_progress_snapshot(&callback, &v2);
            // Store recovers before the worker summarizes: the reread now
            // succeeds but only sees the older persisted v1.
            std::fs::write(&path, &recovered).expect("restore jobs file");
            Ok(ScanReport {
                started_unix_secs: 1_800_000_000,
                min_age_hours: 24,
                targets: Vec::new(),
            })
        })
    }

    /// Create the job in the file-backed store the runner corrupts, then
    /// drive the worker synchronously; returns the job id and the latest
    /// in-hand progress (`v2`).
    fn drive_latest_in_hand_scenario(
        jobs: &Arc<JobStore>,
        path: &std::path::Path,
    ) -> (String, JobProgress) {
        let profile = profile_by_name("full").expect("full profile");
        let (job, deduped) = jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile,
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        let (v1, v2) = latest_in_hand_progress_pair();
        let runner = runner_with_final_write_failure(path.to_path_buf(), v1, v2.clone());
        let settings = SweeperSettings::default();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let now_fn: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1000);
        run_scan_worker(ScanWorker {
            job_id: &job.job_id,
            jobs: Arc::clone(jobs),
            runner: &runner,
            settings: &settings,
            cancel: Arc::clone(&cancel_flag),
            now: Arc::clone(&now_fn),
        });
        (job.job_id, v2)
    }

    fn assert_terminal_progress_is_latest(jobs: &JobStore, job_id: &str, latest: &JobProgress) {
        let finished = jobs.get(job_id, None).expect("finished job");
        assert_eq!(finished.status, crate::jobs::JobStatus::Completed);
        assert_eq!(
            &finished.progress, latest,
            "terminal progress must be the latest in-hand snapshot, not persisted v1"
        );
    }

    /// When the FINAL progress
    /// callback's persist write fails transiently but the store has
    /// recovered by terminal summarization, the terminal record must
    /// carry the worker's latest in-hand progress (v2), not the older
    /// persisted snapshot (v1) the successful reread returns.
    #[test]
    fn terminal_progress_prefers_latest_in_hand_when_final_write_failed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-jobs.json");
        let jobs = Arc::new(JobStore::with_path(path.clone()));
        let (job_id, latest) = drive_latest_in_hand_scenario(&jobs, &path);
        assert_terminal_progress_is_latest(&jobs, &job_id, &latest);
    }

    /// Persisted (GUI) cancellation must reach a worker whose runner is
    /// blocked in a long stretch that emits no progress callbacks (the
    /// stale-project discovery shape) — promptly, without waiting for the
    /// next progress event.
    #[test]
    fn persisted_cancel_reaches_worker_without_progress_events() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let profile = profile_by_name("full").expect("full profile");
        let (job, deduped) = jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile,
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        jobs.mark_running(&job.job_id, 1000).expect("mark running");

        let entered = Arc::new(AtomicBool::new(false));
        let runner: ScanRunner = Arc::new({
            let entered = Arc::clone(&entered);
            move |_settings, cancel, _progress| {
                entered.store(true, Ordering::Relaxed);
                // Blocked discovery: never invoke the progress callback;
                // only the scanner cancellation flag ends this loop.
                let deadline = Instant::now() + std::time::Duration::from_secs(3);
                while Instant::now() < deadline {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(ScanError::Cancelled);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(ScanError::Targets("never saw cancellation".to_string()))
            }
        });
        let settings = SweeperSettings::default();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let now_fn: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1000);

        let started = Instant::now();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                run_scan_worker(ScanWorker {
                    job_id: &job.job_id,
                    jobs: Arc::clone(&jobs),
                    runner: &runner,
                    settings: &settings,
                    cancel: Arc::clone(&cancel_flag),
                    now: Arc::clone(&now_fn),
                });
            });
            // Wait until the runner is actually blocked, then persist a
            // cancellation exactly like the GUI cancel path does.
            let entered_deadline = Instant::now() + std::time::Duration::from_secs(2);
            while !entered.load(Ordering::Relaxed) {
                assert!(Instant::now() < entered_deadline, "runner never entered");
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            jobs.request_cancel(&job.job_id, Some("pairing-1"), 1001)
                .expect("persist cancel request");
            worker.join().expect("worker thread");
        });
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(2500),
            "cancellation must stop the blocked worker promptly, took {elapsed:?}"
        );
        let finished = jobs.get(&job.job_id, None).expect("finished job");
        assert_eq!(
            finished.status,
            crate::jobs::JobStatus::Cancelled,
            "job must land Cancelled"
        );
    }

    // ---- #194 decisions/trust/execution service tests ----

    fn decision_service(jobs: &Arc<JobStore>) -> DaemonService<crate::clock::FixedClock> {
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(2000),
            JobComponents {
                jobs: Arc::clone(jobs),
                runner: production_scan_runner(),
                settings_provider: Arc::new(|| clean_sanitized(SweeperSettings::default())),
                spawner: production_thread_spawner(),
                system_anchor_provider: Arc::new(|| None),
            },
        )
    }

    fn decision_principal(scopes: &[&str]) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
        }
    }

    fn completed_plan_job(jobs: &JobStore) -> String {
        let (job, _) = jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        jobs.mark_running(&job.job_id, 1000).expect("running");
        jobs.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items: vec![StoredReportItem {
                    item_id: "item-1".to_string(),
                    category: "user-temp".to_string(),
                    label: "Temp".to_string(),
                    risk: sweeper_core::Risk::Safe,
                    size_bytes: 10,
                    reason_codes: vec!["eligible".to_string()],
                    eligible: true,
                    local_path: "fixture.tmp".to_string(),
                    target_root: "root".to_string(),
                    mtime_unix_secs: None,
                    file_identity: None,
                }],
            },
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        })
        .expect("finish");
        job.job_id
    }

    fn submit_request<'a>(
        job_id: &'a str,
        version: u64,
        key: &'a str,
        deadline: Instant,
    ) -> SubmitDecisionsRequest<'a> {
        SubmitDecisionsRequest {
            job_id,
            expected_plan_version: version,
            idempotency_key: key,
            decisions: vec![ItemDecisionInput {
                item_id: "item-1".to_string(),
                decision: crate::jobs::DecisionKind::Approve,
            }],
            lock_deadline: deadline,
        }
    }

    #[test]
    fn submit_decisions_requires_decisions_scope() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = decision_service(&jobs);
        let job_id = completed_plan_job(&jobs);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let lacking = decision_principal(&["status", "execute"]);
        let err = service
            .submit_decisions(&lacking, submit_request(&job_id, 1, "k1", deadline))
            .unwrap_err();
        assert_eq!(err, DecisionServiceError::InsufficientScope);

        let allowed = decision_principal(&["decisions"]);
        let ok = service
            .submit_decisions(&allowed, submit_request(&job_id, 1, "k1", deadline))
            .expect("submit with scope");
        assert_eq!(ok["plan_version"], 2);
        assert_eq!(ok["replayed"], false);
    }

    #[test]
    fn execute_plan_requires_execute_scope_and_stale_plan_is_actionable() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = decision_service(&jobs);
        let job_id = completed_plan_job(&jobs);
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let submitter = decision_principal(&["decisions"]);
        service
            .submit_decisions(&submitter, submit_request(&job_id, 1, "k1", deadline))
            .expect("submit");

        let lacking = decision_principal(&["decisions"]);
        let err = service
            .execute_plan(&lacking, execute_request(&job_id, 2, "exec-1", deadline))
            .unwrap_err();
        assert_eq!(err, DecisionServiceError::InsufficientScope);

        let executor = decision_principal(&["execute"]);
        let stale = service
            .execute_plan(&executor, execute_request(&job_id, 1, "exec-1", deadline))
            .unwrap_err();
        assert_eq!(
            stale,
            DecisionServiceError::Job(JobError::StalePlan { current_version: 2 })
        );
    }

    fn execute_request<'a>(
        job_id: &'a str,
        version: u64,
        key: &'a str,
        deadline: Instant,
    ) -> ExecutePlanRequest<'a> {
        ExecutePlanRequest {
            job_id,
            expected_plan_version: version,
            idempotency_key: key,
            lock_deadline: deadline,
        }
    }

    /// On-disk Tier3/Caution job with a trust rule, for the raw-settings
    /// gate test: the tempdir, file, store, and job handle stay together.
    struct TierGateFixture {
        _dir: tempfile::TempDir,
        file: std::path::PathBuf,
        jobs: Arc<JobStore>,
        job_id: String,
    }

    fn tier_gate_fixture() -> TierGateFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("cache-root");
        std::fs::create_dir_all(&root).expect("root");
        let file = root.join("junk.tmp");
        std::fs::write(&file, b"junk").expect("write");
        let identity = sweeper_core::remover::capture_file_identity(&file).map(|identity| {
            crate::jobs::StoredFileIdentity {
                volume_serial: identity.volume_serial,
                file_index: identity.file_index,
            }
        });
        let jobs = Arc::new(JobStore::new_in_memory());
        let (job, _) = jobs
            .create_or_existing(CreateJobParams {
                pairing_id: "pairing-1".to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        jobs.mark_running(&job.job_id, 1000).expect("running");
        jobs.finish(FinishJobParams {
            job_id: &job.job_id,
            outcome: JobOutcome::Completed {
                categories: Vec::new(),
                items: vec![StoredReportItem {
                    item_id: "item-1".to_string(),
                    category: "windows-temp".to_string(),
                    label: "Windows Temp".to_string(),
                    risk: sweeper_core::Risk::Caution,
                    size_bytes: 10,
                    reason_codes: vec!["eligible".to_string()],
                    eligible: true,
                    local_path: file.to_string_lossy().into_owned(),
                    target_root: root.to_string_lossy().into_owned(),
                    mtime_unix_secs: None,
                    file_identity: identity,
                }],
            },
            progress: JobProgress::default(),
            now_unix_secs: 1001,
        })
        .expect("finish");
        jobs.replace_trust_rules(
            vec![crate::jobs::TrustRule {
                pairing_id: "pairing-1".to_string(),
                category: "windows-temp".to_string(),
                risk: "Caution".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            1500,
        )
        .expect("rules");
        TierGateFixture {
            _dir: dir,
            file,
            jobs,
            job_id: job.job_id,
        }
    }

    /// A clean runner that reports every item deleted and counts them.
    fn tier_gate_clean_runner(calls: Arc<std::sync::atomic::AtomicUsize>) -> CleanRunner {
        Arc::new(move |items, _opts| {
            calls.fetch_add(items.len(), std::sync::atomic::Ordering::SeqCst);
            Ok(sweeper_core::remover::CleanReport {
                items: items
                    .into_iter()
                    .map(|item| sweeper_core::remover::ItemCleanResult {
                        id: item.id().to_string(),
                        path: item.path().to_string(),
                        status: "deleted".to_string(),
                        reason: String::new(),
                        bytes_deleted: item.size_bytes(),
                    })
                    .collect(),
                bytes_freed: 0,
                skipped_count: 0,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        })
    }

    /// The service under test with RAW settings (Tier3 forced on/off).
    fn tier_gate_service(
        tier3: bool,
        jobs: Arc<JobStore>,
        runner: CleanRunner,
    ) -> DaemonService<crate::clock::FixedClock> {
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(2000),
            JobComponents {
                jobs,
                runner: production_scan_runner(),
                settings_provider: Arc::new(move || {
                    clean_sanitized(SweeperSettings {
                        enable_tier3: tier3,
                        ..Default::default()
                    })
                }),
                spawner: production_thread_spawner(),
                system_anchor_provider: Arc::new(|| None),
            },
        )
        .with_clean_runner(runner)
    }

    /// Tier3-off execution left the file and the runner untouched.
    fn assert_tier_off_left_file_intact(
        calls: &std::sync::atomic::AtomicUsize,
        file: &std::path::Path,
    ) {
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            file.exists(),
            "file intact when Tier3 disabled at execution"
        );
    }

    #[test]
    fn decisions_then_execute_end_to_end_raw_settings_gate_tier() {
        // End-to-end at the service level (the dispatch the MCP tools call):
        // submit decisions, then execute. The job is a `full` plan whose
        // item is Tier3/Caution; the RAW settings have Tier3 disabled, so
        // execution must skip target_disabled even though the scan-time
        // profile forcing would enable every tier.
        let fixture = tier_gate_fixture();
        let jobs = &fixture.jobs;
        let job_id = &fixture.job_id;

        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let clean_runner = tier_gate_clean_runner(Arc::clone(&calls));
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let service = tier_gate_service(false, Arc::clone(jobs), Arc::clone(&clean_runner));
        let submitter = decision_principal(&["decisions"]);
        let submitted = service
            .submit_decisions(&submitter, submit_request(job_id, 1, "weeks-1", deadline))
            .expect("submit decisions");
        assert_eq!(submitted["plan_version"], 2);
        let executor = decision_principal(&["execute"]);
        let executed = service
            .execute_plan(
                &executor,
                execute_request(job_id, 2, "exec-tier-off", deadline),
            )
            .expect("execute tier off");
        assert_eq!(executed["results"][0]["status"], "skipped");
        assert_eq!(executed["results"][0]["reason"], "target_disabled");
        assert_tier_off_left_file_intact(&calls, &fixture.file);

        // Replay of the completed execution ignores the presented version.
        let replayed = service
            .execute_plan(
                &executor,
                execute_request(job_id, 999, "exec-tier-off", deadline),
            )
            .expect("replay");
        assert_eq!(replayed["replayed"], true);
        assert_eq!(replayed["plan_version"], 2);

        // With Tier3 enabled in the RAW settings the same plan proceeds.
        let service_on = tier_gate_service(true, Arc::clone(jobs), Arc::clone(&clean_runner));
        let current = jobs.plan_version(job_id).expect("version");
        let executed_on = service_on
            .execute_plan(
                &executor,
                execute_request(job_id, current, "exec-tier-on", deadline),
            )
            .expect("execute tier on");
        assert_eq!(executed_on["results"][0]["status"], "deleted");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn effective_permissions_are_read_only_and_principal_scoped() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = decision_service(&jobs);
        jobs.replace_trust_rules(
            vec![
                crate::jobs::TrustRule {
                    pairing_id: "pairing-1".to_string(),
                    category: "user-temp".to_string(),
                    risk: "Safe".to_string(),
                    scope: "full".to_string(),
                    agent_approval_sufficient: true,
                },
                crate::jobs::TrustRule {
                    pairing_id: "pairing-2".to_string(),
                    category: "user-temp".to_string(),
                    risk: "Safe".to_string(),
                    scope: "full".to_string(),
                    agent_approval_sufficient: true,
                },
            ],
            1500,
        )
        .expect("rules");
        let principal = decision_principal(&["status"]);
        let payload = service
            .effective_permissions(&principal)
            .expect("permissions");
        assert_eq!(payload["trust_rules"].as_array().expect("rules").len(), 1);
        assert_eq!(payload["trust_rules"][0]["category"], "user-temp");
    }
}
