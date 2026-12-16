//! Application service over the shared [`PairingStore`]: pairing-code
//! redemption, bearer authentication, the status payload, and the
//! durable profile-scan job operations (`sweeper_start_profile_scan`,
//! `sweeper_get_scan_job`, `sweeper_get_scan_report`,
//! `sweeper_cancel_scan_job`) over the shared [`JobStore`]. Transport
//! independent; the HTTP layer in [`super::http`] is a thin loopback
//! front end over this seam.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Value};
use sweeper_core::scanner::{ScanError, ScanProgressCallback, ScanReport, ScanRunControl};
use sweeper_core::settings::SweeperSettings;

use crate::clock::Clock;
use crate::jobs::{
    config_fingerprint, decision_submission_json, effective_settings_with_system_anchor,
    execute_plan, job_json, minimized_item_json, plan_execution_json, production_clean_runner,
    profile_by_name, scope_covers_profile, trust_rule_json, CancelJobRequest, CleanRunner,
    ConflictsLookupQuery, CreateJobParams, ExecutePlanParams, ItemConflict, ItemDecisionInput,
    JobError, JobStore, LeaseInfo, LeaseLookupQuery, PlanExecution, PrincipalScope,
    ReportPageQuery, SetPrincipalScopeParams,
};
use crate::pairing::{normalize_grant_labels, AuthenticatedPrincipal, PairingError, PairingStore};

use super::settings_provider::clean_sanitized;
use super::worker::{record_spawn_failure, run_scan_worker, CancelRegistryGuard, ScanWorker};
use super::SUPPORTED_PROTOCOL_VERSION;

pub use super::settings_provider::{
    configured_settings_provider, production_system_anchor_provider, settings_provider_for_path,
    SettingsProvider, SystemAnchorProvider,
};
#[cfg(test)]
use super::target_roots::{completed_report, TargetRootIndex};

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
    pub(crate) store: Arc<PairingStore>,
    pub(crate) clock: C,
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
        self.call_status_for_protocol(principal, SUPPORTED_PROTOCOL_VERSION)
    }

    /// [`DaemonService::call_status`] reporting the negotiated MCP
    /// protocol revision for this request (#200).
    pub fn call_status_for_protocol(
        &self,
        principal: &AuthenticatedPrincipal,
        protocol_version: &str,
    ) -> Value {
        json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "granted_roots": principal.granted_roots,
            "granted_projects": principal.granted_projects,
            "protocol_version": protocol_version,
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
        // #195: a label-restricted principal may only start profiles its
        // granted roots cover; register the granted scope with the job
        // store so every later handle surface enforces it.
        if !scope_covers_profile(&principal_scope_of(principal), &profile) {
            return Err(JobStartError::InsufficientScope);
        }
        // #195 round 2: fail closed — a scope that cannot be mirrored
        // (or a stale grant revision) must not start under the old one.
        self.register_principal_scope(principal, lock_deadline)
            .map_err(|error| match error {
                JobError::NotFound => JobStartError::InsufficientScope,
                _ => JobStartError::Internal,
            })?;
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
            .map_err(|error| match error {
                // Round 3: the store re-checks current profile coverage
                // inside the create transaction; a grant change since
                // registration denies the start as insufficient scope.
                JobError::NotFound => JobStartError::InsufficientScope,
                _ => JobStartError::Internal,
            })?;
        if !deduped {
            self.spawn_worker(job.job_id.clone(), profile.name, settings);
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
        self.register_principal_scope(principal, lock_deadline)?;
        let job = self.jobs.get_with_deadline(
            job_id,
            Some(&principal.pairing_id),
            Some(lock_deadline),
        )?;
        let mut value = job_json(&job, false);
        // #195 round 3: plan version and conflicts come from ONE locked
        // snapshot, so they can never straddle a concurrent submission.
        // Round 2: every store call carries the original deadline.
        let (plan_version, conflicts) =
            self.jobs
                .job_conflicts_and_version_with_deadline(ConflictsLookupQuery {
                    job_id: &job.job_id,
                    pairing_id: Some(&principal.pairing_id),
                    lock_deadline: Some(lock_deadline),
                })?;
        value["plan_version"] = json!(plan_version);
        // #195: conflicts and live leases are visible on the job payload.
        value["conflicts"] = conflicts_json(conflicts);
        value["leases"] = leases_json(self.jobs.job_leases_with_deadline(LeaseLookupQuery {
            job_id: &job.job_id,
            pairing_id: Some(&principal.pairing_id),
            now: self.clock.now_unix_secs(),
            lock_deadline: Some(lock_deadline),
        })?);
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
        self.register_principal_scope(principal, lock_deadline)?;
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
        // #195 round 3: plan version + conflicts from one locked
        // snapshot (never a new conflict beside a stale version).
        let (plan_version, conflicts) =
            self.jobs
                .job_conflicts_and_version_with_deadline(ConflictsLookupQuery {
                    job_id: &page.job.job_id,
                    pairing_id: Some(&principal.pairing_id),
                    lock_deadline: Some(lock_deadline),
                })?;
        Ok(json!({
            "job_id": page.job.job_id,
            "status": page.job.status.label(),
            "plan_version": plan_version,
            "items": items,
            "next_cursor": next_cursor,
            "total_item_count": page.total_item_count.to_string(),
            // #195: decision conflicts + live overlapping leases.
            // Round 2: every store call carries the original deadline.
            "conflicts": conflicts_json(conflicts),
            "leases": leases_json(self.jobs.job_leases_with_deadline(LeaseLookupQuery {
                job_id: &page.job.job_id,
                pairing_id: Some(&principal.pairing_id),
                now: self.clock.now_unix_secs(),
                lock_deadline: Some(lock_deadline),
            })?),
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
        self.register_principal_scope(principal, lock_deadline)?;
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

    /// The caller's effective permissions (#194, #199): scopes, grant
    /// revision, agent-active roots, schedule consent, and the trust
    /// rules applying to this principal. Read-only — there is
    /// intentionally no MCP write operation for the user-only trust
    /// policy (`trust_policy_writable` is always false here).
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
        let snapshot = self.agent_settings_snapshot_or_default(principal)?;
        Ok(json!({
            "principal_name": principal.principal_name,
            "pairing_id": principal.pairing_id,
            "scopes": principal.scopes,
            "grants_revision": principal.grants_revision,
            "granted_roots": principal.granted_roots,
            "granted_projects": principal.granted_projects,
            "agent_scan_roots": snapshot.scan_roots,
            "agent_worktree_roots": snapshot.worktree_roots,
            "agent_roots_revision": snapshot.roots_revision,
            "schedule": super::schedule_ops::stored_schedule_payload(&snapshot.schedule),
            "trust_policy_writable": false,
            "trust_rules": mine,
        }))
    }

    /// The stored agent-settings snapshot for `principal`, defaulting
    /// (empty envelope/roots, explicit declined schedule) when the
    /// pairing has no stored record yet; genuine store failures fail
    /// closed instead of reporting invented defaults.
    fn agent_settings_snapshot_or_default(
        &self,
        principal: &AuthenticatedPrincipal,
    ) -> Result<crate::pairing::AgentSettingsSnapshot, JobError> {
        match self
            .store
            .agent_settings_snapshot(&principal.pairing_id, None)
        {
            Ok(snapshot) => Ok(snapshot),
            Err(PairingError::NotFound) => Ok(crate::pairing::AgentSettingsSnapshot {
                consented_scan_roots: Vec::new(),
                consented_worktree_roots: Vec::new(),
                scan_roots: Vec::new(),
                worktree_roots: Vec::new(),
                roots_revision: 0,
                schedule: crate::agent_schedule::StoredAgentSchedule::default(),
            }),
            Err(_) => Err(JobError::PersistFailed),
        }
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
        self.register_principal_scope(principal, request.lock_deadline)?;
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
        self.register_principal_scope(principal, request.lock_deadline)?;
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

    /// Mirror the authenticated principal's granted scope (#195) into the
    /// job store when it changed, so store-level visibility, item
    /// filtering, and decide checks enforce the CURRENT grants.
    ///
    /// Fail-closed (#195 round 2): both the read and the write carry the
    /// request's original absolute deadline (never a fresh lock budget),
    /// and ANY failure — read, write, or a stale grant revision rejected
    /// by the mirror — propagates to the caller, which must not proceed
    /// under the previously mirrored (possibly wider) scope. The job
    /// store additionally rejects an older revision inside its locked
    /// write, closing the read-then-write race between two requests.
    fn register_principal_scope(
        &self,
        principal: &AuthenticatedPrincipal,
        lock_deadline: Instant,
    ) -> Result<(), JobError> {
        let scope = principal_scope_of(principal);
        let current = self
            .jobs
            .principal_scope_with_deadline(&principal.pairing_id, Some(lock_deadline))?;
        if current.as_ref() != Some(&scope) {
            self.jobs
                .set_principal_scope_with_deadline(SetPrincipalScopeParams {
                    scope,
                    now: self.clock.now_unix_secs(),
                    lock_deadline: Some(lock_deadline),
                })?;
        }
        Ok(())
    }

    fn signal_cancel(&self, job_id: &str) {
        let cancels = self.cancels.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(flag) = cancels.get(job_id) {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn spawn_worker(&self, job_id: String, profile_name: &str, settings: SweeperSettings) {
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
        let worker_profile = profile_name.to_string();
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
                profile_name: &worker_profile,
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

/// The job-store scope view of one authenticated principal (#195).
fn principal_scope_of(principal: &AuthenticatedPrincipal) -> PrincipalScope {
    PrincipalScope {
        pairing_id: principal.pairing_id.clone(),
        granted_roots: normalize_grant_labels(&principal.granted_roots),
        granted_projects: normalize_grant_labels(&principal.granted_projects),
        revision: principal.grants_revision,
    }
}

/// Decision-conflict projection (#195): item, precedence winner, kinds,
/// deciding pairings — never paths.
fn conflicts_json(conflicts: Vec<ItemConflict>) -> Value {
    Value::Array(
        conflicts
            .iter()
            .map(|conflict| {
                json!({
                    "item_id": conflict.item_id,
                    "effective": conflict.effective,
                    "kinds": conflict.kinds,
                    "pairings": conflict.pairings,
                })
            })
            .collect(),
    )
}

/// Live-lease projection (#195): overlap scope, holding job/pairing, expiry.
/// Round 2: a lease on a job the caller cannot see is redacted to an
/// anonymous overlap indicator — scope and expiry only, no durable
/// handle or owner pairing id crosses the wire.
fn leases_json(leases: Vec<LeaseInfo>) -> Value {
    Value::Array(leases.iter().map(lease_json).collect())
}

/// One lease's wire shape, redacted when its job is invisible.
fn lease_json(lease: &LeaseInfo) -> Value {
    if lease.visible {
        json!({
            "scope": lease.scope.label(),
            "job_id": lease.job_id,
            "owner_pairing_id": lease.owner_pairing_id,
            "expires_at_unix_secs": lease.expires_at_unix_secs.to_string(),
        })
    } else {
        json!({
            "scope": lease.scope.label(),
            "job_id": Value::Null,
            "owner_pairing_id": Value::Null,
            "expires_at_unix_secs": lease.expires_at_unix_secs.to_string(),
            "overlap": true,
        })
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
    use super::super::worker::{run_scan_worker, summarize_outcome, ScanWorker};
    use super::*;
    use crate::jobs::{
        effective_settings, FinishJobParams, JobOutcome, JobProgress, StoredReportItem,
    };
    use crate::settings_store::resolve_settings_path;
    use std::sync::atomic::AtomicUsize;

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

    /// The counting no-op clean runner of the settings-failure fixture.
    fn settings_failure_clean_runner(calls: Arc<AtomicUsize>) -> crate::jobs::CleanRunner {
        Arc::new(move |_items, _opts| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(sweeper_core::remover::CleanReport {
                items: Vec::new(),
                bytes_freed: 0,
                skipped_count: 0,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        })
    }

    /// The single dummy plan item of the settings-failure fixture.
    fn settings_failure_item() -> StoredReportItem {
        StoredReportItem {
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
            worktree_repository_path: None,
            worktree_branch: None,
            worktree_head_oid: None,
        }
    }

    /// Create, complete, trust-rule, and decide the fixture plan in
    /// `jobs`; returns its job id and current plan version.
    fn settings_failure_decided_job(jobs: &JobStore) -> (String, u64) {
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
                items: vec![settings_failure_item()],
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
        (job.job_id, version)
    }

    /// Arrange one daemon service whose settings provider reads `content`
    /// (or a missing file when `None`) from a temp settings file, plus one
    /// completed/decided plan. Returns the service, the clean-runner call
    /// counter, the job id, its plan version, and the tempdir guard.
    fn settings_failure_service(
        content: Option<&str>,
    ) -> (
        DaemonService<crate::clock::FixedClock>,
        Arc<AtomicUsize>,
        String,
        u64,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("settings tempdir");
        let path = dir.path().join("settings.json");
        if let Some(text) = content {
            std::fs::write(&path, text).expect("write settings");
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let clean_runner = settings_failure_clean_runner(Arc::clone(&calls));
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
        let (job_id, version) = settings_failure_decided_job(service.job_store());
        (service, calls, job_id, version, dir)
    }

    #[test]
    fn execute_refuses_when_settings_cannot_be_read_faithfully() {
        let principal = AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: vec!["execute".to_string()],
            granted_roots: Vec::new(),
            granted_projects: Vec::new(),
            grants_revision: 0,
        };
        // Warning-invalid (bad field type fell back to a default):
        // refuses before the runner. (A CONFIRMED-ABSENT file is the
        // round-10 #6 first-run case and executes on defaults below.)
        for content in [Some("{\"min_age_hours\": \"oops\"}"), Some("{not json")] {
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
        // First run (round-10 #6): a confirmed-absent settings file
        // loads clean defaults and execution proceeds on them (the
        // dummy item skips fail-closed on its empty root, but no
        // refusal occurs).
        let (service, _calls, job_id, version, _dir) = settings_failure_service(None);
        service
            .execute_plan(
                &principal,
                ExecutePlanRequest {
                    job_id: &job_id,
                    expected_plan_version: version,
                    idempotency_key: "exec-missing",
                    lock_deadline: Instant::now() + std::time::Duration::from_secs(10),
                },
            )
            .expect("missing settings file executes with defaults");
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

    /// A `C:` fixture path assembled at runtime (Gate A machine-neutrality).
    fn at_root_path(rest: &str) -> String {
        format!("{}:\\{rest}", 'C')
    }

    /// One stale-project scan item at `path`.
    fn stale_scan_item(id: &str, path: String) -> sweeper_core::scanner::ScanItem {
        sweeper_core::scanner::ScanItem {
            id: id.to_string(),
            target_id: "stale".to_string(),
            path,
            file_identity: None,
            size: 1,
            mtime_unix_secs: 1000,
            age_eligible: true,
        }
    }

    /// The stale-project target of the distinct-roots test: one resolved
    /// root per item (root == item path), each duplicated, plus a child
    /// of `Root3` and one outside item.
    fn distinct_roots_target() -> sweeper_core::scanner::TargetScanResult {
        let mut resolved_paths = vec![at_root_path("Roots"), at_root_path("Roots")];
        let mut items = Vec::new();
        for i in 0..200 {
            let root = at_root_path(&format!("Roots\\Root{i}"));
            resolved_paths.push(root.clone());
            resolved_paths.push(root.clone());
            items.push(stale_scan_item(&format!("item-{i}"), root));
        }
        items.push(stale_scan_item(
            "child",
            at_root_path(r"Roots\Root3\junk.tmp"),
        ));
        items.push(stale_scan_item(
            "outside",
            format!("{}:\\Elsewhere\\junk.tmp", 'D'),
        ));
        sweeper_core::scanner::TargetScanResult {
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
        }
    }

    #[test]
    fn completed_report_indexes_distinct_roots_once_per_target() {
        // Stale-project shape: one resolved root per item (root == item
        // path), with duplicates. The index parses each DISTINCT root
        // once per target instead of re-parsing every root per item.
        // Paths assembled at runtime (Gate A machine-neutrality).
        let target = distinct_roots_target();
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
                at_root_path(&format!("Roots\\Root{i}")),
                "item {i}"
            );
        }
        assert_eq!(report.items[200].target_root, at_root_path(r"Roots\Root3"));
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

    /// One test-service component bundle: production runner/spawner and
    /// default settings unless a scenario overrides a field.
    struct TestServiceSpec {
        jobs: Arc<JobStore>,
        now: u64,
        runner: ScanRunner,
        settings_provider: SettingsProvider,
        spawner: ThreadSpawner,
        system_anchor_provider: SystemAnchorProvider,
    }

    impl TestServiceSpec {
        fn standard(jobs: Arc<JobStore>, now: u64) -> Self {
            Self {
                jobs,
                now,
                runner: production_scan_runner(),
                settings_provider: Arc::new(|| clean_sanitized(SweeperSettings::default())),
                spawner: production_thread_spawner(),
                system_anchor_provider: Arc::new(|| None),
            }
        }
    }

    /// Build a test daemon service from one bundle (fresh in-memory
    /// pairing store, fixed clock at the bundle's instant).
    fn test_service(spec: TestServiceSpec) -> DaemonService<crate::clock::FixedClock> {
        DaemonService::<crate::clock::FixedClock>::with_job_components(
            Arc::new(PairingStore::new_in_memory()),
            crate::clock::FixedClock::new(spec.now),
            JobComponents {
                jobs: spec.jobs,
                runner: spec.runner,
                settings_provider: spec.settings_provider,
                spawner: spec.spawner,
                system_anchor_provider: spec.system_anchor_provider,
            },
        )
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
        let mut spec = TestServiceSpec::standard(Arc::new(JobStore::new_in_memory()), 1000);
        spec.runner = runner;
        spec.settings_provider = Arc::new(|| {
            clean_sanitized(SweeperSettings {
                enable_tier1: false,
                enable_tier2: false,
                enable_tier3: false,
                custom_paths: vec!["configured-marker".to_string()],
                ..Default::default()
            })
        });
        spec.system_anchor_provider = anchor_provider;
        test_service(spec)
    }

    /// The shared test principal shape: one host identity whose only
    /// variation between scenarios is its scope list.
    fn test_principal(scopes: &[&str]) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            principal_name: "Host".to_string(),
            pairing_id: "pairing-1".to_string(),
            scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
            granted_roots: Vec::new(),
            granted_projects: Vec::new(),
            grants_revision: 0,
        }
    }

    /// Principal authorized for both profiles in the anchor test.
    fn anchor_test_principal() -> AuthenticatedPrincipal {
        test_principal(&["scan:full", "scan:developer-caches"])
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
        let mut spec = TestServiceSpec::standard(Arc::clone(jobs), 1000);
        spec.spawner = failing_spawner;
        test_service(spec)
    }

    fn spawn_failure_principal() -> AuthenticatedPrincipal {
        test_principal(&["scan:full", "status"])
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
            profile_name: "full",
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
                    profile_name: "full",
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
        test_service(TestServiceSpec::standard(Arc::clone(jobs), 2000))
    }

    fn decision_principal(scopes: &[&str]) -> AuthenticatedPrincipal {
        test_principal(scopes)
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
                    worktree_repository_path: None,
                    worktree_branch: None,
                    worktree_head_oid: None,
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
                    worktree_repository_path: None,
                    worktree_branch: None,
                    worktree_head_oid: None,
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
                        outcome_kind: sweeper_core::remover::ItemOutcomeKind::Deleted,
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

    fn expired_deadline() -> Instant {
        Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("instant arithmetic")
    }

    fn live_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(30)
    }

    /// Round 2 (#3): when the current grants cannot be registered
    /// (expired original deadline), the request fails closed instead
    /// of continuing under the previously mirrored scope.
    #[test]
    fn failed_scope_registration_fails_closed_before_job_access() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = decision_service(&jobs);
        let job_id = completed_plan_job(&jobs);
        let principal = decision_principal(&["status"]);
        let err = service
            .get_scan_job(&principal, &job_id, expired_deadline())
            .unwrap_err();
        assert_eq!(err, JobError::PersistFailed);
        // Control: the same request under a live deadline succeeds.
        let ok = service
            .get_scan_job(&principal, &job_id, live_deadline())
            .expect("live-deadline get");
        assert_eq!(ok["job_id"], job_id);
    }

    /// Round 2 (#2): a principal authenticated under an older grant
    /// revision is denied after a newer revision registers — it can
    /// neither restore its wider grants nor be served under them.
    #[test]
    fn stale_grant_revision_principal_is_denied() {
        let jobs = Arc::new(JobStore::new_in_memory());
        let service = decision_service(&jobs);
        let job_id = completed_plan_job(&jobs);
        let mut narrow = decision_principal(&["status"]);
        narrow.granted_roots = vec!["full".to_string()];
        narrow.grants_revision = 2;
        service
            .get_scan_job(&narrow, &job_id, live_deadline())
            .expect("narrow rev2 registers and reads");
        let mut stale = decision_principal(&["status"]);
        stale.grants_revision = 1;
        let err = service
            .get_scan_job(&stale, &job_id, live_deadline())
            .unwrap_err();
        assert_eq!(err, JobError::NotFound);
        // The newer mirror is untouched by the stale attempt.
        let mirrored = jobs
            .principal_scope("pairing-1")
            .expect("mirror")
            .expect("registered");
        assert_eq!(mirrored.revision, 2);
        assert_eq!(mirrored.granted_roots, vec!["full".to_string()]);
    }

    /// Round 2 (#4): lease serialization redacts invisible jobs to an
    /// anonymous overlap indicator; visible leases keep full details.
    #[test]
    fn leases_json_redacts_invisible_job_identifiers() {
        let invisible = leases_json(vec![LeaseInfo {
            scope: crate::jobs::LeaseScope::Item,
            job_id: "hidden-job".to_string(),
            owner_pairing_id: "pairing-hidden".to_string(),
            expires_at_unix_secs: 9999,
            visible: false,
        }]);
        let redacted = &invisible.as_array().expect("leases")[0];
        assert!(redacted["job_id"].is_null());
        assert!(redacted["owner_pairing_id"].is_null());
        assert_eq!(redacted["overlap"], true);
        assert_eq!(redacted["scope"], "item");

        let visible = leases_json(vec![LeaseInfo {
            scope: crate::jobs::LeaseScope::Plan,
            job_id: "seen-job".to_string(),
            owner_pairing_id: "pairing-seen".to_string(),
            expires_at_unix_secs: 9999,
            visible: true,
        }]);
        let shown = &visible.as_array().expect("leases")[0];
        assert_eq!(shown["job_id"], "seen-job");
        assert_eq!(shown["owner_pairing_id"], "pairing-seen");
        assert!(shown.get("overlap").is_none());
    }
}
