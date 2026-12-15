//! Durable pairing state shared by the GUI and the local daemon (#192).
//!
//! One JSON file holds principals (named pairings), their scopes, and the
//! audit trail. Only SHA-256 hashes of one-time codes and credentials are
//! ever persisted; plaintext secrets exist only in the create/redeem
//! responses that first surface them. Every operation reloads the file, so
//! when both processes resolve the same path (see `configured_path`) the
//! GUI process and the daemon process observe each other's writes — there
//! is no divergent in-memory copy to go stale (a revocation in the GUI is
//! effective on the very next daemon request).
//!
//! Concurrency: every mutation runs as one load-modify-save under an
//! exclusive interprocess file lock (`<state>.lock`, via `fs2`), so GUI and
//! daemon processes can never lose each other's update or redeem one code
//! twice. Saves are atomic: the new state is written to a temp file in the
//! same directory, flushed, and renamed over the state file. A missing file
//! is an empty store; an unreadable or unparseable file fails closed with
//! [`PairingError::PersistFailed`] and is never overwritten.

use std::collections::{HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sweeper_contract::{PairingDto, PairingStatusDto, U64String};

mod audit;
mod schedule;

pub use audit::PairingAuditEntry;
pub use schedule::{EvaluateScheduleParams, SetAgentScheduleParams};

/// One-time pairing codes live for ten minutes (mirrors the preview-token
/// lifetime convention in the implementation plan).
pub const PAIRING_CODE_TTL_SECS: u64 = 600;

/// Scopes granted to a newly created pairing: `status` (#192), the
/// profile-scan scopes (#193), the decision/execution scopes (#194),
/// the agent-settings scope (#199), and the worktrees profile scope
/// (#197). Scopes are stored server-side per pairing, so pairings
/// created before #193/#194/#197/#199 keep exactly their stored
/// scopes and stay unauthorized for the newer operations until
/// re-paired.
pub const TRACER_SCOPES: [&str; 7] = [
    "status",
    "scan:full",
    "scan:developer-caches",
    "scan:worktrees",
    "decisions",
    "execute",
    "settings",
];

/// Maximum pairing-name length in characters (after trimming).
pub const MAX_PAIRING_NAME_CHARS: usize = 128;

/// Absolute bound on acquiring the interprocess store lock before failing
/// closed with [`PairingError::PersistFailed`] when no caller deadline
/// applies (the GUI paths). Daemon connection handling passes its
/// per-connection deadline instead, and the effective bound is the earlier
/// of the two, so a late-body client cannot extend a connection past its
/// deadline by waiting on this lock, and a wedged lock holder can never
/// hang an operation indefinitely.
const FILE_LOCK_ACQUIRE_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum StoredStatus {
    PendingRedeem,
    Redeemed,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPairing {
    pairing_id: String,
    name: String,
    status: StoredStatus,
    created_at_unix_secs: u64,
    /// Present only while `PendingRedeem`; cleared on redeem/revoke/expiry use.
    code_hash: Option<String>,
    expires_at_unix_secs: u64,
    /// Present only after redemption; hash of the bearer credential.
    credential_hash: Option<String>,
    scopes: Vec<String>,
    /// Granted root labels #195 (empty = unrestricted by label, the
    /// pre-#195 legacy meaning; owner-binding always applies).
    #[serde(default)]
    granted_roots: Vec<String>,
    /// Granted project labels #195 (empty likewise).
    #[serde(default)]
    granted_projects: Vec<String>,
    /// Monotonic grant revision (#195 round 2): bumped on every
    /// `set_grants` write so an older authenticated request can never
    /// restore wider grants over a newer registered scope. Legacy
    /// records without the field read as revision 0.
    #[serde(default)]
    grants_revision: u64,
    /// User-consented scan-root envelope (#199): the local user (GUI/
    /// setup) consents these real directories; an agent may only
    /// narrow within them via the typed root update. Empty = no root
    /// authority was ever consented.
    #[serde(default)]
    consented_scan_roots: Vec<String>,
    /// User-consented worktree-root envelope (#199), same authority
    /// shape as `consented_scan_roots`.
    #[serde(default)]
    consented_worktree_roots: Vec<String>,
    /// Agent-active scan roots (#199): the agent's current selection
    /// within the consented envelope.
    #[serde(default)]
    agent_scan_roots: Vec<String>,
    /// Agent-active worktree roots (#199), same shape as
    /// `agent_scan_roots`.
    #[serde(default)]
    agent_worktree_roots: Vec<String>,
    /// Monotonic revision of the agent-active root lists (#199):
    /// bumped on every applied root update.
    #[serde(default)]
    agent_roots_revision: u64,
    /// The pairing's schedule consent and evaluation stamps (#199).
    /// Defaults to the explicit declined (none) state.
    #[serde(default)]
    schedule: crate::agent_schedule::StoredAgentSchedule,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEvent {
    ts_unix_secs: u64,
    event: String,
    pairing_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DaemonState {
    #[serde(default)]
    pairings: Vec<StoredPairing>,
    #[serde(default)]
    audit: Vec<AuditEvent>,
    /// Audit-clear generation (#201): bumped by every explicit clear
    /// and persisted with the store, so retained denials captured
    /// before a clear — in this or any other process — are dropped
    /// inside the replay transaction instead of resurrecting cleared
    /// history. Denials stamped with the current generation replay.
    #[serde(default)]
    audit_clear_generation: u64,
}

/// Result of a successful one-time-code redemption.
#[derive(Debug, Clone)]
pub struct RedeemedPairing {
    /// Authenticated principal name (the user-chosen pairing name).
    pub principal_name: String,
    /// Pairing identifier.
    pub pairing_id: String,
    /// Bearer credential handed to the host exactly once.
    pub credential: String,
    /// Effective scopes.
    pub scopes: Vec<String>,
    /// Granted root labels (#195; empty = unrestricted by label).
    pub granted_roots: Vec<String>,
    /// Granted project labels (#195; empty = unrestricted by label).
    pub granted_projects: Vec<String>,
    /// Monotonic grant revision at redemption (#195 round 2).
    pub grants_revision: u64,
}

/// Authenticated principal resolved from a bearer credential.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    /// Authenticated principal name (the user-chosen pairing name).
    pub principal_name: String,
    /// Pairing identifier.
    pub pairing_id: String,
    /// Effective scopes.
    pub scopes: Vec<String>,
    /// Granted root labels (#195; empty = unrestricted by label).
    pub granted_roots: Vec<String>,
    /// Granted project labels (#195; empty = unrestricted by label).
    pub granted_projects: Vec<String>,
    /// Monotonic grant revision carried by this authentication (#195
    /// round 2): the job-store mirror rejects older revisions.
    pub grants_revision: u64,
}

/// Parameters for replacing one pairing's granted root/project labels.
#[derive(Debug, Clone, Copy)]
pub struct SetGrantsParams<'a> {
    /// Pairing whose grants are replaced.
    pub pairing_id: &'a str,
    /// Replacement granted root labels (normalized before storing).
    pub granted_roots: &'a [String],
    /// Replacement granted project labels (normalized before storing).
    pub granted_projects: &'a [String],
    /// Audit timestamp (unix seconds).
    pub now: u64,
}

/// Which agent-managed root list an update addresses (#199).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentRootKind {
    /// Scan roots (Custom Path semantics in `sweeper-core`).
    Scan,
    /// Git worktree discovery roots (read-only search roots).
    Worktree,
}

impl AgentRootKind {
    /// Stable wire label for the kind.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Worktree => "worktree",
        }
    }

    /// The (consented, active) root lists of one pairing for this kind.
    fn lists<'a>(&self, pairing: &'a StoredPairing) -> (&'a [String], &'a [String]) {
        match self {
            Self::Scan => (&pairing.consented_scan_roots, &pairing.agent_scan_roots),
            Self::Worktree => (
                &pairing.consented_worktree_roots,
                &pairing.agent_worktree_roots,
            ),
        }
    }

    fn lists_mut<'a>(
        &self,
        pairing: &'a mut StoredPairing,
    ) -> (&'a mut Vec<String>, &'a mut Vec<String>) {
        match self {
            Self::Scan => (
                &mut pairing.consented_scan_roots,
                &mut pairing.agent_scan_roots,
            ),
            Self::Worktree => (
                &mut pairing.consented_worktree_roots,
                &mut pairing.agent_worktree_roots,
            ),
        }
    }
}

/// Effective agent-settings state for one pairing (#199): the
/// user-consented root envelope, the agent-active roots, their
/// revision, and the stored schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSettingsSnapshot {
    /// Consented scan-root envelope.
    pub consented_scan_roots: Vec<String>,
    /// Consented worktree-root envelope.
    pub consented_worktree_roots: Vec<String>,
    /// Agent-active scan roots.
    pub scan_roots: Vec<String>,
    /// Agent-active worktree roots.
    pub worktree_roots: Vec<String>,
    /// Monotonic agent-roots revision.
    pub roots_revision: u64,
    /// Stored schedule (consent + stamps).
    pub schedule: crate::agent_schedule::StoredAgentSchedule,
}

/// Parameters for replacing one pairing's consented root envelope
/// (#199). Local-user authority only (GUI/setup path): the daemon
/// agent surface never writes the envelope.
#[derive(Debug, Clone, Copy)]
pub struct SetConsentedRootsParams<'a> {
    /// Pairing whose envelope is replaced.
    pub pairing_id: &'a str,
    /// Consented scan roots (already validated as real directories).
    pub scan_roots: &'a [String],
    /// Consented worktree roots (already validated).
    pub worktree_roots: &'a [String],
    /// Audit timestamp (unix seconds).
    pub now: u64,
}

/// Parameters for one agent root update (#199): replace one kind's
/// active root list. The store re-checks envelope coverage inside the
/// locked transaction, so no caller can widen roots by bypassing the
/// service-layer validation.
#[derive(Debug, Clone, Copy)]
pub struct ApplyAgentRootsParams<'a> {
    /// Owning pairing (always the authenticated principal's own id).
    pub pairing_id: &'a str,
    /// Which root list to replace.
    pub kind: AgentRootKind,
    /// Replacement roots (canonical, service-validated).
    pub roots: &'a [String],
    /// Audit timestamp (unix seconds).
    pub now: u64,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
}

/// Parameters for recording one agent-settings denial (#199). Denial
/// events carry only the fixed category name — never paths.
#[derive(Debug, Clone, Copy)]
pub struct RecordDenialParams<'a> {
    /// Pairing the denial belongs to.
    pub pairing_id: &'a str,
    /// Fixed audit event name (e.g. `agent_roots_denied_scope`).
    pub event: &'a str,
    /// Audit timestamp (unix seconds).
    pub now: u64,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
}

/// Errors from pairing operations. Messages are human-safe categories only:
/// they never embed secrets, hashes, or filesystem paths.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    /// The one-time code is unknown, already redeemed, expired, or revoked.
    #[error("pairing code invalid")]
    CodeInvalid,
    /// The credential is unknown or its pairing was revoked.
    #[error("authentication required")]
    Unauthorized,
    /// No pairing exists with the given id.
    #[error("pairing not found")]
    NotFound,
    /// The supplied name is empty after trimming.
    #[error("pairing name is required")]
    NameRequired,
    /// The supplied name exceeds [`MAX_PAIRING_NAME_CHARS`] after trimming.
    #[error("pairing name is too long")]
    NameTooLong,
    /// An agent root update would broaden roots beyond the
    /// user-consented envelope (#199).
    #[error("root update exceeds consented roots")]
    RootBroadeningDenied,
    /// Persistence failed (sanitized; no path or OS detail).
    #[error("failed to persist pairing state")]
    PersistFailed,
    /// Secure randomness unavailable.
    #[error("secure randomness unavailable")]
    RandomUnavailable,
}

#[derive(Debug)]
enum Backend {
    File(PathBuf),
    Memory(Mutex<DaemonState>),
    /// No durable path could be derived. Every operation fails closed with
    /// [`PairingError::PersistFailed`]; there is deliberately no in-memory
    /// or current-directory fallback in production (the daemon binary
    /// exits at startup when unconfigured, while GUI pairing operations
    /// fail closed per-call rather than diverge).
    Unconfigured,
}

/// One agent-settings denial event retained after a failed audit
/// persist (#199 CodeRabbit round): the caller-visible denial never
/// changes because the audit could not persist, but the event is kept
/// for retry on the next flush instead of being dropped permanently
/// (mirrors the job-store retained-denial pattern in
/// `jobs::coordination::access`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RetainedDenial {
    /// Identity of the single denial attempt that produced this event.
    /// Two distinct attempts may share pairing, event, and timestamp;
    /// deduplication is by this id only, never by those fields, so a
    /// second identical denial is retained alongside the first.
    attempt_id: u64,
    pairing_id: String,
    event: String,
    now: u64,
    /// Audit-clear generation when this denial was retained (#201):
    /// a flush whose stamp no longer matches the persisted generation
    /// drops the event (captured before an explicit clear).
    clear_generation: ClearGenerationStamp,
}

/// Audit-clear generation stamp carried by a retained denial.
/// `Unavailable` (the bounded stamp read timed out / failed) is
/// distinct from generation zero: generation zero is a real,
/// replayable stamp from before any clear, while an unavailable
/// stamp can never prove the denial post-dates the last clear, so
/// its replay fails closed (drained without writing) instead of
/// being conflated with generation zero via `unwrap_or(0)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearGenerationStamp {
    Available(u64),
    Unavailable,
}

impl ClearGenerationStamp {
    /// Stamp a generation read result: `Some(gen)` is available,
    /// `None` (bounded read failed) is unavailable — never zero.
    fn from_read(generation: Option<u64>) -> Self {
        match generation {
            Some(generation) => Self::Available(generation),
            None => Self::Unavailable,
        }
    }

    /// Whether a replay stamped `self` may still write against the
    /// persisted `current` generation: only an available stamp that
    /// still matches. Unavailable and stale stamps drain without
    /// writing.
    fn allows_replay(self, current: u64) -> bool {
        matches!(self, Self::Available(generation) if generation == current)
    }
}

/// Bound on queued retained denials and on completed-attempt
/// tombstones (see `RetainedDenialState`): a persistently failing
/// store must not grow memory without bound under repeated denials.
const MAX_RETAINED_DENIALS: usize = 1024;

/// Queued retained denials, the attempt ids a flush currently owns,
/// a bounded FIFO of tombstones for ids a flush already persisted,
/// and whether a flush is active. All live under the one
/// `retained_denials` lock so claiming a batch (queue → in-flight),
/// completing one (in-flight → tombstone), and every retention check
/// are atomic: an attempt stays discoverable — queued, owned, or
/// completed — until its flush persists or re-queues it, so the
/// original caller's late retain-if-absent can never queue a second
/// copy, whether it arrives while the flush owns the attempt or
/// after the flush released it. `flush_in_progress` is only a flag
/// read/set under this lock during the brief claim/release (never
/// held across file I/O), so a concurrent flush sees it and returns
/// without waiting for the active flush's I/O. Tombstone eviction
/// is oldest-first: once more than `MAX_RETAINED_DENIALS` newer
/// attempts complete, a late retain for an evicted id could queue a
/// duplicate (fail-safe: a duplicate audit event only, never a
/// loss or a wrongful allow).
#[derive(Debug, Default)]
struct RetainedDenialState {
    queued: Vec<RetainedDenial>,
    in_flight: HashSet<u64>,
    completed: VecDeque<u64>,
    flush_in_progress: bool,
}

impl RetainedDenialState {
    /// Whether `attempt_id` is already tracked in any of the three
    /// retention stages: queued for retry, owned by a flush in
    /// progress, or persisted by a completed flush (tombstone).
    /// Identity is the attempt id only — never pairing/event/
    /// timestamp fields — so a distinct attempt with identical audit
    /// fields is never reported as tracked.
    fn denial_already_tracked(&self, attempt_id: u64) -> bool {
        if self.in_flight.contains(&attempt_id) {
            return true;
        }
        if self.completed.contains(&attempt_id) {
            return true;
        }
        self.queued
            .iter()
            .any(|queued| queued.attempt_id == attempt_id)
    }
}

/// Path-backed (production), in-memory (tests), or unconfigured pairing store.
#[derive(Debug)]
pub struct PairingStore {
    backend: Backend,
    /// Agent-settings denial events whose audit persist failed,
    /// awaiting retry (bounded; see `retain_denial_if_absent`), plus
    /// the ids a flush owns or already persisted (see
    /// `RetainedDenialState`).
    retained_denials: Mutex<RetainedDenialState>,
    /// Monotonic source of denial-attempt identities (see
    /// `RetainedDenial::attempt_id`); starts at 1 so 0 never names a
    /// real attempt.
    next_denial_attempt_id: AtomicU64,
}

/// Parameters for [`PairingStore::with_locked_state_attempt`]: the
/// lock mode, the caller's lock deadline, and the denial-attempt
/// identity (see that method).
#[derive(Debug, Clone, Copy)]
struct LockedStateAttemptParams {
    exclusive: bool,
    lock_deadline: Option<Instant>,
    denial_attempt_id: Option<u64>,
}

impl PairingStore {
    /// Create a store persisted at `path` (the shared GUI/daemon file).
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            backend: Backend::File(path),
            retained_denials: Mutex::new(RetainedDenialState::default()),
            next_denial_attempt_id: AtomicU64::new(1),
        }
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self {
            backend: Backend::Memory(Mutex::new(DaemonState::default())),
            retained_denials: Mutex::new(RetainedDenialState::default()),
            next_denial_attempt_id: AtomicU64::new(1),
        }
    }

    /// Create a store with no durable backing: operations fail closed.
    pub fn unconfigured() -> Self {
        Self {
            backend: Backend::Unconfigured,
            retained_denials: Mutex::new(RetainedDenialState::default()),
            next_denial_attempt_id: AtomicU64::new(1),
        }
    }

    /// Default state path: `%APPDATA%\Sweeper\daemon-state.json`, alongside
    /// `settings.json`.
    pub fn default_path() -> Option<PathBuf> {
        resolve_state_path(None, std::env::var_os("APPDATA"))
    }

    /// State path shared by the GUI and the daemon binary: a non-empty,
    /// absolute `SWEEPER_DAEMON_STATE` override when set, otherwise the
    /// default `%APPDATA%\Sweeper\daemon-state.json` path. Both sides resolve
    /// through this one helper; GUI pairing management operates on the same
    /// file the daemon redeems against when both processes resolve the same
    /// absolute path (ADR 0005). A relative override, or an empty or
    /// relative `APPDATA` when no override is set, resolves to no path
    /// (unconfigured, fail-closed) rather than falling back per-process.
    pub fn configured_path() -> Option<PathBuf> {
        resolve_state_path(
            std::env::var_os("SWEEPER_DAEMON_STATE"),
            std::env::var_os("APPDATA"),
        )
    }

    /// Run `f` against the current state under the store lock, reloading the
    /// file under the lock first. `f` returns its result plus whether the
    /// state must be persisted (even alongside an error result, e.g. an
    /// expired redeem clearing the code hash). File-backed stores hold an
    /// exclusive (mutations) or shared (reads) interprocess lock for the
    /// whole load-modify-save; the in-memory store holds its mutex likewise.
    fn with_locked_state<T>(
        &self,
        exclusive: bool,
        lock_deadline: Option<Instant>,
        f: impl FnOnce(&mut DaemonState) -> (Result<T, PairingError>, bool),
    ) -> Result<T, PairingError> {
        self.with_locked_state_attempt(
            LockedStateAttemptParams {
                exclusive,
                lock_deadline,
                denial_attempt_id: None,
            },
            f,
        )
    }

    /// [`Self::with_locked_state`] with an explicit denial-attempt
    /// identity: when a denial recorded by this transaction cannot be
    /// persisted, its retained copy carries `denial_attempt_id` (the
    /// owning attempt), so the caller can tell "already retained for
    /// THIS attempt" from an identical earlier-fielded entry belonging
    /// to a different attempt. `None` assigns a fresh identity per
    /// retained event (transactions that record a denial as a side
    /// effect of a larger operation).
    fn with_locked_state_attempt<T>(
        &self,
        params: LockedStateAttemptParams,
        f: impl FnOnce(&mut DaemonState) -> (Result<T, PairingError>, bool),
    ) -> Result<T, PairingError> {
        let LockedStateAttemptParams {
            exclusive,
            lock_deadline,
            denial_attempt_id,
        } = params;
        match &self.backend {
            Backend::File(path) => {
                let _lock = acquire_file_lock(path, exclusive, lock_deadline)?;
                let mut state: DaemonState = load_json_from_path(path)?;
                let audit_len_before = state.audit.len();
                let (result, dirty) = f(&mut state);
                if dirty {
                    if let Err(error) = persist_json(path, &state) {
                        // The transaction's in-memory audit events were
                        // not persisted. Agent-settings denial events
                        // among them are retained for retry (mirrors
                        // the job-store dropped-transaction retention)
                        // so a persist failure cannot silently erase a
                        // required denial record; the caller-visible
                        // result is unchanged.
                        self.retain_denial_events(
                            &state.audit[audit_len_before.min(state.audit.len())..],
                            denial_attempt_id,
                            ClearGenerationStamp::Available(state.audit_clear_generation),
                        );
                        return Err(error);
                    }
                }
                result
            }
            Backend::Memory(memory) => {
                let mut guard = memory.lock().unwrap_or_else(|e| e.into_inner());
                let (result, _) = f(&mut guard);
                result
            }
            Backend::Unconfigured => Err(PairingError::PersistFailed),
        }
    }

    fn record(state: &mut DaemonState, now: u64, event: &str, pairing_id: &str) {
        state.audit.push(AuditEvent {
            ts_unix_secs: now,
            event: event.to_string(),
            pairing_id: pairing_id.to_string(),
        });
    }

    /// Push one denial onto the bounded queue: on overflow the oldest
    /// queued event is dropped (a persistently failing store must not
    /// grow memory without bound under repeated denials). Caller holds
    /// the `retained_denials` lock and has already decided this attempt
    /// is not already tracked (see `RetainedDenialState::denial_already_tracked`).
    fn push_queued(retained: &mut RetainedDenialState, denial: RetainedDenial) {
        if retained.queued.len() >= MAX_RETAINED_DENIALS {
            retained.queued.remove(0);
        }
        retained.queued.push(denial);
    }

    /// Next fresh denial-attempt identity.
    fn next_denial_attempt_id(&self) -> u64 {
        self.next_denial_attempt_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Retain the agent-settings denial events among `events` (the
    /// events a failed-persist transaction appended but could not
    /// persist). `attempt_id` is the owning attempt when the caller
    /// recorded the denial itself (see `with_locked_state_attempt`);
    /// callers that also retain on error use
    /// `retain_denial_if_absent` so the same attempt is still never
    /// queued twice — while distinct attempts (distinct ids) are
    /// always both queued, even with identical audit fields.
    fn retain_denial_events(
        &self,
        events: &[AuditEvent],
        attempt_id: Option<u64>,
        clear_generation: ClearGenerationStamp,
    ) {
        for event in events {
            if event.event.starts_with("agent_roots_denied_")
                || event.event == "trust_policy_write_denied"
            {
                self.retain_denial_if_absent(&RetainedDenial {
                    attempt_id: attempt_id.unwrap_or_else(|| self.next_denial_attempt_id()),
                    pairing_id: event.pairing_id.clone(),
                    event: event.event.clone(),
                    now: event.ts_unix_secs,
                    clear_generation,
                });
            }
        }
    }

    /// Current persisted audit-clear generation as a
    /// [`ClearGenerationStamp`], read under the store lock with a
    /// short bounded wait (this stamps a denial when it is observed;
    /// it must never stall the caller behind a contended lock — e.g.
    /// a flush deliberately blocked on the exclusive lock). The
    /// 100 ms bound stays, but a failed read stamps `Unavailable`,
    /// never generation zero: conflating the two would let a
    /// post-clear denial masquerade as a pre-clear generation-zero
    /// denial and be silently discarded at replay.
    fn current_clear_generation(&self) -> ClearGenerationStamp {
        let deadline = Instant::now() + Duration::from_millis(100);
        let generation = self
            .with_locked_state(false, Some(deadline), |state| {
                (Ok(state.audit_clear_generation), false)
            })
            .ok();
        ClearGenerationStamp::from_read(generation)
    }

    /// Retain `denial` unless THIS attempt is already queued, owned
    /// by a flush in progress, or already persisted by a flush (the
    /// completed tombstone, for a retain arriving after the owning
    /// flush released the attempt). The failed-transaction retention
    /// in `with_locked_state_attempt` may have queued this very
    /// attempt already, and a concurrent flush may since have
    /// claimed and even persisted it — either way exactly one copy
    /// must survive. The check and the push happen under one lock
    /// hold so no flush claim/completion can slip between them.
    /// Identity is the attempt id only — never
    /// pairing/event/timestamp fields.
    fn retain_denial_if_absent(&self, denial: &RetainedDenial) {
        let mut retained = self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if retained.denial_already_tracked(denial.attempt_id) {
            return;
        }
        Self::push_queued(&mut retained, denial.clone());
    }

    /// Release flush ownership of the unpersisted suffix `batch` and
    /// re-queue it AHEAD of denials queued while the flush was active,
    /// preserving relative capture order among both groups. Used when
    /// a flush stops early (failure or deadline): its in-flight copies
    /// are the only ones, because retention skipped owned attempts,
    /// so this restores exactly one queued copy per attempt.
    /// Overflow: if suffix + queue exceeds `MAX_RETAINED_DENIALS`,
    /// keep the oldest entries overall — the suffix first, then the
    /// earliest queued — and drop the newest tail. The suffix
    /// predates every queued entry, so tail eviction here (unlike
    /// `push_queued`'s oldest-first eviction for fresh arrivals)
    /// never silently drops an older retained denial in favour of a
    /// newer tail arrival.
    fn requeue_in_flight_denials(&self, batch: &[RetainedDenial]) {
        let mut retained = self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut suffix: Vec<RetainedDenial> = Vec::new();
        for denial in batch {
            retained.in_flight.remove(&denial.attempt_id);
            if retained.completed.contains(&denial.attempt_id)
                || retained
                    .queued
                    .iter()
                    .any(|queued| queued.attempt_id == denial.attempt_id)
            {
                continue;
            }
            suffix.push(denial.clone());
        }
        suffix.extend(std::mem::take(&mut retained.queued));
        suffix.truncate(MAX_RETAINED_DENIALS);
        retained.queued = suffix;
    }

    /// Move one persisted attempt from in-flight ownership into the
    /// bounded completed tombstones, under the same lock, so a late
    /// retain-if-absent arriving after this release still sees the
    /// attempt as already persisted instead of queueing a duplicate.
    /// Failure/requeue paths never call this: they restore the queued
    /// copy and leave no tombstone. Oldest tombstone evicts first
    /// when the bound is exceeded (residual window documented on
    /// `RetainedDenialState`).
    fn complete_in_flight_denial(&self, attempt_id: u64) {
        let mut retained = self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        retained.in_flight.remove(&attempt_id);
        if retained.completed.contains(&attempt_id) {
            return;
        }
        while retained.completed.len() >= MAX_RETAINED_DENIALS {
            retained.completed.pop_front();
        }
        retained.completed.push_back(attempt_id);
    }

    /// Claim the whole queue for one flush, marking it active.
    /// Returns `None` immediately (without waiting for the active
    /// flush's file I/O) when a flush is already in progress, so a
    /// later flush can never persist a newer denial ahead of the
    /// batch this flush owns. The retained-denials lock is released
    /// before any I/O; only the `flush_in_progress` flag persists,
    /// and the caller must clear it via
    /// [`Self::finish_flush_claim`] on every exit.
    fn claim_flush_batch(&self) -> Option<Vec<RetainedDenial>> {
        let mut retained = self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if retained.flush_in_progress {
            return None;
        }
        retained.flush_in_progress = true;
        let batch = std::mem::take(&mut retained.queued);
        for denial in &batch {
            retained.in_flight.insert(denial.attempt_id);
        }
        Some(batch)
    }

    /// Clear the active-flush flag set by [`Self::claim_flush_batch`].
    fn finish_flush_claim(&self) {
        self.retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush_in_progress = false;
    }

    /// Persist `queued` in capture order, stopping at the first
    /// failure or deadline expiry and re-queueing the unpersisted
    /// suffix ahead of newly queued denials. Returns how many were
    /// persisted. The failed transaction's retention skipped each
    /// owned attempt, so re-queueing restores exactly one copy each.
    fn flush_claimed_batch(
        &self,
        queued: &[RetainedDenial],
        lock_deadline: Option<Instant>,
    ) -> usize {
        let mut flushed = 0;
        for (index, denial) in queued.iter().enumerate() {
            if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                self.requeue_in_flight_denials(&queued[index..]);
                break;
            }
            match self.record_denial_attempt(
                RecordDenialParams {
                    pairing_id: &denial.pairing_id,
                    event: &denial.event,
                    now: denial.now,
                    lock_deadline,
                },
                denial.attempt_id,
                Some(denial.clear_generation),
            ) {
                Ok(()) => {
                    self.complete_in_flight_denial(denial.attempt_id);
                    flushed += 1;
                }
                Err(_) => {
                    self.requeue_in_flight_denials(&queued[index..]);
                    break;
                }
            }
        }
        flushed
    }

    /// Retry every retained denial event in capture order, bounded by
    /// the caller's deadline; returns how many were persisted. The
    /// first failure (or deadline expiry) stops the flush and retains
    /// the remainder for the next attempt. Only one flush may claim
    /// work at a time: a concurrent flush returns 0 immediately
    /// without waiting for the active flush's file I/O, so persisted
    /// order always matches capture order across flushes and
    /// retries. The active flush's claim is cleared on every exit,
    /// including failure and deadline expiry.
    pub(crate) fn flush_retained_denials(&self, lock_deadline: Option<Instant>) -> usize {
        if lock_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return 0;
        }
        let Some(queued) = self.claim_flush_batch() else {
            return 0;
        };
        let flushed = self.flush_claimed_batch(&queued, lock_deadline);
        self.finish_flush_claim();
        flushed
    }

    /// Queued retained denial count, excluding attempts a flush in
    /// progress owns (tests).
    #[cfg(test)]
    pub(crate) fn retained_denial_count(&self) -> usize {
        self.retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued
            .len()
    }

    /// Create a named pairing and return its id plus the one-time code
    /// (the only moment the plaintext code exists outside the host's hands).
    ///
    /// `now` is invoked inside the locked transaction, immediately before
    /// the expiry is computed (mirroring [`PairingStore::redeem`]): a
    /// timestamp sampled before waiting for the exclusive store lock could
    /// otherwise produce a code that is born expired under contention.
    pub fn create(
        &self,
        name: &str,
        now: impl FnOnce() -> u64,
    ) -> Result<(StoredPairingSummary, String), PairingError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(PairingError::NameRequired);
        }
        if name.chars().count() > MAX_PAIRING_NAME_CHARS {
            return Err(PairingError::NameTooLong);
        }
        let pairing_id = random_hex(16)?;
        let code = random_hex(16)?;
        let stored_name = name.to_string();
        let stored_code_hash = hash_hex(&code);
        self.with_locked_state(true, None, |state| {
            let now = now();
            let expires_at_unix_secs = now.saturating_add(PAIRING_CODE_TTL_SECS);
            state.pairings.push(StoredPairing {
                pairing_id: pairing_id.clone(),
                name: stored_name.clone(),
                status: StoredStatus::PendingRedeem,
                created_at_unix_secs: now,
                code_hash: Some(stored_code_hash.clone()),
                expires_at_unix_secs,
                credential_hash: None,
                scopes: TRACER_SCOPES.iter().map(|s| s.to_string()).collect(),
                granted_roots: Vec::new(),
                granted_projects: Vec::new(),
                grants_revision: 0,
                consented_scan_roots: Vec::new(),
                consented_worktree_roots: Vec::new(),
                agent_scan_roots: Vec::new(),
                agent_worktree_roots: Vec::new(),
                agent_roots_revision: 0,
                schedule: crate::agent_schedule::StoredAgentSchedule::default(),
            });
            Self::record(state, now, "pairing_created", &pairing_id);
            (
                Ok((
                    StoredPairingSummary {
                        pairing_id: pairing_id.clone(),
                        expires_at_unix_secs,
                    },
                    code.clone(),
                )),
                true,
            )
        })
    }

    /// List pairings for the GUI. Expiry is derived at read time so the GUI
    /// and daemon always agree without a background sweeper. A corrupt store
    /// fails closed with [`PairingError::PersistFailed`].
    pub fn list(&self, now: u64) -> Result<Vec<PairingDto>, PairingError> {
        self.with_locked_state(false, None, |state| {
            (
                Ok(state
                    .pairings
                    .iter()
                    .map(|p| to_dto(p, now))
                    .collect::<Vec<PairingDto>>()),
                false,
            )
        })
    }

    /// Revoke a pairing by id. Terminal: its one-time code (if still
    /// pending) and credential (if redeemed) are both rejected afterwards,
    /// and both stored hashes are cleared. Revoking an already-revoked
    /// pairing is an idempotent success (hashes are still cleared and the
    /// clearing persisted if any remained).
    pub fn revoke(&self, pairing_id: &str, now: u64) -> Result<(), PairingError> {
        self.with_locked_state(true, None, |state| {
            let Some(pairing) = state
                .pairings
                .iter_mut()
                .find(|p| p.pairing_id == pairing_id)
            else {
                return (Err(PairingError::NotFound), false);
            };
            let had_hashes = pairing.code_hash.is_some() || pairing.credential_hash.is_some();
            pairing.code_hash = None;
            pairing.credential_hash = None;
            if pairing.status == StoredStatus::Revoked {
                return (Ok(()), had_hashes);
            }
            pairing.status = StoredStatus::Revoked;
            Self::record(state, now, "pairing_revoked", pairing_id);
            (Ok(()), true)
        })
    }

    /// Replace one pairing's granted root/project labels (#195). Labels are
    /// normalized (trimmed, lowercased, deduped, sorted); an empty list
    /// keeps the legacy unrestricted-by-label meaning. Written by GUI
    /// commands; the daemon only reads the result via authentication.
    pub fn set_grants(&self, params: SetGrantsParams<'_>) -> Result<PairingDto, PairingError> {
        let SetGrantsParams {
            pairing_id,
            granted_roots,
            granted_projects,
            now,
        } = params;
        let roots = normalize_grant_labels(granted_roots);
        let projects = normalize_grant_labels(granted_projects);
        self.with_locked_state(true, None, |state| {
            let Some(index) = state
                .pairings
                .iter()
                .position(|p| p.pairing_id == pairing_id)
            else {
                return (Err(PairingError::NotFound), false);
            };
            let dto = {
                let pairing = &mut state.pairings[index];
                pairing.granted_roots = roots;
                pairing.granted_projects = projects;
                // Monotonic revision (#195 round 2): every grants write —
                // including an explicit clear to empty lists — advances
                // the revision so a request authenticated under an older
                // snapshot is rejected at the job-store mirror instead of
                // restoring the wider (or just older) grants.
                pairing.grants_revision = pairing.grants_revision.saturating_add(1);
                to_dto(pairing, now)
            };
            Self::record(state, now, "pairing_grants_updated", pairing_id);
            (Ok(dto), true)
        })
    }

    /// Current stored grants and revision for one pairing (#195 round
    /// 3): the GUI grant command publishes exactly this snapshot to the
    /// job-store mirror before reporting success, so an in-flight
    /// request authenticated under the previous grants can never
    /// continue under the stale wider mirror.
    pub fn grants_snapshot(
        &self,
        pairing_id: &str,
    ) -> Result<(Vec<String>, Vec<String>, u64), PairingError> {
        self.with_locked_state(false, None, |state| {
            let Some(pairing) = state.pairings.iter().find(|p| p.pairing_id == pairing_id) else {
                return (Err(PairingError::NotFound), false);
            };
            (
                Ok((
                    pairing.granted_roots.clone(),
                    pairing.granted_projects.clone(),
                    pairing.grants_revision,
                )),
                false,
            )
        })
    }

    /// Current agent-settings snapshot for one pairing (#199): consented
    /// envelope, active roots + revision, and the stored schedule.
    pub fn agent_settings_snapshot(
        &self,
        pairing_id: &str,
        lock_deadline: Option<Instant>,
    ) -> Result<AgentSettingsSnapshot, PairingError> {
        // Opportunistic recovery (#199): a later successful request
        // retries denial events retained after an earlier audit
        // persist failure, so none is permanently lost while storage
        // has recovered. Bounded by the caller's deadline; failures
        // simply stay queued for the next attempt.
        self.flush_retained_denials(lock_deadline);
        self.with_locked_state(false, lock_deadline, |state| {
            let Some(pairing) = state.pairings.iter().find(|p| p.pairing_id == pairing_id) else {
                return (Err(PairingError::NotFound), false);
            };
            (
                Ok(AgentSettingsSnapshot {
                    consented_scan_roots: pairing.consented_scan_roots.clone(),
                    consented_worktree_roots: pairing.consented_worktree_roots.clone(),
                    scan_roots: pairing.agent_scan_roots.clone(),
                    worktree_roots: pairing.agent_worktree_roots.clone(),
                    roots_revision: pairing.agent_roots_revision,
                    schedule: pairing.schedule.clone(),
                }),
                false,
            )
        })
    }

    /// Replace one pairing's consented root envelope (#199). LOCAL-USER
    /// authority only: this is the GUI/setup writer (mirroring
    /// [`PairingStore::set_grants`]); no daemon/MCP path calls it. Roots
    /// arrive service-validated as canonical real directories. Does not
    /// change the agent-active lists or their revision — narrowing an
    /// active selection to a shrunken envelope is the agent's next
    /// typed update (and updates outside the new envelope deny).
    pub fn set_consented_agent_roots(
        &self,
        params: SetConsentedRootsParams<'_>,
    ) -> Result<(), PairingError> {
        let SetConsentedRootsParams {
            pairing_id,
            scan_roots,
            worktree_roots,
            now,
        } = params;
        self.with_locked_state(true, None, |state| {
            let Some(pairing) = state
                .pairings
                .iter_mut()
                .find(|p| p.pairing_id == pairing_id)
            else {
                return (Err(PairingError::NotFound), false);
            };
            pairing.consented_scan_roots = scan_roots.to_vec();
            pairing.consented_worktree_roots = worktree_roots.to_vec();
            Self::record(state, now, "agent_root_envelope_updated", pairing_id);
            (Ok(()), true)
        })
    }

    /// Apply one agent root update (#199): inside the locked
    /// transaction, every replacement root must sit at-or-under a
    /// consented envelope root of the same kind (narrower-or-equal).
    /// Broadening — including any root when no envelope was ever
    /// consented — is denied fail-closed and audited in the same
    /// transaction; an empty replacement (removal) always applies.
    /// Success bumps the roots revision and audits
    /// `agent_roots_updated`. Returns the new revision.
    pub fn apply_agent_root_update(
        &self,
        params: ApplyAgentRootsParams<'_>,
    ) -> Result<u64, PairingError> {
        let ApplyAgentRootsParams {
            pairing_id,
            kind,
            roots,
            now,
            lock_deadline,
        } = params;
        self.with_locked_state(true, lock_deadline, |state| {
            let Some(pairing) = state
                .pairings
                .iter_mut()
                .find(|p| p.pairing_id == pairing_id)
            else {
                return (Err(PairingError::NotFound), false);
            };
            let (envelope, _) = kind.lists(pairing);
            let envelope: Vec<String> = envelope.to_vec();
            if !roots_covered_by_envelope(&envelope, roots) {
                Self::record(state, now, "agent_roots_denied_broadening", pairing_id);
                return (Err(PairingError::RootBroadeningDenied), true);
            }
            let (_, active) = kind.lists_mut(pairing);
            *active = roots.to_vec();
            pairing.agent_roots_revision = pairing.agent_roots_revision.saturating_add(1);
            let revision = pairing.agent_roots_revision;
            Self::record(state, now, "agent_roots_updated", pairing_id);
            (Ok(revision), true)
        })
    }

    /// Record one agent-settings denial (#199) under the pairing's
    /// audit trail. The event name is a fixed category; no paths or
    /// request detail are ever recorded.
    pub fn record_agent_settings_denial(
        &self,
        params: RecordDenialParams<'_>,
    ) -> Result<(), PairingError> {
        self.record_denial_attempt(params, self.next_denial_attempt_id(), None)
    }

    /// [`Self::record_agent_settings_denial`] for one known denial
    /// attempt: if the transaction records the event but cannot
    /// persist it, the retained copy carries `attempt_id`, letting the
    /// caller deduplicate by attempt instead of by audit fields.
    fn record_denial_attempt(
        &self,
        params: RecordDenialParams<'_>,
        attempt_id: u64,
        expected_clear_generation: Option<ClearGenerationStamp>,
    ) -> Result<(), PairingError> {
        let RecordDenialParams {
            pairing_id,
            event,
            now,
            lock_deadline,
        } = params;
        self.with_locked_state_attempt(
            LockedStateAttemptParams {
                exclusive: true,
                lock_deadline,
                denial_attempt_id: Some(attempt_id),
            },
            |state| {
                if expected_clear_generation
                    .is_some_and(|stamp| !stamp.allows_replay(state.audit_clear_generation))
                {
                    // Replay whose stamp no longer matches the
                    // persisted generation (captured before an
                    // explicit audit clear in this or another
                    // process), or whose stamp was unavailable when
                    // captured: fail closed — drop it without writing
                    // so the flush drains the batch. An available
                    // generation-zero stamp still matches a
                    // never-cleared store and replays normally.
                    return (Ok(()), false);
                }
                Self::record(state, now, event, pairing_id);
                (Ok(()), true)
            },
        )
    }

    /// Record one agent-settings denial, surfacing a failed audit
    /// write internally only (stderr, fixed text) and RETAINING the
    /// event for retry instead of dropping it (#199): the
    /// caller-visible denial never changes because the audit could
    /// not persist, but the promised audit record is not permanently
    /// lost — retained events flush on the next audit/flush once
    /// storage recovers (mirrors `jobs` denial retention).
    pub fn audit_agent_settings_denial(&self, params: RecordDenialParams<'_>) {
        self.flush_retained_denials(params.lock_deadline);
        // One identity for THIS attempt, generated before recording:
        // a failed-transaction retention inside the record call queues
        // under this id, and a failure before the transaction (e.g. an
        // expired lock deadline) queues below under the same id — so
        // dedupe sees exactly this attempt, while a later distinct
        // attempt with identical fields keeps its own entry.
        let attempt_id = self.next_denial_attempt_id();
        // Capture the clear generation when this denial is observed,
        // BEFORE the write is attempted: a clear that completes
        // while the write fails must not be read back afterwards and
        // stamped onto this earlier denial (which would resurrect
        // pre-clear history at replay). A failed capture stays
        // `Unavailable`, distinct from generation zero.
        let clear_generation = self.current_clear_generation();
        if let Err(error) = self.record_denial_attempt(params, attempt_id, None) {
            eprintln!("agent-settings denied-access audit persist failed: {error}");
            self.retain_denial_if_absent(&RetainedDenial {
                attempt_id,
                pairing_id: params.pairing_id.to_string(),
                event: params.event.to_string(),
                now: params.now,
                clear_generation,
            });
        }
    }

    /// Audit event names recorded for one pairing, oldest first
    /// (diagnostics/tests; names only, never detail).
    #[cfg(test)]
    pub(crate) fn audit_event_names(&self, pairing_id: &str) -> Vec<String> {
        self.with_locked_state(false, None, |state| {
            (
                Ok(state
                    .audit
                    .iter()
                    .filter(|event| event.pairing_id == pairing_id)
                    .map(|event| event.event.clone())
                    .collect()),
                false,
            )
        })
        .unwrap_or_default()
    }

    /// Redeem a one-time code exactly once. Replayed, expired, revoked, and
    /// unknown codes are all rejected with the same error so the endpoint
    /// is not an oracle for which codes exist. An expired-code attempt
    /// clears the stored code hash and persists that transition.
    ///
    /// `now` is invoked inside the locked transaction, immediately before
    /// expiry validation: a timestamp sampled before waiting for the
    /// exclusive store lock could otherwise redeem a code whose expiry
    /// passed during the lock wait.
    ///
    /// `lock_deadline` bounds the lock wait itself: the daemon passes its
    /// per-connection deadline so a late-body client cannot hold a
    /// connection thread past that deadline waiting on a contended lock
    /// (an already-expired deadline fails closed immediately); `None`
    /// keeps the fresh [`FILE_LOCK_ACQUIRE_TIMEOUT_SECS`] bound.
    pub fn redeem(
        &self,
        code: &str,
        now: impl FnOnce() -> u64,
        lock_deadline: Option<Instant>,
    ) -> Result<RedeemedPairing, PairingError> {
        let presented_hash = hash_hex(code.trim());
        self.with_locked_state(true, lock_deadline, |state| {
            let now = now();
            let Some(index) = state.pairings.iter().position(|p| {
                p.code_hash
                    .as_deref()
                    .is_some_and(|h| ct_eq(h, &presented_hash))
            }) else {
                return (Err(PairingError::CodeInvalid), false);
            };
            let pairing = &mut state.pairings[index];
            if pairing.status != StoredStatus::PendingRedeem {
                return (Err(PairingError::CodeInvalid), false);
            }
            if now > pairing.expires_at_unix_secs {
                pairing.code_hash = None;
                let expired_id = pairing.pairing_id.clone();
                Self::record(state, now, "pairing_expired", &expired_id);
                return (Err(PairingError::CodeInvalid), true);
            }
            let credential = match random_hex(32) {
                Ok(c) => c,
                Err(e) => return (Err(e), false),
            };
            pairing.status = StoredStatus::Redeemed;
            pairing.code_hash = None;
            pairing.credential_hash = Some(hash_hex(&credential));
            let redeemed = RedeemedPairing {
                principal_name: pairing.name.clone(),
                pairing_id: pairing.pairing_id.clone(),
                credential,
                scopes: pairing.scopes.clone(),
                granted_roots: pairing.granted_roots.clone(),
                granted_projects: pairing.granted_projects.clone(),
                grants_revision: pairing.grants_revision,
            };
            Self::record(state, now, "pairing_redeemed", &redeemed.pairing_id);
            (Ok(redeemed), true)
        })
    }

    /// Resolve a bearer credential to its principal. Client self-descriptions
    /// play no part: only the credential hash stored at redemption counts.
    ///
    /// `lock_deadline` bounds the lock wait exactly as in
    /// [`PairingStore::redeem`].
    pub fn authenticate(
        &self,
        credential: &str,
        lock_deadline: Option<Instant>,
    ) -> Result<AuthenticatedPrincipal, PairingError> {
        let presented_hash = hash_hex(credential.trim());
        self.with_locked_state(false, lock_deadline, |state| {
            let found = state
                .pairings
                .iter()
                .find(|p| {
                    p.status == StoredStatus::Redeemed
                        && p.credential_hash
                            .as_deref()
                            .is_some_and(|h| ct_eq(h, &presented_hash))
                })
                .map(|p| AuthenticatedPrincipal {
                    principal_name: p.name.clone(),
                    pairing_id: p.pairing_id.clone(),
                    scopes: p.scopes.clone(),
                    granted_roots: p.granted_roots.clone(),
                    granted_projects: p.granted_projects.clone(),
                    grants_revision: p.grants_revision,
                });
            (found.ok_or(PairingError::Unauthorized), false)
        })
    }
}

/// Summary returned at creation time (id + expiry; the code travels separately).
#[derive(Debug, Clone)]
pub struct StoredPairingSummary {
    /// Stable pairing identifier.
    pub pairing_id: String,
    /// One-time code expiry (unix seconds).
    pub expires_at_unix_secs: u64,
}

fn to_dto(pairing: &StoredPairing, now: u64) -> PairingDto {
    let status = match pairing.status {
        StoredStatus::Revoked => PairingStatusDto::Revoked,
        StoredStatus::Redeemed => PairingStatusDto::Redeemed,
        StoredStatus::PendingRedeem if now > pairing.expires_at_unix_secs => {
            PairingStatusDto::Expired
        }
        StoredStatus::PendingRedeem => PairingStatusDto::PendingRedeem,
    };
    let expires = (status == PairingStatusDto::PendingRedeem)
        .then_some(U64String(pairing.expires_at_unix_secs));
    PairingDto {
        pairing_id: pairing.pairing_id.clone(),
        name: pairing.name.clone(),
        status,
        created_at_unix_secs: U64String(pairing.created_at_unix_secs),
        expires_at_unix_secs: expires,
        scopes: pairing.scopes.clone(),
        granted_roots: pairing.granted_roots.clone(),
        granted_projects: pairing.granted_projects.clone(),
    }
}

/// Resolve the shared state path from already-read environment values: a
/// non-empty absolute override wins; a relative override resolves to `None`
/// (unconfigured, fail-closed — never a per-process current-directory file
/// and never a fallback); an empty override is treated as unset and falls
/// back to `%APPDATA%\Sweeper\daemon-state.json` only when `APPDATA` is
/// itself non-empty and absolute — an empty or relative `APPDATA` also
/// resolves to `None`, never a working-directory-relative default that
/// would let processes started in different directories diverge onto
/// different stores.
fn resolve_state_path(
    override_path: Option<std::ffi::OsString>,
    appdata: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    if let Some(value) = override_path.filter(|v| !v.is_empty()) {
        let path = PathBuf::from(value);
        return path.is_absolute().then_some(path);
    }
    appdata
        .map(|v| PathBuf::from(v).join("Sweeper").join("daemon-state.json"))
        .filter(|path| path.is_absolute())
}

/// Sibling path with `suffix` appended to the full file name
/// (e.g. `daemon-state.json.lock` / `.tmp`).
pub(crate) fn suffixed_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Acquire the interprocess lock guarding `path`'s load-modify-save. The
/// wait is bounded by the earlier of a fresh
/// [`FILE_LOCK_ACQUIRE_TIMEOUT_SECS`] budget starting now and
/// `caller_deadline` when supplied (the daemon's per-connection deadline):
/// an already-expired effective deadline fails closed immediately with
/// [`PairingError::PersistFailed`] instead of starting a fresh wait. The
/// returned file handle must be kept alive for the whole transaction; the
/// OS releases the lock when it is dropped. Parent directories are created
/// so first-ever use works on a fresh per-user app-data directory.
pub(crate) fn acquire_file_lock(
    path: &Path,
    exclusive: bool,
    caller_deadline: Option<Instant>,
) -> Result<std::fs::File, PairingError> {
    let own_deadline = Instant::now() + Duration::from_secs(FILE_LOCK_ACQUIRE_TIMEOUT_SECS);
    let deadline = caller_deadline.map_or(own_deadline, |d| d.min(own_deadline));
    if Instant::now() >= deadline {
        return Err(PairingError::PersistFailed);
    }
    acquire_file_lock_until(path, exclusive, deadline)
}

/// Open (creating if absent, never truncating) the lock file at
/// `lock_path`, creating its parent directory first. Shared by the
/// singleton-lock and bounded-wait acquisition paths so both bind the
/// interprocess lock to the same kind of handle.
fn open_lock_file(lock_path: &Path) -> Result<std::fs::File, PairingError> {
    ensure_parent_dir(lock_path)?;
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_path)
        .map_err(|_| PairingError::PersistFailed)
}

/// Try once to take an exclusive lock on `lock_path` (itself a lock file,
/// not a state file): contention fails IMMEDIATELY with
/// [`PairingError::PersistFailed`] instead of waiting — this is the daemon
/// singleton primitive, where "another holder" means "another daemon is
/// already running for this store" and waiting could never succeed within
/// the new daemon's startup. The returned handle must be kept alive for
/// the lock's lifetime.
pub(crate) fn try_acquire_singleton_lock(lock_path: &Path) -> Result<std::fs::File, PairingError> {
    let file = open_lock_file(lock_path)?;
    match try_acquire_once(&file, true) {
        Some(Ok(())) => Ok(file),
        Some(Err(error)) => Err(error),
        None => Err(PairingError::PersistFailed),
    }
}

/// Acquire the interprocess lock until an absolute `deadline`: retry
/// `try_lock` (shared or exclusive, preserving the distinction) until the
/// deadline elapses, then fail closed with [`PairingError::PersistFailed`]
/// instead of blocking indefinitely on a wedged lock holder. Non-contention
/// lock errors fail immediately.
fn acquire_file_lock_until(
    path: &Path,
    exclusive: bool,
    deadline: Instant,
) -> Result<std::fs::File, PairingError> {
    acquire_file_lock_until_with_seam(LockAcquireSeam {
        path,
        exclusive,
        deadline,
        now: &Instant::now,
        sleep: &std::thread::sleep,
    })
}

/// Parameters for one lock-acquisition attempt (the non-`self` arguments
/// of `acquire_file_lock_until_with_seam`): the lockfile path, lock mode,
/// absolute deadline, and the injected clock/sleep seam.
struct LockAcquireSeam<'a> {
    path: &'a Path,
    exclusive: bool,
    deadline: Instant,
    now: &'a (dyn Fn() -> Instant + 'a),
    sleep: &'a (dyn Fn(Duration) + 'a),
}

/// [`acquire_file_lock_until`] with its clock and sleep injected: production
/// passes the real clock/sleep (identical behavior), while `#[cfg(test)]`
/// callers pass a controlled fake clock/sleep so deadline placement is
/// deterministic instead of depending on real thread scheduling.
fn acquire_file_lock_until_with_seam(
    seam: LockAcquireSeam<'_>,
) -> Result<std::fs::File, PairingError> {
    let LockAcquireSeam {
        path,
        exclusive,
        deadline,
        now,
        sleep,
    } = seam;
    let lock_path = suffixed_path(path, ".lock");
    let file = open_lock_file(&lock_path)?;
    loop {
        // Deadline check before each retry (inside the helper): a lock
        // freed during the final sleep must not be taken by an attempt
        // that starts at/after the deadline (the pre-loop check in
        // `acquire_file_lock` covers only the first attempt).
        if try_acquire_once_before_deadline(&file, exclusive, deadline, now)?.is_some() {
            // Acquired during the final sleep but past the deadline:
            // release immediately and fail closed instead of running the
            // caller's transaction after its budget expired.
            ensure_lock_acquired_before_deadline(&file, deadline, now)?;
            return Ok(file);
        }
        wait_before_retry(deadline, now, sleep)?;
    }
}

/// One lock attempt that starts only strictly before `deadline`:
/// `Ok(Some(()))` means the lock was taken, `Ok(None)` means contention
/// (retry worthwhile), and `Err` is a genuine failure — or the deadline
/// had already elapsed before the attempt could start — failing closed
/// immediately.
fn try_acquire_once_before_deadline(
    file: &std::fs::File,
    exclusive: bool,
    deadline: Instant,
    now: &dyn Fn() -> Instant,
) -> Result<Option<()>, PairingError> {
    if now() >= deadline {
        return Err(PairingError::PersistFailed);
    }
    match try_acquire_once(file, exclusive) {
        Some(result) => result.map(Some),
        None => Ok(None),
    }
}

/// Post-acquisition deadline check: a lock taken in the final sleep but
/// only observed at/after `deadline` is released immediately and fails
/// closed instead of running the caller's transaction past its budget.
fn ensure_lock_acquired_before_deadline(
    file: &std::fs::File,
    deadline: Instant,
    now: &dyn Fn() -> Instant,
) -> Result<(), PairingError> {
    if now() >= deadline {
        let _ = fs2::FileExt::unlock(file);
        return Err(PairingError::PersistFailed);
    }
    Ok(())
}

/// One non-blocking lock attempt on an already-open lock file. `Some(Ok)`
/// means the lock was taken, `None` means contention (another holder owns
/// the lock, including Windows `ERROR_LOCK_VIOLATION` (33)) so a bounded
/// retry is worthwhile, and `Some(Err)` is a genuine failure to fail
/// closed on immediately.
fn try_acquire_once(file: &std::fs::File, exclusive: bool) -> Option<Result<(), PairingError>> {
    // Qualified through `fs2` so the std inherent `try_lock_*` methods
    // (different error type) are not picked instead.
    let attempted = if exclusive {
        fs2::FileExt::try_lock_exclusive(file)
    } else {
        fs2::FileExt::try_lock_shared(file)
    };
    match attempted {
        Ok(()) => Some(Ok(())),
        Err(error) if is_lock_contention(&error) => None,
        Err(_) => Some(Err(PairingError::PersistFailed)),
    }
}

/// Sleep briefly before the next lock attempt, failing closed once the
/// acquisition deadline has elapsed.
fn wait_before_retry(
    deadline: Instant,
    now: &dyn Fn() -> Instant,
    sleep: &dyn Fn(Duration),
) -> Result<(), PairingError> {
    let current = now();
    if current >= deadline {
        return Err(PairingError::PersistFailed);
    }
    sleep(Duration::from_millis(25).min(deadline - current));
    Ok(())
}

/// Whether a `try_lock` failure means another holder owns the lock (retry
/// is worthwhile) as opposed to a genuine error. Unix reports
/// `WouldBlock`; Windows surfaces `ERROR_LOCK_VIOLATION` (33) from
/// `LockFileEx`, which `fs2` propagates as the raw OS error.
fn is_lock_contention(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::WouldBlock || error.raw_os_error() == Some(33)
}

/// Load typed JSON state from `path`, failing closed: a missing file is the
/// default value; any other read error or unparseable content is
/// [`PairingError::PersistFailed`] (never a silent empty reset, and callers
/// must not save over a file this function rejected).
pub(crate) fn load_json_from_path<T>(path: &Path) -> Result<T, PairingError>
where
    T: serde::de::DeserializeOwned + Default,
{
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|_| PairingError::PersistFailed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(_) => Err(PairingError::PersistFailed),
    }
}

/// Atomically replace `path` with the serialized state: write a temp file in
/// the same directory, flush and sync it, then rename over the destination.
/// A crash mid-save leaves either the old state or the complete new state
/// (plus at worst an orphaned temp file).
///
/// The temp name is deterministic per target ([`TEMP_SUFFIX`]), so a failed
/// save's temp is truncated and reused by the next attempt instead of
/// accumulating one leaked copy per retry. Deterministic naming is safe
/// because every `persist_*` caller holds the per-path interprocess file
/// lock (or the in-memory store mutex in tests), serializing writers for a
/// given target; reuse re-verifies the existing file carries our
/// truncate-on-failure ownership marker (and is no symlink), so a
/// pre-planted symlink or hard link at the temp path is never followed
/// or truncated through. A non-marker leftover (a crash after the temp was
/// synced but before the rename, or a planted link) is instead
/// quarantine-renamed aside by path — the link itself moves, its target's
/// content is never touched — and a fresh exclusive temp is created, so a
/// crash leftover can never deadlock every subsequent save.
pub(crate) fn persist_json<T>(path: &Path, state: &T) -> Result<(), PairingError>
where
    T: Serialize,
{
    let json = serde_json::to_string_pretty(state).map_err(|_| PairingError::PersistFailed)?;
    persist_text(path, &json)
}

/// Atomically replace `path` with `text` via the same secure-temp +
/// sync + rename discipline as [`persist_json`] (for already-rendered
/// content that is not a single JSON value, e.g. NDJSON lines).
pub(crate) fn persist_text(path: &Path, text: &str) -> Result<(), PairingError> {
    ensure_parent_dir(path)?;
    let (temp_path, mut temp) = create_target_temp(path)?;
    // The handle stays open across the rename attempt (sec1): on any
    // failure (write or rename) the truncate-and-mark runs on THIS
    // handle — the file created exclusively or verified-reused above —
    // never on a by-path reopen an attacker could have swapped for a
    // symlink/hard link to a victim in the failure window. The mark is
    // checked inside `mark_temp_truncated`; its result is discarded
    // here because the original failure is the error returned, and a
    // non-marker temp left behind is recovered via quarantine on the
    // next save. On success the deterministic temp is renamed away, so
    // no complete copy is left behind; on failure it stays behind
    // marked as truncated (see `TEMP_TRUNCATED_MARKER`) for the next
    // attempt to verify and reuse — never a complete copy.
    let result = write_and_sync_temp(&mut temp, text.as_bytes())
        .and_then(|()| rename_into_place(&temp_path, path));
    if result.is_err() {
        let _ = mark_temp_truncated(&mut temp);
    }
    result
}

/// Deterministic temp suffix per target: retries of a failed save reuse
/// (and truncate) the same temp file instead of accumulating copies.
const TEMP_SUFFIX: &str = ".tmp-sweeper";

/// Deterministic quarantine name for a non-marker crash-leftover (or other
/// pre-existing) temp: the leftover path itself is renamed here — never
/// opened, truncated, or followed — before a fresh exclusive temp is made.
const TEMP_STALE_SUFFIX: &str = ".tmp-sweeper-stale";

/// Ownership marker written into a temp after truncate-on-failure: the
/// next attempt's verified reuse requires the existing temp to contain
/// exactly this marker, proving a previous attempt of this software
/// truncated it (a pre-planted file with any other content — symlink,
/// hard link to a victim, unrelated data — is never truncated through;
/// see the quarantine recovery in [`create_target_temp`]).
const TEMP_TRUNCATED_MARKER: &[u8] = b"SWPTRUNC1";

/// Truncate `temp` to zero and leave [`TEMP_TRUNCATED_MARKER`] as its
/// entire content, verified and synced through the OPEN HANDLE (sec1):
/// the handle must be a regular file (never a symlink/reparse point) —
/// checked via handle metadata before anything is written — and every
/// step (truncate, seek, marker write, flush, sync) is checked, so a
/// marker-write failure fails closed instead of silently leaving an
/// unmarked temp. Callers already returning an error keep that error;
/// a non-marker temp left behind is recovered by quarantine on the
/// next save. This never reopens by path.
fn mark_temp_truncated(temp: &mut std::fs::File) -> Result<(), PairingError> {
    truncate_temp_to_zero(temp)?;
    write_and_sync_temp(temp, TEMP_TRUNCATED_MARKER)
}

/// Verify `temp` is a plain regular file from its open handle, then
/// truncate it to zero and seek to the start — every step checked, all
/// through the SAME open handle. Shared by the truncate-on-failure mark
/// ([`mark_temp_truncated`]) and verified marker reuse
/// ([`reuse_verified_temp`]), so both paths bind truncation to the
/// exact file object whose handle metadata was just verified (sec1).
fn truncate_temp_to_zero(temp: &mut std::fs::File) -> Result<(), PairingError> {
    use std::io::{Seek, SeekFrom};
    verify_temp_handle(temp)?;
    temp.set_len(0).map_err(|_| PairingError::PersistFailed)?;
    temp.seek(SeekFrom::Start(0))
        .map_err(|_| PairingError::PersistFailed)?;
    Ok(())
}

/// Verify an OPEN temp handle is a plain regular file — never a
/// symlink or other reparse point — from handle metadata alone, so
/// the check binds to the exact file object about to be truncated
/// (no check-then-open window for a swapped-in link to exploit).
fn verify_temp_handle(temp: &std::fs::File) -> Result<(), PairingError> {
    let meta = temp.metadata().map_err(|_| PairingError::PersistFailed)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PairingError::PersistFailed);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(PairingError::PersistFailed);
        }
    }
    Ok(())
}

/// Open the deterministic temp WITHOUT following a swapped-in link
/// (sec1): on Windows the open carries
/// `FILE_FLAG_OPEN_REPARSE_POINT`, so a symlink/junction at the path
/// opens as the link itself and [`verify_temp_handle`] rejects it from
/// the handle — the target is never followed or truncated through, and
/// there is no check-then-open window.
fn open_temp_no_follow(temp_path: &Path) -> Result<std::fs::File, PairingError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options
        .open(temp_path)
        .map_err(|_| PairingError::PersistFailed)
}

/// Create `path`'s parent directory when a non-empty parent is present.
fn ensure_parent_dir(path: &Path) -> Result<(), PairingError> {
    match path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        Some(parent) => std::fs::create_dir_all(parent).map_err(|_| PairingError::PersistFailed),
        None => Ok(()),
    }
}

/// Open the deterministic per-target temp file beside `path`: `create_new`
/// when absent; when a previous attempt left it behind, verified reuse —
/// the existing file must be a regular file (never a symlink) containing
/// exactly our truncate-on-failure ownership marker, and is truncated to
/// zero before reuse so no stale tail can survive into the next rename.
/// Any other existing temp (a crash after sync but before rename, partial
/// garbage, or a planted symlink/hard link) is recovered by
/// [`quarantine_temp_aside`]: the existing path itself is renamed aside
/// (never opened for writing, truncated, or followed — a planted link's
/// target content is untouched) and a fresh exclusive temp is created, so
/// a crash leftover cannot fail every subsequent save closed forever.
/// Every `persist_*` caller holds the per-path interprocess file lock (see
/// [`persist_json`]), serializing writers for a given target, so this
/// recovery cannot race another writer of the same temp.
fn create_target_temp(path: &Path) -> Result<(PathBuf, std::fs::File), PairingError> {
    let temp_path = suffixed_path(path, TEMP_SUFFIX);
    match create_new_temp(&temp_path) {
        Ok(temp) => Ok((temp_path, temp)),
        // `create_new` reports `AlreadyExists` for a regular-file or
        // file-symlink leftover, but `PermissionDenied` for a leftover
        // that resolves to a directory (junction plant): any failure
        // where the temp path demonstrably exists (`symlink_metadata`,
        // which never follows the path) goes through the same
        // reuse-or-quarantine recovery. A genuine creation failure with
        // nothing at the path fails closed below.
        Err(e)
            if e.kind() == std::io::ErrorKind::AlreadyExists
                || std::fs::symlink_metadata(&temp_path).is_ok() =>
        {
            recover_existing_temp(path, &temp_path)
        }
        Err(_) => Err(PairingError::PersistFailed),
    }
}

/// Create the temp file exclusively (`create_new`): fails with
/// `AlreadyExists` rather than ever opening/truncating an existing path.
fn create_new_temp(temp_path: &Path) -> std::io::Result<std::fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp_path)
}

/// Recover a pre-existing deterministic temp: verified marker reuse when
/// the leftover is provably ours (see [`reuse_verified_temp`]), otherwise
/// quarantine the existing path aside and create a fresh exclusive temp.
fn recover_existing_temp(
    path: &Path,
    temp_path: &Path,
) -> Result<(PathBuf, std::fs::File), PairingError> {
    match reuse_verified_temp(temp_path) {
        Ok(reused) => Ok(reused),
        Err(_) => quarantine_temp_aside(path, temp_path),
    }
}

/// Rename the existing temp path itself (never its target: renaming a
/// symlink or hard link moves that directory entry only) to the
/// deterministic stale name, then create a fresh exclusive temp. A
/// failure fails closed; the next save retries the same recovery.
fn quarantine_temp_aside(
    path: &Path,
    temp_path: &Path,
) -> Result<(PathBuf, std::fs::File), PairingError> {
    let stale_path = suffixed_path(path, TEMP_STALE_SUFFIX);
    std::fs::rename(temp_path, &stale_path).map_err(|_| PairingError::PersistFailed)?;
    create_new_temp(temp_path)
        .map(|temp| (temp_path.to_path_buf(), temp))
        .map_err(|_| PairingError::PersistFailed)
}

/// Verified reuse of a leftover deterministic temp (see
/// [`create_target_temp`]): the path must not be a symlink, must be a
/// regular file, and its entire content must be the truncate-on-failure
/// ownership marker a previous attempt of this software left — only then
/// is it truncated to zero and handed out for reuse. Anything else (a
/// crash leftover, a pre-planted symlink/hard link, foreign content) is
/// rejected here and quarantine-renamed aside by the caller instead —
/// never truncated through.
fn reuse_verified_temp(temp_path: &Path) -> Result<(PathBuf, std::fs::File), PairingError> {
    use std::io::Read;
    // Single no-follow open (sec1): a symlink/junction swapped in at
    // this path — before or during the attempt — opens as the link
    // itself and is rejected from the handle metadata, never followed;
    // there is no symlink_metadata-then-open window to race.
    let mut file = open_temp_no_follow(temp_path)?;
    verify_temp_handle(&file)?;
    let meta = file.metadata().map_err(|_| PairingError::PersistFailed)?;
    if !meta.file_type().is_file() || meta.len() != TEMP_TRUNCATED_MARKER.len() as u64 {
        return Err(PairingError::PersistFailed);
    }
    let mut content = vec![0u8; TEMP_TRUNCATED_MARKER.len()];
    file.read_exact(&mut content)
        .map_err(|_| PairingError::PersistFailed)?;
    if content.as_slice() != TEMP_TRUNCATED_MARKER {
        return Err(PairingError::PersistFailed);
    }
    // Re-verify from the same open handle before truncating to zero
    // for reuse (no stale tail survives into the next rename).
    truncate_temp_to_zero(&mut file)?;
    Ok((temp_path.to_path_buf(), file))
}

/// Write `bytes` to `temp`, flush, and sync it to disk.
fn write_and_sync_temp(temp: &mut std::fs::File, bytes: &[u8]) -> Result<(), PairingError> {
    temp.write_all(bytes)
        .map_err(|_| PairingError::PersistFailed)?;
    temp.flush().map_err(|_| PairingError::PersistFailed)?;
    temp.sync_all().map_err(|_| PairingError::PersistFailed)
}

/// Atomically rename the synced temp file over `path`.
fn rename_into_place(temp_path: &Path, path: &Path) -> Result<(), PairingError> {
    std::fs::rename(temp_path, path).map_err(|_| PairingError::PersistFailed)
}

// Test seam (round-13 #3): the next `random_hex` calls on THIS thread
// fail with `RandomUnavailable` while the counter is armed, so error
// propagation from ID generation can be exercised deterministically.
// Thread-local so parallel tests never steal each other's injected
// failures; always zero in production wiring.
#[cfg(test)]
thread_local! {
    static INJECTED_RANDOM_FAILURES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Arm the `random_hex` failure seam.
#[cfg(test)]
pub(crate) fn inject_random_hex_failures(count: u32) {
    INJECTED_RANDOM_FAILURES.with(|failures| failures.set(count));
}

pub(crate) fn random_hex(bytes: usize) -> Result<String, PairingError> {
    #[cfg(test)]
    {
        let injected = INJECTED_RANDOM_FAILURES.with(|failures| {
            let remaining = failures.get();
            if remaining > 0 {
                failures.set(remaining - 1);
            }
            remaining
        });
        if injected > 0 {
            return Err(PairingError::RandomUnavailable);
        }
    }
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| PairingError::RandomUnavailable)?;
    Ok(hex::encode(buf))
}

/// Whether every root in `roots` sits at-or-under some envelope root
/// (#199 authority check): segment-aware, case-insensitive, using the
/// same lexical canonicalization as the core path policy. Any root or
/// envelope entry that does not parse fails closed (not covered).
fn roots_covered_by_envelope(envelope: &[String], roots: &[String]) -> bool {
    let parsed_envelope: Vec<sweeper_core::paths::CanonicalPath> = envelope
        .iter()
        .map(|entry| sweeper_core::paths::CanonicalPath::parse_lexical(entry))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default();
    if envelope.len() != parsed_envelope.len() {
        return false;
    }
    roots.iter().all(|root| {
        let Ok(root) = sweeper_core::paths::CanonicalPath::parse_lexical(root) else {
            return false;
        };
        parsed_envelope
            .iter()
            .any(|consented| consented.is_self_or_ancestor_of(&root))
    })
}

/// Normalize grant labels (#195): trim, ASCII-lowercase, drop empties,
/// dedupe, sort — so grants compare deterministically everywhere.
pub(crate) fn normalize_grant_labels(labels: &[String]) -> Vec<String> {
    let mut normalized: Vec<String> = labels
        .iter()
        .map(|label| label.trim().to_ascii_lowercase())
        .filter(|label| !label.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    normalized
}

pub(crate) fn hash_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// Length-aware constant-time equality for same-format hex digests.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    #[test]
    fn configured_state_path_prefers_non_empty_absolute_override() {
        let absolute = std::env::temp_dir().join("override-state.json");
        let resolved = resolve_state_path(
            Some(absolute.as_os_str().to_os_string()),
            Some(std::ffi::OsString::from("appdata")),
        );
        assert_eq!(resolved, Some(absolute));
    }

    #[test]
    fn configured_state_path_rejects_relative_override_without_fallback() {
        let resolved = resolve_state_path(
            Some(std::ffi::OsString::from("relative-state.json")),
            Some(std::ffi::OsString::from("appdata")),
        );
        assert_eq!(resolved, None);
    }

    #[test]
    fn configured_state_path_empty_override_falls_back_to_appdata() {
        let appdata = std::env::temp_dir().join("appdata");
        let resolved = resolve_state_path(
            Some(std::ffi::OsString::new()),
            Some(appdata.as_os_str().to_os_string()),
        );
        assert_eq!(
            resolved,
            Some(appdata.join("Sweeper").join("daemon-state.json"))
        );
    }

    #[test]
    fn configured_state_path_rejects_relative_appdata_without_fallback() {
        // A relative APPDATA would otherwise yield a working-directory-
        // relative default path, letting GUI and daemon silently diverge
        // onto different stores when started from different directories.
        assert_eq!(
            resolve_state_path(None, Some(std::ffi::OsString::from("appdata"))),
            None
        );
        assert_eq!(
            resolve_state_path(
                Some(std::ffi::OsString::new()),
                Some(std::ffi::OsString::from("appdata")),
            ),
            None
        );
    }

    #[test]
    fn configured_state_path_rejects_empty_appdata_without_fallback() {
        assert_eq!(
            resolve_state_path(None, Some(std::ffi::OsString::new())),
            None
        );
    }

    #[test]
    fn configured_state_path_without_any_source_is_none() {
        assert_eq!(resolve_state_path(None, None), None);
        assert_eq!(
            resolve_state_path(Some(std::ffi::OsString::new()), None),
            None
        );
    }

    /// Clock probe for the inside-lock sampling cases: returns the flag
    /// the test asserts on plus a clock that sets it and yields `at`.
    fn sampling_clock(at: u64) -> (std::sync::Arc<AtomicBool>, impl Fn() -> u64) {
        let sampled = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&sampled);
        (sampled, move || {
            flag.store(true, Ordering::SeqCst);
            at
        })
    }

    #[test]
    fn redeem_samples_clock_inside_lock_and_rejects_past_expiry() {
        let store = PairingStore::new_in_memory();
        let (_, code) = store.create("Host", || 1_000).expect("create pairing");
        // Expiry is creation (1_000) + TTL (600) = 1_600; the lock wait
        // carried the transaction to 1_601.
        let (sampled, clock) = sampling_clock(1_601);
        let result = store.redeem(&code, clock, None);
        assert!(result.is_err());
        assert_eq!(result.err(), Some(PairingError::CodeInvalid));
        assert!(sampled.load(Ordering::SeqCst), "clock sampled by redeem");
    }

    #[test]
    fn granted_roots_and_projects_round_trip_through_authentication() {
        let store = PairingStore::new_in_memory();
        let (summary, code) = store.create("Host", || 1_000).expect("create pairing");
        let redeemed = store.redeem(&code, || 1_100, None).expect("redeem");
        assert!(
            redeemed.granted_roots.is_empty(),
            "legacy default is unrestricted"
        );
        store
            .set_grants(SetGrantsParams {
                pairing_id: &summary.pairing_id,
                granted_roots: &[" Full ".to_string(), "USER-TEMP".to_string()],
                granted_projects: &["Proj-X".to_string()],
                now: 1_200,
            })
            .expect("set grants");
        let authenticated = store
            .authenticate(&redeemed.credential, None)
            .expect("authenticate");
        assert_eq!(authenticated.granted_roots, vec!["full", "user-temp"]);
        assert_eq!(authenticated.granted_projects, vec!["proj-x"]);
        assert_eq!(
            store
                .set_grants(SetGrantsParams {
                    pairing_id: "no-such-pairing",
                    granted_roots: &["full".to_string()],
                    granted_projects: &[],
                    now: 1_300,
                })
                .err(),
            Some(PairingError::NotFound)
        );
    }

    /// Planted-temp arrangement shared by the temp-recovery and
    /// quarantine cases below: `Leftover` writes the bytes at the
    /// deterministic temp name (crash leftovers, empty marker-failed
    /// temps); `SymlinkVictim` writes the bytes to `victim.txt` and
    /// plants a symlink at the temp name pointing at the victim.
    enum TempPlant<'a> {
        Leftover(&'a [u8]),
        SymlinkVictim(&'a [u8]),
    }

    struct PlantedTemp {
        // Kept alive for the duration of the case so the planted
        // paths remain valid; `_dir` marks the field intentionally
        // unread beyond its lifetime.
        _dir: tempfile::TempDir,
        state_path: PathBuf,
        victim_path: Option<PathBuf>,
    }

    /// Returns `None` only when the platform refuses the symlink for
    /// lack of privilege; callers then skip the case, as before.
    fn plant_temp(dir: tempfile::TempDir, plant: TempPlant<'_>) -> Option<PlantedTemp> {
        let state_path = dir.path().join("state.json");
        let temp_path = suffixed_path(&state_path, TEMP_SUFFIX);
        let victim_path = match plant {
            TempPlant::Leftover(contents) => {
                std::fs::write(&temp_path, contents).expect("plant temp leftover");
                None
            }
            TempPlant::SymlinkVictim(contents) => {
                let victim_path = dir.path().join("victim.txt");
                std::fs::write(&victim_path, contents).expect("write victim");
                match sweeper_testkit::create_file_symlink(&temp_path, &victim_path) {
                    Ok(()) => Some(victim_path),
                    Err(e) => {
                        let msg = e.to_string().to_lowercase();
                        if msg.contains("privilege") || msg.contains("permission") {
                            eprintln!("skipping symlink plant test (insufficient privilege): {e}");
                            return None;
                        }
                        panic!("create symlink plant failed: {e}");
                    }
                }
            }
        };
        Some(PlantedTemp {
            _dir: dir,
            state_path,
            victim_path,
        })
    }

    fn persist_past_plant(planted: &PlantedTemp) {
        persist_text(&planted.state_path, "recovered state")
            .expect("save recovers past planted temp");
    }

    fn assert_recovered_state(state_path: &Path) {
        assert_eq!(
            std::fs::read_to_string(state_path).expect("target readable"),
            "recovered state"
        );
    }

    fn assert_file_bytes(path: &Path, expected: &[u8], message: &str) {
        assert_eq!(
            std::fs::read(path).expect("file readable").as_slice(),
            expected,
            "{message}"
        );
    }

    fn assert_quarantined_bytes(state_path: &Path, expected: &[u8], message: &str) {
        let stale_path = suffixed_path(state_path, TEMP_STALE_SUFFIX);
        assert_file_bytes(&stale_path, expected, message);
    }

    fn assert_quarantined_symlink(state_path: &Path, message: &str) {
        let stale_path = suffixed_path(state_path, TEMP_STALE_SUFFIX);
        assert!(
            std::fs::symlink_metadata(&stale_path)
                .expect("quarantined link exists")
                .file_type()
                .is_symlink(),
            "{message}"
        );
    }

    /// Shared tail of the crash-leftover recovery cases: the save past
    /// the plant recovers the target state and quarantines the leftover
    /// bytes aside intact.
    fn assert_leftover_quarantined(planted: &PlantedTemp, expected: &[u8], message: &str) {
        assert_recovered_state(&planted.state_path);
        assert_quarantined_bytes(&planted.state_path, expected, message);
    }

    /// Shared tail of the symlink-plant cases: the victim bytes are
    /// untouched, the target state is recovered, and the link itself
    /// (not its target) is quarantined aside.
    fn assert_symlink_plant_quarantined(
        planted: &PlantedTemp,
        expected_victim: &[u8],
        victim_message: &str,
        quarantine_message: &str,
    ) {
        let victim_path = planted
            .victim_path
            .as_deref()
            .expect("symlink victim planted");
        assert_file_bytes(victim_path, expected_victim, victim_message);
        assert_recovered_state(&planted.state_path);
        assert_quarantined_symlink(&planted.state_path, quarantine_message);
    }

    /// Paths of the deterministic per-target temp files beside a
    /// `state.json` in `dir` (failed-save reuse accounting).
    fn temp_files_in(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .expect("dir readable")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("state.json.tmp"))
            })
            .collect()
    }

    /// A stale-content file in a fresh tempdir, returned with the dir
    /// so callers keep it alive for the case (checked-marker tests).
    fn stale_temp_file(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("temp.bin");
        std::fs::write(&path, contents).expect("write stale temp");
        (dir, path)
    }

    #[test]
    fn persist_does_not_truncate_through_planted_predictable_temp_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let victim_path = dir.path().join("victim.txt");
        std::fs::write(&victim_path, "VICTIM-MUST-SURVIVE").expect("write victim");
        // Plant a hard link at the deterministic temp name: a save that
        // truncates through that name would destroy the victim. The save
        // must instead quarantine-rename the planted link path itself
        // aside and write a fresh exclusive temp, leaving the victim
        // (and the quarantined other link) untouched.
        let planted = suffixed_path(&state_path, TEMP_SUFFIX);
        std::fs::hard_link(&victim_path, &planted).expect("plant hard link at temp name");

        persist_json(&state_path, &DaemonState::default()).expect("persist succeeds");

        assert_file_bytes(
            &victim_path,
            b"VICTIM-MUST-SURVIVE",
            "atomic save must never truncate through a pre-planted temp path",
        );
        assert_quarantined_bytes(
            &state_path,
            b"VICTIM-MUST-SURVIVE",
            "quarantine moves the planted link path itself; its content is untouched",
        );
        let saved: DaemonState =
            serde_json::from_str(&std::fs::read_to_string(&state_path).expect("state readable"))
                .expect("state parses");
        assert!(saved.pairings.is_empty());
    }

    /// Crash leftover: the temp was fully written and synced but the
    /// process died before the rename, so it holds complete JSON rather
    /// than the truncate-on-failure marker. The next save must recover
    /// (quarantine the leftover aside, then write fresh) instead of
    /// failing closed forever — including startup recovery persisting
    /// `Interrupted`, which otherwise exits the daemon on every launch.
    #[test]
    fn persist_recovers_from_synced_json_crash_leftover_temp() {
        let leftover = "{\"pairings\": [], \"audit\": []}";
        let planted = plant_temp(
            tempfile::tempdir().expect("tempdir"),
            TempPlant::Leftover(leftover.as_bytes()),
        )
        .expect("plant synced-JSON crash leftover");

        persist_past_plant(&planted);

        assert_leftover_quarantined(
            &planted,
            leftover.as_bytes(),
            "crash leftover is quarantined aside intact, never truncated through",
        );
        let temp_path = suffixed_path(&planted.state_path, TEMP_SUFFIX);
        assert!(
            !temp_path.exists(),
            "successful save renames its fresh temp into place: {temp_path:?}"
        );
    }

    /// Crash leftover variant: a partially written garbage temp (crash
    /// mid-write) likewise must not deadlock every subsequent save.
    #[test]
    fn persist_recovers_from_partial_garbage_crash_leftover_temp() {
        let garbage: &[u8] = b"\xff\xfe partial-write-garbage";
        let planted = plant_temp(
            tempfile::tempdir().expect("tempdir"),
            TempPlant::Leftover(garbage),
        )
        .expect("plant partial-garbage crash leftover");

        persist_past_plant(&planted);

        assert_leftover_quarantined(
            &planted,
            garbage,
            "garbage leftover is quarantined aside intact",
        );
    }

    /// A symlink planted at the deterministic temp name must never be
    /// followed or truncated through: the save quarantines the link path
    /// itself aside (the link, not its target) and writes fresh, leaving
    /// the link target's content untouched.
    #[test]
    fn persist_quarantines_symlink_plant_without_touching_target() {
        let Some(planted) = plant_temp(
            tempfile::tempdir().expect("tempdir"),
            TempPlant::SymlinkVictim(b"VICTIM-MUST-SURVIVE"),
        ) else {
            return;
        };

        persist_past_plant(&planted);

        assert_symlink_plant_quarantined(
            &planted,
            b"VICTIM-MUST-SURVIVE",
            "symlink target must never be truncated or written through",
            "quarantine moves the symlink itself aside, not its target",
        );
    }

    /// Junction-plant variant of the symlink case (Windows junctions need
    /// no privilege, unlike file symlinks): the save quarantines the
    /// junction path itself and never writes through it into the target
    /// directory.
    #[cfg(windows)]
    #[test]
    fn persist_quarantines_junction_plant_without_touching_target_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("state.json");
        let victim_dir = dir.path().join("victim-dir");
        std::fs::create_dir(&victim_dir).expect("victim dir");
        let victim_path = victim_dir.join("victim.txt");
        std::fs::write(&victim_path, "VICTIM-MUST-SURVIVE").expect("write victim");
        let temp_path = suffixed_path(&state_path, TEMP_SUFFIX);
        sweeper_testkit::create_junction(&temp_path, &victim_dir).expect("plant junction");

        persist_text(&state_path, "recovered state").expect("save succeeds past junction plant");

        assert_file_bytes(
            &victim_path,
            b"VICTIM-MUST-SURVIVE",
            "junction target directory must never be written through",
        );
        assert_recovered_state(&state_path);
        assert_quarantined_symlink(&state_path, "quarantine moves the junction itself aside");
    }

    /// Failed saves must not accumulate temp files (#193 CR): the temp name
    /// is deterministic per target, so retries reuse (and truncate) the
    /// same temp instead of leaving one complete copy per failed attempt.
    /// The rename is induced to fail by making the destination a directory;
    /// a later successful save to the freed destination leaves no temp.
    #[test]
    fn failed_persist_retries_reuse_one_truncated_temp_per_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("state.json");
        std::fs::create_dir(&target).expect("destination is a directory");

        for _ in 0..3 {
            assert_eq!(
                persist_text(&target, "complete new state").err(),
                Some(PairingError::PersistFailed),
                "rename over a directory must fail"
            );
        }
        let temps = temp_files_in(dir.path());
        assert!(
            temps.len() <= 1,
            "retries must reuse a single per-target temp, found {temps:?}"
        );
        if let Some(temp) = temps.first() {
            // Truncate-on-failure leaves only the ownership marker: no
            // complete copy of the failed state survives to accumulate.
            let content = std::fs::read(temp).expect("temp readable");
            assert_eq!(
                content.as_slice(),
                TEMP_TRUNCATED_MARKER,
                "failed attempt must truncate its temp to the marker: {temp:?}"
            );
        }

        // Free the destination (rename the directory aside — Gate A bans
        // removal calls in this crate): the next save succeeds atomically
        // and leaves no temp behind.
        let stash = dir.path().join("state-dir-stash");
        std::fs::rename(&target, &stash).expect("rename destination dir aside");
        persist_text(&target, "complete new state").expect("persist succeeds once freed");
        assert_eq!(
            std::fs::read_to_string(&target).expect("target readable"),
            "complete new state"
        );
        let leftovers = temp_files_in(dir.path());
        assert!(
            leftovers.is_empty(),
            "successful save leaves no temp: {leftovers:?}"
        );
    }

    /// Checked marker (sec1): a marker write that cannot complete on
    /// the OPEN handle (here a read-only handle: truncate refused)
    /// must fail closed with `PersistFailed` instead of silently
    /// leaving an unmarked temp — and must not have touched the file.
    /// The next save recovers from such a non-marker temp via
    /// quarantine (see `persist_recovers_from_empty_temp_...`).
    #[test]
    fn mark_temp_truncated_fails_closed_on_unwritable_handle() {
        let (_dir, path) = stale_temp_file("stale-content");
        let mut read_only = OpenOptions::new()
            .read(true)
            .open(&path)
            .expect("open read-only handle");

        assert_eq!(
            mark_temp_truncated(&mut read_only).err(),
            Some(PairingError::PersistFailed),
            "unwritable handle must fail the checked marker closed"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("temp readable"),
            "stale-content",
            "failed marker must not have truncated the file"
        );
    }

    /// Checked marker happy path (sec1): on a writable handle the
    /// truncate-and-mark leaves exactly the ownership marker, synced
    /// through the same handle the caller keeps for reuse.
    #[test]
    fn mark_temp_truncated_leaves_checked_marker_on_writable_handle() {
        let (_dir, path) = stale_temp_file("stale-content-longer-than-marker");
        let mut writable = OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open writable handle");

        mark_temp_truncated(&mut writable).expect("checked marker succeeds");

        assert_eq!(
            std::fs::read(&path).expect("temp readable").as_slice(),
            TEMP_TRUNCATED_MARKER,
            "only the ownership marker remains"
        );
    }

    /// A symlink planted at the temp name whose victim content happens
    /// to be exactly the ownership marker must still never be truncated
    /// through on the reuse path: the save quarantines the link aside
    /// and the victim (marker bytes and all) stays untouched.
    #[test]
    fn persist_does_not_truncate_through_marker_content_symlink_plant() {
        let Some(planted) = plant_temp(
            tempfile::tempdir().expect("tempdir"),
            TempPlant::SymlinkVictim(TEMP_TRUNCATED_MARKER),
        ) else {
            return;
        };

        persist_past_plant(&planted);

        assert_symlink_plant_quarantined(
            &planted,
            TEMP_TRUNCATED_MARKER,
            "marker-content victim must never be truncated through the planted link",
            "quarantine moves the symlink itself aside",
        );
    }

    /// Marker-write failure state (sec1): a previous attempt truncated
    /// its temp but the marker write itself failed, leaving an EMPTY
    /// temp. That state must not brick later saves: reuse verification
    /// rejects it and quarantine recovery writes fresh.
    #[test]
    fn persist_recovers_from_empty_temp_left_by_failed_marker_write() {
        let planted = plant_temp(
            tempfile::tempdir().expect("tempdir"),
            TempPlant::Leftover(b""),
        )
        .expect("plant empty marker-failed temp");

        persist_past_plant(&planted);

        assert_leftover_quarantined(&planted, b"", "empty temp is quarantined aside intact");
    }

    fn assert_unconfigured_create_list_revoke_fail_closed(store: &PairingStore) {
        assert_eq!(
            store.create("Host", || 1_000).err(),
            Some(PairingError::PersistFailed),
            "create on an unconfigured store must fail closed"
        );
        assert_eq!(
            store.list(1_000).err(),
            Some(PairingError::PersistFailed),
            "list on an unconfigured store must fail closed"
        );
        assert_eq!(
            store.revoke("pairing-1", 1_000).err(),
            Some(PairingError::PersistFailed),
            "revoke on an unconfigured store must fail closed"
        );
    }

    fn assert_unconfigured_redeem_authenticate_fail_closed(store: &PairingStore) {
        assert_eq!(
            store.redeem("some-code", || 1_000, None).err(),
            Some(PairingError::PersistFailed),
            "redeem on an unconfigured store must fail closed"
        );
        assert_eq!(
            store.authenticate("some-credential", None).err(),
            Some(PairingError::PersistFailed),
            "authenticate on an unconfigured store must fail closed"
        );
    }

    #[test]
    fn unconfigured_store_fails_closed_on_every_operation() {
        let store = PairingStore::unconfigured();
        assert_unconfigured_create_list_revoke_fail_closed(&store);
        assert_unconfigured_redeem_authenticate_fail_closed(&store);
    }

    #[test]
    fn create_samples_clock_inside_lock_for_expiry_and_created_at() {
        let store = PairingStore::new_in_memory();
        // Lock contention carried creation to the sampled instant;
        // expiry must be measured from there, not a pre-lock sample.
        let (sampled, clock) = sampling_clock(2_000);
        let (summary, _code) = store.create("Host", clock).expect("create pairing");
        assert!(sampled.load(Ordering::SeqCst), "clock sampled by create");
        assert_eq!(
            summary.expires_at_unix_secs, 2_600,
            "expiry = inside-clock + TTL"
        );

        let listed = store.list(2_000).expect("list at creation");
        assert_eq!(listed[0].created_at_unix_secs.0, 2_000);
        assert_eq!(listed[0].expires_at_unix_secs.map(|v| v.0), Some(2_600));
        let expired = store.list(2_601).expect("list past expiry");
        assert_eq!(expired[0].status, PairingStatusDto::Expired);
    }

    #[test]
    fn acquire_file_lock_fails_closed_within_bound_when_lock_is_held() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let holder = locked_holder_for(&state_path);

        // A separate handle attempting either lock mode while the exclusive
        // holder lives must fail closed within the bound — never hang.
        for exclusive in [true, false] {
            let started = Instant::now();
            let result = acquire_file_lock_until(
                &state_path,
                exclusive,
                Instant::now() + Duration::from_millis(250),
            );
            let elapsed = started.elapsed();
            assert_eq!(
                result.err(),
                Some(PairingError::PersistFailed),
                "contended lock must fail closed (exclusive={exclusive})"
            );
            assert!(
                elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(5),
                "contended lock must retry until its bound, not hang (exclusive={exclusive}): {elapsed:?}"
            );
        }

        // Releasing the holder lets acquisition succeed again promptly.
        drop(holder);
        assert!(
            acquire_file_lock_until(&state_path, true, Instant::now() + Duration::from_secs(2))
                .is_ok(),
            "lock must be acquirable once the holder releases it"
        );

        // Shared/exclusive distinction is preserved: a shared holder admits
        // another shared lock but blocks an exclusive one.
        let _shared_holder = lock_holder_for(&state_path, false);
        assert!(
            acquire_file_lock_until(
                &state_path,
                false,
                Instant::now() + Duration::from_millis(250)
            )
            .is_ok(),
            "shared lock must admit a concurrent shared lock"
        );
        assert_eq!(
            acquire_file_lock_until(
                &state_path,
                true,
                Instant::now() + Duration::from_millis(250)
            )
            .err(),
            Some(PairingError::PersistFailed),
            "exclusive lock must be blocked by a shared holder"
        );
    }

    /// Controlled clock/sleep seam for lock-acquisition deadline tests:
    /// `sleep` advances the fake `now` by the requested duration (no real
    /// waiting, no parent-thread timing races) and releases the holder
    /// lock the first time a sleep reaches `release_at` — i.e. *inside*
    /// that sleep, exactly where a real holder release would land.
    struct FakeLockClock {
        now: Mutex<Instant>,
        holder: Mutex<Option<std::fs::File>>,
        release_at: Instant,
    }

    impl FakeLockClock {
        fn now(&self) -> Instant {
            *self.now.lock().expect("fake clock lock")
        }

        fn sleep(&self, duration: Duration) {
            let target = self.now() + duration;
            if target >= self.release_at {
                let holder = self.holder.lock().expect("fake clock holder lock").take();
                drop(holder);
            }
            *self.now.lock().expect("fake clock lock") = target;
        }

        fn holder_released(&self) -> bool {
            self.holder
                .lock()
                .expect("fake clock holder lock")
                .is_none()
        }
    }

    /// Fake clock starting at `start` whose holder releases once a
    /// sleep reaches `start + release_offset` (seam deadline cases).
    fn fake_lock_clock_for(
        state_path: &Path,
        start: Instant,
        release_offset: Duration,
    ) -> std::sync::Arc<FakeLockClock> {
        std::sync::Arc::new(FakeLockClock {
            now: Mutex::new(start),
            holder: Mutex::new(Some(locked_holder_for(state_path))),
            release_at: start + release_offset,
        })
    }

    fn lock_holder_for(state_path: &Path, exclusive: bool) -> std::fs::File {
        use fs2::FileExt;
        let lock_path = suffixed_path(state_path, ".lock");
        let holder = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file");
        if exclusive {
            holder
                .lock_exclusive()
                .expect("holder takes exclusive lock");
        } else {
            holder.lock_shared().expect("holder takes shared lock");
        }
        holder
    }

    fn locked_holder_for(state_path: &Path) -> std::fs::File {
        lock_holder_for(state_path, true)
    }

    /// Spawn the seam waiter shared by the two fake-clock deadline
    /// cases: a thread running `acquire_file_lock_until_with_seam`
    /// (exclusive) against `state_path` with `clock`'s fake now/sleep.
    fn spawn_seam_waiter(
        state_path: PathBuf,
        clock: std::sync::Arc<FakeLockClock>,
        deadline: Instant,
    ) -> std::thread::JoinHandle<Result<std::fs::File, PairingError>> {
        let waiter_clock = std::sync::Arc::clone(&clock);
        let sleep_clock = std::sync::Arc::clone(&clock);
        std::thread::spawn(move || {
            let now_fn = move || waiter_clock.now();
            let sleep_fn = move |duration| sleep_clock.sleep(duration);
            acquire_file_lock_until_with_seam(LockAcquireSeam {
                path: &state_path,
                exclusive: true,
                deadline,
                now: &now_fn,
                sleep: &sleep_fn,
            })
        })
    }

    /// A lock that becomes available during the waiter's final sleep (just
    /// before its deadline) must NOT be handed out after the deadline: the
    /// retry loop checks the deadline before each attempt and immediately
    /// after acquisition, releasing a too-late lock. Deterministic via
    /// the fake clock seam: the holder releases at fake +190 ms, inside
    /// the final sleep (fake +175 ms to the +200 ms deadline), so the
    /// waiter's first possibly-successful attempt lands at/after the
    /// deadline regardless of thread scheduling — no real-time sleeps.
    #[test]
    fn lock_freed_inside_final_sleep_is_not_acquired_past_deadline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let start = Instant::now();
        let clock = fake_lock_clock_for(&state_path, start, Duration::from_millis(190));

        let deadline = start + Duration::from_millis(200);
        let waiter = spawn_seam_waiter(state_path.clone(), std::sync::Arc::clone(&clock), deadline);

        let result = waiter.join().expect("waiter thread joins");
        assert!(
            clock.holder_released(),
            "seam sleep must have released the holder inside the final sleep"
        );
        assert_eq!(
            result.err(),
            Some(PairingError::PersistFailed),
            "lock freed inside the final sleep must not be acquired past the deadline"
        );
        // The rejected acquisition released the lock: it is usable again.
        assert!(
            acquire_file_lock_until(&state_path, true, Instant::now() + Duration::from_secs(2))
                .is_ok(),
            "lock must be acquirable after the too-late acquisition was released"
        );
    }

    /// Control for the seam test above: the same controlled release,
    /// placed well before the deadline (fake +40 ms, inside the
    /// +25 ms to +50 ms sleep), MUST be acquired successfully — proving
    /// the seam test's failure comes from the deadline, not the seam.
    #[test]
    fn lock_freed_before_deadline_is_acquired_with_seam() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let start = Instant::now();
        let clock = fake_lock_clock_for(&state_path, start, Duration::from_millis(40));

        let deadline = start + Duration::from_millis(200);
        let waiter = spawn_seam_waiter(state_path.clone(), std::sync::Arc::clone(&clock), deadline);

        let acquired = waiter
            .join()
            .expect("waiter thread joins")
            .expect("lock freed before the deadline must be acquired");
        assert!(
            clock.holder_released(),
            "seam sleep must have released the holder before the deadline"
        );
        // The control really holds the lock: a real-clock waiter fails
        // closed quickly while `acquired` lives, then succeeds after.
        assert_eq!(
            acquire_file_lock_until(
                &state_path,
                true,
                Instant::now() + Duration::from_millis(120),
            )
            .err(),
            Some(PairingError::PersistFailed),
            "control acquisition must actually hold the exclusive lock"
        );
        drop(acquired);
        assert!(
            acquire_file_lock_until(&state_path, true, Instant::now() + Duration::from_secs(2))
                .is_ok(),
            "lock must be acquirable after the control holder is dropped"
        );
    }

    #[test]
    fn redeem_and_authenticate_fail_promptly_when_lock_deadline_expired() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let store = PairingStore::with_path(state_path.clone());
        let (_, code) = store
            .create("Deadline Host", || 1_000)
            .expect("create pairing");

        // Hold the exclusive interprocess lock, as a wedged GUI process
        // would: any further acquisition must wait on the caller's bound.
        let holder = locked_holder_for(&state_path);

        // Already-expired deadline: immediate PersistFailed, never a fresh
        // full lock timeout (the daemon connection deadline has passed).
        let expired = Instant::now() - Duration::from_secs(1);
        let started = Instant::now();
        assert_eq!(
            store.redeem(&code, || 1_000, Some(expired)).err(),
            Some(PairingError::PersistFailed),
            "redeem past its deadline must fail closed"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "already-expired deadline must fail promptly, not after a fresh lock wait: {:?}",
            started.elapsed()
        );

        // Near-expired deadline (50 ms of budget left) under the held lock:
        // bounded by the remaining budget, not restarted at the full
        // file-lock timeout.
        let near_expired = Instant::now() + Duration::from_millis(50);
        let started = Instant::now();
        assert_eq!(
            store
                .authenticate("some-credential", Some(near_expired))
                .err(),
            Some(PairingError::PersistFailed),
            "authenticate past its deadline must fail closed"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "near-expired deadline must fail promptly under a held lock: {:?}",
            started.elapsed()
        );

        // Normal paths are unaffected once the holder releases: a future
        // deadline redeems and authenticates, and the GUI-style no-deadline
        // form (fresh bounded wait) works too.
        drop(holder);
        let future = Instant::now() + Duration::from_secs(10);
        let redeemed = store
            .redeem(&code, || 1_000, Some(future))
            .expect("redeem with a future deadline");
        assert!(
            store
                .authenticate(&redeemed.credential, Some(future))
                .is_ok(),
            "authenticate with a future deadline must succeed"
        );
        assert!(
            store.authenticate(&redeemed.credential, None).is_ok(),
            "authenticate without a caller deadline must succeed"
        );
    }

    #[test]
    fn failed_denial_audit_is_retained_and_flushed_after_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PairingStore::with_path(dir.path().join("daemon-state.json"));
        let (summary, _code) = store.create("Host", || 1_000).expect("create pairing");

        // An already-expired deadline fails the audit persist: the
        // event must be retained (not discarded) and absent from the
        // persisted trail until a later flush recovers it exactly once.
        let expired = Instant::now() - Duration::from_secs(1);
        store.audit_agent_settings_denial(RecordDenialParams {
            pairing_id: &summary.pairing_id,
            event: "agent_roots_denied_scope",
            now: 1_200,
            lock_deadline: Some(expired),
        });
        assert_eq!(
            store.retained_denial_count(),
            1,
            "failed denial audit is retained for retry"
        );
        assert!(
            store
                .audit_event_names(&summary.pairing_id)
                .iter()
                .all(|event| event != "agent_roots_denied_scope"),
            "unpersisted denial is not yet in the trail: {:?}",
            store.audit_event_names(&summary.pairing_id)
        );

        let flushed = store.flush_retained_denials(None);
        assert_eq!(flushed, 1, "retained denial flushes after recovery");
        assert_eq!(store.retained_denial_count(), 0, "queue drains on flush");
        let events = store.audit_event_names(&summary.pairing_id);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.as_str() == "agent_roots_denied_scope")
                .count(),
            1,
            "recovered denial is audited exactly once: {events:?}"
        );
        // A second flush records nothing more (no duplicates).
        assert_eq!(store.flush_retained_denials(None), 0);
    }

    #[test]
    fn identical_denials_from_distinct_attempts_are_both_retained() {
        // Regression: two separate denials in the same second (e.g. an
        // MCP batch sharing one deadline) must not dedupe into one
        // retained event — dedupe is by attempt identity, not fields.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PairingStore::with_path(dir.path().join("daemon-state.json"));
        let (summary, _code) = store.create("Host", || 1_000).expect("create pairing");
        let expired = Instant::now() - Duration::from_secs(1);
        for _ in 0..2 {
            store.audit_agent_settings_denial(RecordDenialParams {
                pairing_id: &summary.pairing_id,
                event: "agent_roots_denied_scope",
                now: 1_200,
                lock_deadline: Some(expired),
            });
        }
        assert_eq!(
            store.retained_denial_count(),
            2,
            "both distinct attempts are retained despite identical fields"
        );
        assert_eq!(store.flush_retained_denials(None), 2);
        let events = store.audit_event_names(&summary.pairing_id);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.as_str() == "agent_roots_denied_scope")
                .count(),
            2,
            "recovery records both attempts exactly once: {events:?}"
        );
    }

    /// Fixture for `concurrent_flush_persists_each_retained_denial_exactly_once`:
    /// a file-backed store whose `_dir` guard keeps the state file alive.
    struct ConcurrentFlushFixture {
        _dir: tempfile::TempDir,
        state_path: PathBuf,
        store: std::sync::Arc<PairingStore>,
        pairing_id: String,
        expired: Instant,
    }

    fn arrange_concurrent_flush() -> ConcurrentFlushFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let state_path = dir.path().join("daemon-state.json");
        let store = std::sync::Arc::new(PairingStore::with_path(state_path.clone()));
        let (summary, _code) = store.create("Host", || 1_000).expect("create pairing");
        ConcurrentFlushFixture {
            _dir: dir,
            state_path,
            store,
            pairing_id: summary.pairing_id,
            expired: Instant::now() - Duration::from_secs(1),
        }
    }

    fn retain_expired_denial(fixture: &ConcurrentFlushFixture, now: u64) {
        fixture
            .store
            .audit_agent_settings_denial(RecordDenialParams {
                pairing_id: &fixture.pairing_id,
                event: "agent_roots_denied_scope",
                now,
                lock_deadline: Some(fixture.expired),
            });
    }

    /// Retain a denial observed while the file lock is held by
    /// another holder, stamped `Available(0)` — the shape the
    /// in-transaction retention path produces (generation read from
    /// the loaded state under the lock). Going through
    /// `audit_agent_settings_denial` here would capture an
    /// `Unavailable` stamp (the bounded read cannot acquire the held
    /// lock), and an unavailable stamp fails closed at replay by
    /// design (#201 round 4) — these ordering tests exercise flush
    /// claim/requeue order, not stamp capture.
    fn retain_blocked_denial(fixture: &ConcurrentFlushFixture, now: u64) {
        fixture.store.retain_denial_if_absent(&RetainedDenial {
            attempt_id: fixture.store.next_denial_attempt_id(),
            pairing_id: fixture.pairing_id.clone(),
            event: "agent_roots_denied_scope".to_string(),
            now,
            clear_generation: ClearGenerationStamp::Available(0),
        });
    }

    fn scope_denial_timestamps(fixture: &ConcurrentFlushFixture) -> Vec<u64> {
        fixture
            .store
            .with_locked_state(false, None, |state| {
                (
                    Ok(state
                        .audit
                        .iter()
                        .filter(|event| {
                            event.pairing_id == fixture.pairing_id
                                && event.event == "agent_roots_denied_scope"
                        })
                        .map(|event| event.ts_unix_secs)
                        .collect()),
                    false,
                )
            })
            .unwrap_or_default()
    }

    fn queued_denial_timestamps(fixture: &ConcurrentFlushFixture) -> Vec<u64> {
        fixture
            .store
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued
            .iter()
            .map(|denial| denial.now)
            .collect()
    }

    fn scope_denial_count(fixture: &ConcurrentFlushFixture) -> usize {
        fixture
            .store
            .audit_event_names(&fixture.pairing_id)
            .iter()
            .filter(|event| event.as_str() == "agent_roots_denied_scope")
            .count()
    }

    fn first_queued_denial(fixture: &ConcurrentFlushFixture) -> RetainedDenial {
        fixture
            .store
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued[0]
            .clone()
    }

    fn wait_until_flush_claims(fixture: &ConcurrentFlushFixture, denial: &RetainedDenial) {
        let claim_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let claimed = fixture
                .store
                .retained_denials
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .in_flight
                .contains(&denial.attempt_id);
            if claimed {
                break;
            }
            assert!(
                Instant::now() < claim_deadline,
                "flush must claim the retained attempt while blocked on the file lock"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Phase 1 setup: retain one denial, hold the file lock, and start a
    /// flush that claims the queued attempt (in-flight) and then blocks
    /// before persisting it. Returns the flusher, the lock holder, and
    /// the claimed denial.
    fn start_blocked_flush(
        fixture: &ConcurrentFlushFixture,
    ) -> (
        std::thread::JoinHandle<usize>,
        std::fs::File,
        RetainedDenial,
    ) {
        retain_expired_denial(fixture, 1_200);
        assert_eq!(fixture.store.retained_denial_count(), 1, "denial retained");
        let denial = first_queued_denial(fixture);
        let holder = locked_holder_for(&fixture.state_path);
        let flusher_store = std::sync::Arc::clone(&fixture.store);
        let flusher = std::thread::spawn(move || flusher_store.flush_retained_denials(None));
        wait_until_flush_claims(fixture, &denial);
        (flusher, holder, denial)
    }

    /// While the flush owns the attempt in-flight, a concurrent flush
    /// claims nothing and the original caller's late retain-if-absent
    /// must not queue a duplicate.
    fn assert_owned_attempt_not_claimed_or_requeued(
        fixture: &ConcurrentFlushFixture,
        denial: &RetainedDenial,
    ) {
        assert_eq!(
            fixture.store.flush_retained_denials(None),
            0,
            "concurrent flush claims no owned attempt"
        );
        fixture.store.retain_denial_if_absent(denial);
        assert_eq!(
            fixture.store.retained_denial_count(),
            0,
            "in-flight owned attempt is not re-queued by its original caller"
        );
    }

    fn assert_blocked_flush_persisted_attempt_once(
        fixture: &ConcurrentFlushFixture,
        flusher: std::thread::JoinHandle<usize>,
    ) {
        assert_eq!(
            flusher.join().expect("flusher thread joins"),
            1,
            "the owning flush persists the attempt once"
        );
        assert_eq!(
            scope_denial_count(fixture),
            1,
            "recovered denial audited once"
        );
    }

    fn finish_blocked_flush(
        fixture: &ConcurrentFlushFixture,
        holder: std::fs::File,
        flusher: std::thread::JoinHandle<usize>,
    ) {
        drop(holder);
        assert_blocked_flush_persisted_attempt_once(fixture, flusher);
        assert_eq!(fixture.store.flush_retained_denials(None), 0);
        assert_eq!(
            scope_denial_count(fixture),
            1,
            "no second copy is persisted by a later flush"
        );
    }

    fn retain_six_denials(fixture: &ConcurrentFlushFixture) {
        for _ in 0..6 {
            retain_expired_denial(fixture, 1_300);
        }
        assert_eq!(
            fixture.store.retained_denial_count(),
            6,
            "six attempts retained"
        );
    }

    fn spawn_racing_flushers(
        fixture: &ConcurrentFlushFixture,
    ) -> Vec<std::thread::JoinHandle<usize>> {
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let store = std::sync::Arc::clone(&fixture.store);
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                store.flush_retained_denials(None)
            }));
        }
        handles
    }

    fn join_racing_flushers(handles: Vec<std::thread::JoinHandle<usize>>) -> usize {
        handles
            .into_iter()
            .map(|handle| handle.join().expect("flush thread joins"))
            .sum()
    }

    /// Phase 2 act: retain six attempts and race four flushes over them,
    /// released together; returns the total number persisted.
    fn race_concurrent_flushes(fixture: &ConcurrentFlushFixture) -> usize {
        retain_six_denials(fixture);
        join_racing_flushers(spawn_racing_flushers(fixture))
    }

    fn assert_phase_two_total_persisted_and_queue_drained(
        fixture: &ConcurrentFlushFixture,
        total: usize,
    ) {
        assert_eq!(total, 6, "concurrent flushes persist each attempt once");
        assert_eq!(fixture.store.retained_denial_count(), 0, "queue drains");
    }

    fn assert_phase_two_persisted_each_denial_once(fixture: &ConcurrentFlushFixture, total: usize) {
        assert_phase_two_total_persisted_and_queue_drained(fixture, total);
        assert_eq!(
            scope_denial_count(fixture),
            7,
            "phase-1 attempt plus six phase-2 attempts, each exactly once"
        );
        assert_eq!(fixture.store.flush_retained_denials(None), 0);
    }

    #[test]
    fn concurrent_flush_persists_each_retained_denial_exactly_once() {
        // Regression (#199 CodeRabbit round): a flush claims its batch
        // into in-flight ownership, so (a) a concurrent flush claims
        // none of the same attempts, (b) the original caller's late
        // retain-if-absent for an attempt the flush already took does
        // not queue a second copy, and (c) concurrent flushes over
        // several retained denials persist each attempt exactly once.
        let fixture = arrange_concurrent_flush();
        let (flusher, holder, denial) = start_blocked_flush(&fixture);
        assert_owned_attempt_not_claimed_or_requeued(&fixture, &denial);
        finish_blocked_flush(&fixture, holder, flusher);
        let total = race_concurrent_flushes(&fixture);
        assert_phase_two_persisted_each_denial_once(&fixture, total);
    }

    /// Post-release late retain: the original caller resumes AFTER the
    /// owning flush persisted and released the attempt (its retain
    /// was delayed past the flush, e.g. behind the stderr print in
    /// `audit_agent_settings_denial`). It must queue no second copy.
    #[test]
    fn late_retain_after_flush_release_queues_no_duplicate() {
        let fixture = arrange_concurrent_flush();
        let (flusher, holder, denial) = start_blocked_flush(&fixture);
        drop(holder);
        assert_eq!(
            flusher.join().expect("flusher thread joins"),
            1,
            "owning flush persists the attempt once and releases it"
        );
        assert_eq!(scope_denial_count(&fixture), 1, "persisted exactly once");
        fixture.store.retain_denial_if_absent(&denial);
        assert_eq!(
            fixture.store.retained_denial_count(),
            0,
            "post-release late retain queues no second copy"
        );
        assert_eq!(fixture.store.flush_retained_denials(None), 0);
        assert_eq!(
            scope_denial_count(&fixture),
            1,
            "exactly one persisted audit event survives"
        );
    }

    fn assert_blocked_flush_persisted_first_denial(
        fixture: &ConcurrentFlushFixture,
        flusher: std::thread::JoinHandle<usize>,
    ) {
        assert_eq!(flusher.join().expect("flusher thread joins"), 1);
        assert_eq!(scope_denial_timestamps(fixture), vec![1_200]);
    }

    fn assert_next_flush_persists_second_denial_in_capture_order(fixture: &ConcurrentFlushFixture) {
        assert_eq!(
            fixture.store.flush_retained_denials(None),
            1,
            "B flushes next"
        );
        assert_eq!(
            scope_denial_timestamps(fixture),
            vec![1_200, 1_300],
            "capture order preserved across flushes"
        );
    }

    /// A flush blocked on the file lock owns A; B queued meanwhile must
    /// not be persisted by a concurrent flush ahead of A: the concurrent
    /// flush returns 0 immediately, and audit order stays A then B.
    #[test]
    fn concurrent_flush_cannot_persist_newer_denial_before_blocked_flush() {
        let fixture = arrange_concurrent_flush();
        let (flusher, holder, _denial) = start_blocked_flush(&fixture);
        retain_blocked_denial(&fixture, 1_300);
        assert_eq!(
            fixture.store.retained_denial_count(),
            1,
            "B queued behind owned A"
        );
        assert_eq!(
            fixture.store.flush_retained_denials(None),
            0,
            "concurrent flush must not claim or persist B while A is owned"
        );
        drop(holder);
        assert_blocked_flush_persisted_first_denial(&fixture, flusher);
        assert_next_flush_persists_second_denial_in_capture_order(&fixture);
    }

    /// A flush that stops before persisting its batch requeues the
    /// unpersisted suffix ahead of denials queued while it was blocked,
    /// so the retry persists the older denials first.
    #[test]
    fn failed_flush_requeues_suffix_ahead_of_newer_queued_denial() {
        let fixture = arrange_concurrent_flush();
        retain_expired_denial(&fixture, 1_200);
        retain_expired_denial(&fixture, 1_201);
        let denial = first_queued_denial(&fixture);
        let holder = locked_holder_for(&fixture.state_path);
        let deadline = Instant::now() + Duration::from_millis(500);
        let flusher_store = std::sync::Arc::clone(&fixture.store);
        let flusher =
            std::thread::spawn(move || flusher_store.flush_retained_denials(Some(deadline)));
        wait_until_flush_claims(&fixture, &denial);
        retain_blocked_denial(&fixture, 1_300);
        assert_eq!(
            flusher.join().expect("flusher thread joins"),
            0,
            "deadline-blocked flush persists nothing"
        );
        drop(holder);
        assert_eq!(
            queued_denial_timestamps(&fixture),
            vec![1_200, 1_201, 1_300],
            "unpersisted suffix requeued ahead of newer queued denial"
        );
        assert_eq!(fixture.store.flush_retained_denials(None), 3);
        assert_eq!(
            scope_denial_timestamps(&fixture),
            vec![1_200, 1_201, 1_300],
            "retry persists in capture order"
        );
    }

    fn assert_requeue_overflow_queue_keeps_oldest_entries(retained: &RetainedDenialState) {
        assert_eq!(retained.queued.len(), MAX_RETAINED_DENIALS);
        assert_eq!(retained.queued[0].now, 1_200, "older suffix stays first");
    }

    /// Requeue overflow keeps the oldest entries overall: the older
    /// suffix first, then the earliest queued, dropping the newest
    /// tail — never the older suffix in favour of newer arrivals.
    #[test]
    fn requeue_overflow_keeps_oldest_and_drops_newest_tail() {
        let store = PairingStore::new_in_memory();
        {
            let mut retained = store
                .retained_denials
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for index in 0..MAX_RETAINED_DENIALS {
                retained.queued.push(RetainedDenial {
                    attempt_id: 100 + index as u64,
                    pairing_id: "pairing-1".to_string(),
                    event: "agent_roots_denied_scope".to_string(),
                    now: 5_000 + index as u64,
                    clear_generation: ClearGenerationStamp::Available(0),
                });
            }
        }
        let suffix = vec![
            RetainedDenial {
                attempt_id: 1,
                pairing_id: "pairing-1".to_string(),
                event: "agent_roots_denied_scope".to_string(),
                now: 1_200,
                clear_generation: ClearGenerationStamp::Available(0),
            },
            RetainedDenial {
                attempt_id: 2,
                pairing_id: "pairing-1".to_string(),
                event: "agent_roots_denied_scope".to_string(),
                now: 1_201,
                clear_generation: ClearGenerationStamp::Available(0),
            },
        ];
        store.requeue_in_flight_denials(&suffix);
        let retained = store
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        assert_requeue_overflow_queue_keeps_oldest_entries(&retained);
        assert_eq!(retained.queued[1].now, 1_201);
        assert_eq!(
            retained.queued.last().expect("non-empty queue").now,
            5_000 + (MAX_RETAINED_DENIALS - 3) as u64,
            "newest tail arrivals are dropped, earliest queued survive"
        );
    }

    /// Truth table for `denial_already_tracked`: an attempt is tracked
    /// when it is queued, in-flight, or completed, and untracked when
    /// absent from all three — a different attempt id is never tracked
    /// even when the queued entry's audit fields are identical.
    #[test]
    fn denial_already_tracked_covers_each_retention_stage() {
        let denial = RetainedDenial {
            attempt_id: 7,
            pairing_id: "pairing-1".to_string(),
            event: "agent_roots_denied_scope".to_string(),
            now: 1_200,
            clear_generation: ClearGenerationStamp::Available(0),
        };
        let empty = RetainedDenialState::default();
        assert!(
            !empty.denial_already_tracked(7),
            "absent attempt is untracked"
        );

        let queued = RetainedDenialState {
            queued: vec![denial.clone()],
            ..RetainedDenialState::default()
        };
        assert!(
            queued.denial_already_tracked(7),
            "queued attempt is tracked"
        );
        assert!(
            !queued.denial_already_tracked(8),
            "identical fields under a different id are untracked"
        );

        let in_flight = RetainedDenialState {
            in_flight: HashSet::from([7]),
            ..RetainedDenialState::default()
        };
        assert!(
            in_flight.denial_already_tracked(7),
            "in-flight attempt is tracked"
        );

        let completed = RetainedDenialState {
            completed: VecDeque::from([7]),
            ..RetainedDenialState::default()
        };
        assert!(
            completed.denial_already_tracked(7),
            "completed attempt is tracked"
        );
    }

    #[test]
    fn redeem_at_exact_expiry_succeeds_with_inside_clock() {
        let store = PairingStore::new_in_memory();
        let (_, code) = store.create("Host", || 1_000).expect("create pairing");
        let redeemed = store
            .redeem(&code, || 1_600, None)
            .expect("redeem at expiry");
        assert!(!redeemed.credential.is_empty());
    }
}
