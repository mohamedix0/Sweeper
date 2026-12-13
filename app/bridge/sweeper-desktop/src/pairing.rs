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

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sweeper_contract::{PairingDto, PairingStatusDto, U64String};

/// One-time pairing codes live for ten minutes (mirrors the preview-token
/// lifetime convention in the implementation plan).
pub const PAIRING_CODE_TTL_SECS: u64 = 600;

/// Scopes granted to a newly created pairing: `status` (#192), the
/// profile-scan scopes (#193), and the decision/execution scopes (#194).
/// Scopes are stored server-side per pairing, so pairings created before
/// #193/#194 keep exactly their stored scopes and stay unauthorized for
/// the newer operations until re-paired.
pub const TRACER_SCOPES: [&str; 5] = [
    "status",
    "scan:full",
    "scan:developer-caches",
    "decisions",
    "execute",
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

/// Path-backed (production), in-memory (tests), or unconfigured pairing store.
#[derive(Debug)]
pub struct PairingStore {
    backend: Backend,
}

impl PairingStore {
    /// Create a store persisted at `path` (the shared GUI/daemon file).
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            backend: Backend::File(path),
        }
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self {
            backend: Backend::Memory(Mutex::new(DaemonState::default())),
        }
    }

    /// Create a store with no durable backing: operations fail closed.
    pub fn unconfigured() -> Self {
        Self {
            backend: Backend::Unconfigured,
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
        match &self.backend {
            Backend::File(path) => {
                let _lock = acquire_file_lock(path, exclusive, lock_deadline)?;
                let mut state = load_json_from_path(path)?;
                let (result, dirty) = f(&mut state);
                if dirty {
                    persist_json(path, &state)?;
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

    #[test]
    fn unconfigured_store_fails_closed_on_every_operation() {
        let store = PairingStore::unconfigured();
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
    fn redeem_at_exact_expiry_succeeds_with_inside_clock() {
        let store = PairingStore::new_in_memory();
        let (_, code) = store.create("Host", || 1_000).expect("create pairing");
        let redeemed = store
            .redeem(&code, || 1_600, None)
            .expect("redeem at expiry");
        assert!(!redeemed.credential.is_empty());
    }
}
