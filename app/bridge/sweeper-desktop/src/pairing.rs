//! Durable pairing state shared by the GUI and the local daemon (#192).
//!
//! One JSON file holds principals (named pairings), their scopes, and the
//! audit trail. Only SHA-256 hashes of one-time codes and credentials are
//! ever persisted; plaintext secrets exist only in the create/redeem
//! responses that first surface them. Every operation reloads the file, so
//! the GUI process and the daemon process always observe each other's
//! writes — there is no divergent in-memory copy to go stale (a revocation
//! in the GUI is effective on the very next daemon request).
//!
//! Concurrency note (tracer scope): mutations are load-modify-save of the
//! whole file. Simultaneous writers in two processes can lose an update;
//! dependent tickets (#194/#195) own the single-writer lease/coordinator.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sweeper_contract::{PairingDto, PairingStatusDto, U64String};

/// One-time pairing codes live for ten minutes (mirrors the preview-token
/// lifetime convention in the implementation plan).
pub const PAIRING_CODE_TTL_SECS: u64 = 600;

/// Scopes granted by the tracer pairing (`sweeper_status` only, #192).
pub const TRACER_SCOPES: [&str; 1] = ["status"];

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
    /// Persistence failed (sanitized; no path or OS detail).
    #[error("failed to persist pairing state")]
    PersistFailed,
    /// Secure randomness unavailable.
    #[error("secure randomness unavailable")]
    RandomUnavailable,
}

/// Path-backed (production) or in-memory (tests) pairing store.
#[derive(Debug)]
pub struct PairingStore {
    path: Option<PathBuf>,
    memory: Mutex<DaemonState>,
}

impl PairingStore {
    /// Create a store persisted at `path` (the shared GUI/daemon file).
    pub fn with_path(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            memory: Mutex::new(DaemonState::default()),
        }
    }

    /// Create an in-memory store (unit tests only; not durable).
    pub fn new_in_memory() -> Self {
        Self {
            path: None,
            memory: Mutex::new(DaemonState::default()),
        }
    }

    /// Default state path: `%APPDATA%\Sweeper\daemon-state.json`, alongside
    /// `settings.json` so GUI and daemon derive it identically.
    pub fn default_path() -> Option<PathBuf> {
        std::env::var_os("APPDATA")
            .map(|v| PathBuf::from(v).join("Sweeper").join("daemon-state.json"))
    }

    fn load(&self) -> DaemonState {
        match &self.path {
            Some(path) => std::fs::read_to_string(path)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default(),
            None => self
                .memory
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    fn save(&self, state: &DaemonState) -> Result<(), PairingError> {
        match &self.path {
            Some(path) => persist_json(path, state),
            None => {
                *self.memory.lock().unwrap_or_else(|e| e.into_inner()) = state.clone();
                Ok(())
            }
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
    pub fn create(
        &self,
        name: &str,
        now: u64,
    ) -> Result<(StoredPairingSummary, String), PairingError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(PairingError::NameRequired);
        }
        let pairing_id = random_hex(16)?;
        let code = random_hex(16)?;
        let mut state = self.load();
        let pairing = StoredPairing {
            pairing_id: pairing_id.clone(),
            name: name.to_string(),
            status: StoredStatus::PendingRedeem,
            created_at_unix_secs: now,
            code_hash: Some(hash_hex(&code)),
            expires_at_unix_secs: now.saturating_add(PAIRING_CODE_TTL_SECS),
            credential_hash: None,
            scopes: TRACER_SCOPES.iter().map(|s| s.to_string()).collect(),
        };
        state.pairings.push(pairing);
        Self::record(&mut state, now, "pairing_created", &pairing_id);
        self.save(&state)?;
        Ok((
            StoredPairingSummary {
                pairing_id,
                expires_at_unix_secs: now.saturating_add(PAIRING_CODE_TTL_SECS),
            },
            code,
        ))
    }

    /// List pairings for the GUI. Expiry is derived at read time so the GUI
    /// and daemon always agree without a background sweeper.
    pub fn list(&self, now: u64) -> Vec<PairingDto> {
        self.load()
            .pairings
            .iter()
            .map(|p| to_dto(p, now))
            .collect()
    }

    /// Revoke a pairing by id. Terminal: its one-time code (if still
    /// pending) and credential (if redeemed) are both rejected afterwards.
    /// Revoking an already-revoked pairing is an idempotent no-op.
    pub fn revoke(&self, pairing_id: &str, now: u64) -> Result<(), PairingError> {
        let mut state = self.load();
        let Some(pairing) = state
            .pairings
            .iter_mut()
            .find(|p| p.pairing_id == pairing_id)
        else {
            return Err(PairingError::NotFound);
        };
        if pairing.status == StoredStatus::Revoked {
            return Ok(());
        }
        pairing.status = StoredStatus::Revoked;
        pairing.code_hash = None;
        Self::record(&mut state, now, "pairing_revoked", pairing_id);
        self.save(&state)
    }

    /// Redeem a one-time code exactly once. Replayed, expired, revoked, and
    /// unknown codes are all rejected with the same error so the endpoint
    /// is not an oracle for which codes exist.
    pub fn redeem(&self, code: &str, now: u64) -> Result<RedeemedPairing, PairingError> {
        let presented_hash = hash_hex(code.trim());
        let mut state = self.load();
        let Some(index) = state.pairings.iter().position(|p| {
            p.code_hash
                .as_deref()
                .is_some_and(|h| ct_eq(h, &presented_hash))
        }) else {
            return Err(PairingError::CodeInvalid);
        };
        let pairing = &mut state.pairings[index];
        if pairing.status != StoredStatus::PendingRedeem || now > pairing.expires_at_unix_secs {
            return Err(PairingError::CodeInvalid);
        }
        let credential = random_hex(32)?;
        pairing.status = StoredStatus::Redeemed;
        pairing.code_hash = None;
        pairing.credential_hash = Some(hash_hex(&credential));
        let redeemed = RedeemedPairing {
            principal_name: pairing.name.clone(),
            pairing_id: pairing.pairing_id.clone(),
            credential,
            scopes: pairing.scopes.clone(),
        };
        Self::record(&mut state, now, "pairing_redeemed", &redeemed.pairing_id);
        self.save(&state)?;
        Ok(redeemed)
    }

    /// Resolve a bearer credential to its principal. Client self-descriptions
    /// play no part: only the credential hash stored at redemption counts.
    pub fn authenticate(&self, credential: &str) -> Result<AuthenticatedPrincipal, PairingError> {
        let presented_hash = hash_hex(credential.trim());
        let state = self.load();
        state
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
            })
            .ok_or(PairingError::Unauthorized)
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
    }
}

fn persist_json(path: &Path, state: &DaemonState) -> Result<(), PairingError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| PairingError::PersistFailed)?;
    }
    let json = serde_json::to_string_pretty(state).map_err(|_| PairingError::PersistFailed)?;
    std::fs::write(path, json.as_bytes()).map_err(|_| PairingError::PersistFailed)
}

fn random_hex(bytes: usize) -> Result<String, PairingError> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| PairingError::RandomUnavailable)?;
    Ok(hex::encode(buf))
}

fn hash_hex(value: &str) -> String {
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
