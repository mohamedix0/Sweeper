//! Typed agent root updates (#199): the validation pipeline (real
//! directory, Protected Paths, Link Points — reusing the
//! `sweeper-core` policy validators), the user-consented envelope
//! authority model, and the daemon-service operation behind the
//! `sweeper_update_agent_roots` MCP tool. See ADR 0009.
//!
//! Authority model: the local user consents a root envelope per
//! pairing (see `PairingStore::set_consented_agent_roots`). An agent
//! holding the `settings` scope may replace its OWN active roots —
//! only with roots at-or-under the consented envelope (narrower-or-
//! equal). Broadening beyond the envelope, and any root change
//! without the scope, is denied deterministically and audited.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{json, Value};
use sweeper_core::paths::CanonicalPath;
use sweeper_core::policy;

use crate::agent_schedule::ScheduleSetupError;
use crate::clock::Clock;
use crate::pairing::{
    ApplyAgentRootsParams, AuthenticatedPrincipal, PairingError, RecordDenialParams,
};

use super::service::DaemonService;

#[cfg(test)]
mod tests;

pub use crate::pairing::AgentRootKind;

/// Why an agent-settings operation failed (fixed categories only —
/// never paths, which would leak host filesystem layout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSettingsError {
    /// The principal lacks the required `settings` scope.
    InsufficientScope,
    /// A proposed root is not an existing real directory (missing,
    /// a file, or malformed).
    InvalidRoot,
    /// A proposed root is (or sits above/inside) a Protected Path.
    ProtectedRoot,
    /// A proposed root is, or passes through, a Link Point.
    LinkPointRoot,
    /// A proposed root broadens authority beyond the user-consented
    /// envelope.
    RootBroadeningDenied,
    /// Validation exceeded the request deadline before completing
    /// (bounded per-request work); the update is denied fail-closed.
    ValidationTimedOut,
    /// The user-only trust policy was written at from an agent
    /// surface; only the local user path may write it.
    TrustPolicyUserOnly,
    /// Setup answers could not resolve to a schedule consent.
    InvalidSchedule(ScheduleSetupError),
    /// The pairing (or required stored state) could not be found or
    /// persisted; fail-closed generic.
    Internal,
}

/// One typed agent root update: replace the active roots of one kind
/// for the authenticated principal (never a client-named pairing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRootUpdateRequest {
    /// Which root list to replace.
    pub kind: AgentRootKind,
    /// Replacement roots (validated as real directories).
    pub roots: Vec<String>,
}

/// Why one proposed root was rejected (fixed categories).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootRejection {
    /// Not an existing real directory / malformed.
    Invalid,
    /// Protected Path.
    Protected,
    /// Link Point (final or intermediate component).
    LinkPoint,
    /// The request deadline passed before validation completed.
    TimedOut,
}

impl RootRejection {
    /// The service error for this category.
    fn service_error(self) -> AgentSettingsError {
        match self {
            Self::Invalid => AgentSettingsError::InvalidRoot,
            Self::Protected => AgentSettingsError::ProtectedRoot,
            Self::LinkPoint => AgentSettingsError::LinkPointRoot,
            Self::TimedOut => AgentSettingsError::ValidationTimedOut,
        }
    }

    /// The fixed audit event suffix for this category.
    fn audit_event(self) -> &'static str {
        match self {
            Self::Invalid => "agent_roots_denied_invalid",
            Self::Protected => "agent_roots_denied_protected",
            Self::LinkPoint => "agent_roots_denied_link_point",
            Self::TimedOut => "agent_roots_denied_validation_timeout",
        }
    }
}

/// Validate one proposed agent root for `kind`, returning its
/// canonical (long-form, resolved) spelling. Pipeline, in order:
/// lexical parse → Protected Path check (kind semantics) → exists as
/// a real directory with no Link Point component (final or
/// intermediate) → the kind's full `sweeper-core` validator
/// (descendant scan for scan roots; containment for worktree roots).
/// Denials are categorised deterministically; no path detail escapes.
pub(crate) fn validate_agent_root(
    kind: AgentRootKind,
    input: &str,
    deadline: Option<Instant>,
) -> Result<String, RootRejection> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(RootRejection::TimedOut);
    }
    let trimmed = input.trim();
    // A bare drive root is a protected container identity; the lexical
    // parser rejects it as an empty segment, so classify it here.
    if is_bare_drive_root(trimmed) {
        return Err(RootRejection::Protected);
    }
    let lexical = CanonicalPath::parse_lexical(trimmed).map_err(|_| RootRejection::Invalid)?;
    if root_is_protected(kind, &lexical) {
        return Err(RootRejection::Protected);
    }
    ensure_real_directory_no_link_components(trimmed, &lexical)?;
    let verdict = match kind {
        // Bounded descendant walk (#199): the request deadline caps
        // total validation work across roots, not just between them.
        AgentRootKind::Scan => policy::validate_custom_path_with_deadline(trimmed, deadline),
        AgentRootKind::Worktree => sweeper_core::git_worktrees::validate_worktree_root(trimmed),
    };
    if !verdict.allowed {
        return Err(rejection_for_reason(&verdict.reason));
    }
    let resolved = CanonicalPath::from_existing_path(trimmed)
        .map_err(|_| RootRejection::Invalid)?
        .into_canonical();
    if root_is_protected(kind, &resolved) {
        return Err(RootRejection::Protected);
    }
    Ok(resolved.as_str().to_string())
}

/// Whether `input` is exactly a drive root (`X:\` or `X:/`).
fn is_bare_drive_root(input: &str) -> bool {
    let bytes = input.as_bytes();
    bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

/// Protected-Path test with kind semantics: scan roots use the full
/// Custom Path selection rule; worktree roots use the read-only
/// search-root rule (same composition as core's worktree validator:
/// drive root, exact container root, subtree-protected, or ancestor
/// of a subtree-protected location).
fn root_is_protected(kind: AgentRootKind, path: &CanonicalPath) -> bool {
    match kind {
        AgentRootKind::Scan => path.is_drive_root() || policy::is_protected_for_selection(path),
        AgentRootKind::Worktree => {
            path.is_drive_root()
                || policy::is_protected_container_root(path)
                || policy::is_subtree_protected(path)
                || policy::is_ancestor_of_subtree_protected(path)
        }
    }
}

/// Map a core validator's human reason to a rejection category. The
/// reason strings are core-owned constants; matching is on their
/// stable category phrases only.
fn rejection_for_reason(reason: &str) -> RootRejection {
    let lowered = reason.to_ascii_lowercase();
    if lowered.contains("deadline") {
        RootRejection::TimedOut
    } else if lowered.contains("link point") {
        RootRejection::LinkPoint
    } else if lowered.contains("protected") {
        RootRejection::Protected
    } else {
        RootRejection::Invalid
    }
}

/// The path must exist as a directory and NO component — from the
/// drive root down to the final segment — may be a Link Point
/// (symlink/junction). Components are inspected with
/// `symlink_metadata`, which never follows the link it inspects, so
/// a junction ancestor is rejected rather than traversed.
fn ensure_real_directory_no_link_components(
    input: &str,
    lexical: &CanonicalPath,
) -> Result<(), RootRejection> {
    let meta = std::fs::symlink_metadata(input).map_err(|_| RootRejection::Invalid)?;
    if meta.file_type().is_symlink() {
        return Err(RootRejection::LinkPoint);
    }
    if !meta.is_dir() {
        return Err(RootRejection::Invalid);
    }
    for prefix in ancestor_prefixes(lexical) {
        let component = std::fs::symlink_metadata(Path::new(prefix.as_str()))
            .map_err(|_| RootRejection::Invalid)?;
        if component.file_type().is_symlink() {
            return Err(RootRejection::LinkPoint);
        }
    }
    Ok(())
}

/// Canonical prefixes from the drive root down to (and including)
/// `path`, mirroring the remover's ancestor-chain semantics.
fn ancestor_prefixes(path: &CanonicalPath) -> Vec<CanonicalPath> {
    let mut current = PathBuf::from(format!(r"{}\", path.drive_prefix()));
    let mut prefixes = Vec::new();
    for segment in path.segments() {
        current.push(segment);
        if let Ok(prefix) = CanonicalPath::parse_lexical(&current.to_string_lossy()) {
            prefixes.push(prefix);
        }
    }
    prefixes
}

/// Deduplicate canonical roots case-insensitively, preserving order.
fn dedupe_roots(roots: Vec<String>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    roots
        .into_iter()
        .filter(|root| seen.insert(root.to_ascii_uppercase()))
        .collect()
}

impl<C: Clock> DaemonService<C> {
    /// Apply one typed agent root update (#199) for the authenticated
    /// principal: its `settings` scope is required, every proposed
    /// root is validated as a real directory outside Protected Paths
    /// and Link Points, and the store re-checks consented-envelope
    /// coverage inside the locked transaction (narrower-or-equal
    /// only) before persisting with a revision bump. Every denial is
    /// deterministic and audited.
    pub fn update_agent_roots(
        &self,
        principal: &AuthenticatedPrincipal,
        request: AgentRootUpdateRequest,
        lock_deadline: Instant,
    ) -> Result<Value, AgentSettingsError> {
        if !principal.scopes.iter().any(|scope| scope == "settings") {
            self.record_root_denial(principal, "agent_roots_denied_scope", lock_deadline);
            return Err(AgentSettingsError::InsufficientScope);
        }
        let canonical = match validated_roots(&request, lock_deadline) {
            Ok(roots) => roots,
            Err(rejection) => {
                self.record_root_denial(principal, rejection.audit_event(), lock_deadline);
                return Err(rejection.service_error());
            }
        };
        match self.store.apply_agent_root_update(ApplyAgentRootsParams {
            pairing_id: &principal.pairing_id,
            kind: request.kind,
            roots: &canonical,
            now: self.clock.now_unix_secs(),
            lock_deadline: Some(lock_deadline),
        }) {
            Ok(revision) => Ok(json!({
                "kind": request.kind.label(),
                "roots": canonical,
                "roots_revision": revision,
            })),
            Err(PairingError::RootBroadeningDenied) => {
                Err(AgentSettingsError::RootBroadeningDenied)
            }
            Err(PairingError::NotFound) => Err(AgentSettingsError::Internal),
            Err(_) => Err(AgentSettingsError::Internal),
        }
    }

    /// Audit one root-update denial. The deterministic denial itself
    /// is the caller-visible contract either way; an audit
    /// persistence failure never masks it or turns it into an
    /// approval, and the store RETAINS the event for retry instead
    /// of discarding it (`audit_agent_settings_denial`).
    fn record_root_denial(
        &self,
        principal: &AuthenticatedPrincipal,
        event: &str,
        lock_deadline: Instant,
    ) {
        self.store.audit_agent_settings_denial(RecordDenialParams {
            pairing_id: &principal.pairing_id,
            event,
            now: self.clock.now_unix_secs(),
            lock_deadline: Some(lock_deadline),
        });
    }

    /// Validate one consented-envelope root list through the same
    /// pipeline as agent updates (local setup path helper): the
    /// local user consents only real, unprotected, link-free dirs.
    pub fn validate_consented_roots(
        kind: AgentRootKind,
        roots: &[String],
        deadline: Option<Instant>,
    ) -> Result<Vec<String>, AgentSettingsError> {
        let mut validated = Vec::with_capacity(roots.len());
        for root in dedupe_trimmed_roots(roots.iter().map(String::as_str)) {
            let canonical =
                validate_agent_root(kind, root, deadline).map_err(RootRejection::service_error)?;
            validated.push(canonical);
        }
        Ok(dedupe_roots(validated))
    }
}

/// Trimmed roots deduplicated case-insensitively, preserving order:
/// exact repeats are validated (walked) only once per request.
fn dedupe_trimmed_roots<'a>(roots: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut deduped = Vec::new();
    for root in roots {
        let trimmed = root.trim();
        if seen.insert(trimmed.to_ascii_uppercase()) {
            deduped.push(trimmed);
        }
    }
    deduped
}

/// Validate every proposed root; the first rejection (in request
/// order) decides the deterministic category. Total work is bounded
/// by `deadline` (#199): identical trimmed inputs are deduplicated
/// before validation, the deadline is re-checked between roots, and
/// each scan-root descendant walk itself stops at the deadline
/// (fail-closed [`RootRejection::TimedOut`]).
fn validated_roots(
    request: &AgentRootUpdateRequest,
    deadline: Instant,
) -> Result<Vec<String>, RootRejection> {
    let mut canonical = Vec::with_capacity(request.roots.len());
    for root in dedupe_trimmed_roots(request.roots.iter().map(String::as_str)) {
        if Instant::now() >= deadline {
            return Err(RootRejection::TimedOut);
        }
        canonical.push(validate_agent_root(request.kind, root, Some(deadline))?);
    }
    Ok(dedupe_roots(canonical))
}
