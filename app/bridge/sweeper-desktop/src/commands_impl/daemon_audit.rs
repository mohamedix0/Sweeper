//! GUI local audit review and clear (#201): sanitized outcome/decision
//! entries from the shared job and pairing stores, plus the explicit
//! user clear action. Entries are projected through explicit
//! allow-list sanitizers at this boundary (producer event/outcome
//! vocabularies, minted-format identity handles): a handcrafted or
//! corrupt store record can never smuggle credentials, tokens, paths,
//! or free-form parameter text into the DTO. No command accepts a path.

use sweeper_contract::{AuditClearResultDto, AuditReviewEntryDto, ContractError, U64String};

use crate::clock::Clock;
use crate::jobs::JobAuditEvent;
use crate::pairing::PairingAuditEntry;
use crate::AppState;

use super::daemon_jobs::map_error as map_job_error;
use super::daemon_pairing::map_error as map_pairing_error;

/// Newest-first cap on the merged review list.
const MAX_REVIEW_ENTRIES: usize = 500;

/// Job-store event names the producers actually record (#201 review
/// hardening): a handcrafted record naming anything else — including a
/// token-shaped credential that merely looks like a lower-snake label —
/// collapses to `unknown_event`. Keep in sync with the `record_event` /
/// `record` call sites in `jobs` (lifecycle, progress, terminal,
/// decisions, coordination, retention).
const JOB_EVENTS: &[&str] = &[
    "scan_job_started",
    "scan_job_completed",
    "scan_job_cancelled",
    "scan_job_failed",
    "scan_job_cancel_requested",
    "scan_job_interrupted",
    "scan_job_coalesced",
    "decision_submitted",
    "decision_denied_out_of_scope",
    "execution_item_outcome",
    "plan_executed",
    "execution_lease_denied",
    "execution_lease_expired",
    "scope_access_denied",
    "cross_principal_access_denied",
    "pending_approved_locally",
    "pending_rejected_locally",
    "trust_policy_updated",
    "principal_scope_updated",
    "retention_purge",
    "audit_history_cleared",
];

/// Pairing-store event names the producers actually record; same
/// sync obligation toward `pairing` (+ daemon agent-settings denials).
const PAIRING_EVENTS: &[&str] = &[
    "pairing_created",
    "pairing_revoked",
    "pairing_grants_updated",
    "pairing_expired",
    "pairing_redeemed",
    "agent_root_envelope_updated",
    "agent_roots_updated",
    "agent_roots_denied_broadening",
    "agent_roots_denied_scope",
    "agent_roots_denied_invalid",
    "agent_roots_denied_protected",
    "agent_roots_denied_link_point",
    "agent_roots_denied_validation_timeout",
    "trust_policy_write_denied",
    "agent_schedule_declined",
    "agent_schedule_updated",
    "retention_purge",
    "audit_history_cleared",
];

/// Bare outcome labels the producers record: decision labels
/// (`EffectiveDecision::label`, pending resolution), item status labels
/// (`ItemOutcomeStatus::label`), lease scopes (`LeaseScope::label`),
/// and the fixed maintenance/denial words.
const BARE_OUTCOMES: &[&str] = &[
    "none",
    "approve",
    "approve_local",
    "reject",
    "defer",
    "deleted",
    "skipped",
    "failed",
    "denied",
    "purged",
    "cleared",
    "interrupted",
    "coalesced",
    "reclaimed",
    "plan",
    "repository",
    "worktree",
    "item",
    "unknown",
];

/// Reason codes after the colon in `skipped:<code>` / `failed:<code>`
/// execution outcomes: the fixed strings produced by the execution
/// evaluation (`insert_skipped` reasons, `CLEAN_REASON_RULES`,
/// validated-item and worktree revalidation codes).
const OUTCOME_REASONS: &[&str] = &[
    "rejected",
    "deferred",
    "no_approval",
    "pending_local_confirmation",
    "protected_path",
    "unknown_not_allowed",
    "category_changed",
    "classification_changed",
    "worktree_changed",
    "worktree_locked",
    "worktree_dirty",
    "target_root_unavailable",
    "identity_unavailable",
    "not_found",
    "inaccessible",
    "validation_failed",
    "not_within_target_root",
    "clean_failed",
    "delete_failed",
    "metadata_cleanup_failed",
    "locked",
    "identity_changed",
    "minimum_age",
    "escape_detected",
    "link_point",
    "target_root",
    "cloud_placeholder",
    "skipped",
    // Execution revalidation against current settings/knowledge
    // (`check_classification` family in `jobs::execution`).
    "target_disabled",
    "custom_path_invalid",
    "unknown_category",
    // Worktree-run mapping of a delete-failed outcome
    // (`mapped_tree_outcome` in `jobs::worktree_run`).
    "access_denied",
];

/// Whether `raw` is a minted handle body: exactly 32 lowercase hex
/// characters (`random_hex(16)`), the shape real job/pairing ids take.
/// A 64-hex credential placed in an identity field by a handcrafted
/// record therefore never passes on shape alone.
fn is_minted_hex_id(raw: &str) -> bool {
    raw.len() == 32
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Job and pairing handles the stores currently know are real
/// (minted by the create paths and still present). An identity in a
/// stored audit record counts only when it is minted-shaped AND in
/// the matching trusted set: pairing codes are minted with the same
/// `random_hex(16)` shape as pairing/job ids, so shape alone cannot
/// distinguish a live code handcrafted into an audit record from a
/// real handle — membership in the trusted set can.
#[derive(Debug, Default)]
struct TrustedHandles {
    job_ids: std::collections::HashSet<String>,
    pairing_ids: std::collections::HashSet<String>,
}

/// Identity/outcome fields of one stored audit record, bundled so
/// `AuditFieldView::from_parts` stays within four parameters. The
/// `Default` values (`""` job id, no item/outcome) are exactly what
/// the pairing projection has always carried.
#[derive(Default)]
struct AuditIds<'a> {
    job_id: &'a str,
    pairing_id: &'a str,
    item_id: Option<&'a str>,
    outcome: Option<&'a str>,
}

impl<'a> AuditIds<'a> {
    fn job(event: &'a JobAuditEvent) -> Self {
        Self {
            job_id: &event.job_id,
            pairing_id: &event.pairing_id,
            item_id: event.item_id.as_deref(),
            outcome: event.outcome.as_deref(),
        }
    }

    fn pairing(pairing_id: &'a str) -> Self {
        Self {
            pairing_id,
            ..Self::default()
        }
    }
}

/// Raw text fields of one stored audit record, bundled so the
/// projection helpers below take a single field view instead of one
/// string parameter per field.
struct AuditFieldView<'a> {
    event: &'a str,
    event_allowlist: &'a [&'a str],
    job_id: &'a str,
    pairing_id: &'a str,
    item_id: Option<&'a str>,
    outcome: Option<&'a str>,
    trusted: &'a TrustedHandles,
}

impl AuditFieldView<'_> {
    /// Event projection: only explicit producer event names pass
    /// (per-source allow-list); anything else — free-form text,
    /// secrets, token-shaped labels — collapses to `unknown_event`.
    fn cleaned_event(&self) -> String {
        if self.event_allowlist.contains(&self.event) {
            self.event.to_string()
        } else {
            "unknown_event".to_string()
        }
    }

    fn cleaned_outcome(&self) -> Option<String> {
        self.outcome.and_then(clean_outcome)
    }

    /// Job identity projection: 32-hex ids the job store actually
    /// knows, plus the store-level maintenance sentinels
    /// (`retention`, `audit-history`); anything else — including a
    /// minted-shaped value (e.g. a pairing code) no known job owns —
    /// is withheld.
    fn cleaned_job_id(&self) -> Option<String> {
        let raw = self.job_id;
        (matches!(raw, "retention" | "audit-history")
            || (is_minted_hex_id(raw) && self.trusted.job_ids.contains(raw)))
        .then(|| raw.to_string())
    }

    /// Pairing identity projection: 32-hex ids the pairing store
    /// actually knows, plus the `local-user` maintenance sentinel.
    /// A live pairing code placed in a handcrafted record is
    /// minted-shaped but unknown as a pairing id, so it is withheld.
    fn cleaned_pairing_id(&self) -> Option<String> {
        let raw = self.pairing_id;
        (raw == "local-user" || (is_minted_hex_id(raw) && self.trusted.pairing_ids.contains(raw)))
            .then(|| raw.to_string())
    }

    /// Item identity projection: the daemon mints `item-<32 lowercase
    /// hex>` report-item handles; anything else is withheld.
    fn cleaned_item_id(&self) -> Option<String> {
        let raw = self.item_id?;
        let body = raw.strip_prefix("item-")?;
        is_minted_hex_id(body).then(|| raw.to_string())
    }
}

/// Outcome projection: bare labels and `status:<reason>` pairs must
/// both come from the explicit producer vocabularies; anything else
/// (including a full credential in either half) is withheld entirely
/// rather than partially shown.
fn clean_outcome(raw: &str) -> Option<String> {
    match raw.split_once(':') {
        None if BARE_OUTCOMES.contains(&raw) => Some(raw.to_string()),
        Some((head, reason))
            if matches!(head, "deleted" | "skipped" | "failed")
                && OUTCOME_REASONS.contains(&reason) =>
        {
            Some(raw.to_string())
        }
        _ => None,
    }
}

impl<'a> AuditFieldView<'a> {
    /// The single construction path for both projections: the only
    /// `AuditFieldView` literal. `for_job` / `for_pairing` supply
    /// their event allow-list and id bundle and delegate here.
    fn from_parts(
        event: &'a str,
        event_allowlist: &'a [&'a str],
        ids: AuditIds<'a>,
        trusted: &'a TrustedHandles,
    ) -> Self {
        Self {
            event,
            event_allowlist,
            job_id: ids.job_id,
            pairing_id: ids.pairing_id,
            item_id: ids.item_id,
            outcome: ids.outcome,
            trusted,
        }
    }

    fn for_job(event: &'a JobAuditEvent, trusted: &'a TrustedHandles) -> Self {
        Self::from_parts(&event.event, JOB_EVENTS, AuditIds::job(event), trusted)
    }

    fn for_pairing(entry: &'a PairingAuditEntry, trusted: &'a TrustedHandles) -> Self {
        Self::from_parts(
            &entry.event,
            PAIRING_EVENTS,
            AuditIds::pairing(&entry.pairing_id),
            trusted,
        )
    }
}

/// Shared projection: every source's DTO is built from its cleaned
/// field view the same way. A pairing view carries an empty job id
/// and no item/outcome, so those projections are `None` exactly as
/// the pairing-specific construction produced before.
fn audit_entry_dto(
    source: &str,
    ts_unix_secs: u64,
    view: &AuditFieldView<'_>,
) -> AuditReviewEntryDto {
    AuditReviewEntryDto {
        source: source.to_string(),
        ts_unix_secs: U64String(ts_unix_secs),
        event: view.cleaned_event(),
        job_id: view.cleaned_job_id(),
        pairing_id: view.cleaned_pairing_id(),
        item_id: view.cleaned_item_id(),
        outcome: view.cleaned_outcome(),
    }
}

fn job_entry_dto(event: &JobAuditEvent, trusted: &TrustedHandles) -> AuditReviewEntryDto {
    audit_entry_dto(
        "job",
        event.ts_unix_secs,
        &AuditFieldView::for_job(event, trusted),
    )
}

fn pairing_entry_dto(entry: &PairingAuditEntry, trusted: &TrustedHandles) -> AuditReviewEntryDto {
    audit_entry_dto(
        "pairing",
        entry.ts_unix_secs,
        &AuditFieldView::for_pairing(entry, trusted),
    )
}

/// The user's retention window in seconds, from validated settings.
pub(crate) fn retention_secs<C: Clock>(state: &AppState<C>) -> u64 {
    let days = state
        .settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .core()
        .report_retention_days;
    crate::jobs::retention_secs(days)
}

/// Best-effort retention maintenance before a review read: expired
/// reports/audit entries purge first so the review never shows history
/// the policy says is gone. A purge failure never blocks the read.
fn purge_before_review<C: Clock>(state: &AppState<C>, now: u64) {
    let retention = retention_secs(state);
    // Best-effort maintenance shares one short lock deadline so a
    // contended store cannot delay the review read by 10 s windows.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    let _ = state
        .jobs
        .purge_expired_with_deadline(now, retention, Some(deadline));
    let _ = state
        .pairings
        .purge_audit_expired_with_deadline(now, retention, Some(deadline));
}

/// `list_audit_history` implementation: newest first, sanitized, capped.
/// Job and pairing entries merge by timestamp.
pub fn list_audit_history<C: Clock>(
    state: &AppState<C>,
) -> Result<Vec<AuditReviewEntryDto>, ContractError> {
    let now = state.clock.now_unix_secs();
    purge_before_review(state, now);
    // Trusted-handle sets for identity projection (#201 round 4): a
    // store read that cannot be completed withholds every
    // non-sentinel identity rather than falling back to shape alone
    // (pairing codes share the minted 32-hex shape with real ids).
    let trusted = TrustedHandles {
        job_ids: state
            .jobs
            .list()
            .map(|jobs| jobs.into_iter().map(|job| job.job_id).collect())
            .unwrap_or_default(),
        pairing_ids: state
            .pairings
            .list(now)
            .map(|pairings| {
                pairings
                    .into_iter()
                    .map(|pairing| pairing.pairing_id)
                    .collect()
            })
            .unwrap_or_default(),
    };
    let mut entries: Vec<AuditReviewEntryDto> = state
        .jobs
        .audit_review_entries()
        .map_err(map_job_error)?
        .iter()
        .map(|event| job_entry_dto(event, &trusted))
        .collect();
    entries.extend(
        state
            .pairings
            .audit_entries()
            .map_err(map_pairing_error)?
            .iter()
            .map(|entry| pairing_entry_dto(entry, &trusted)),
    );
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.ts_unix_secs));
    entries.truncate(MAX_REVIEW_ENTRIES);
    Ok(entries)
}

/// `clear_audit_history` implementation: the explicit local-user clear
/// action. Scoped to local audit history in both stores; jobs, plans,
/// pairings, and credentials are never touched. Each store keeps one
/// marker event recording the clear (see the store APIs).
pub fn clear_audit_history<C: Clock>(
    state: &AppState<C>,
) -> Result<AuditClearResultDto, ContractError> {
    let now = state.clock.now_unix_secs();
    let cleared_job_events = state.jobs.clear_audit_history(now).map_err(map_job_error)? as u64;
    let cleared_pairing_events = state
        .pairings
        .clear_audit_history(now)
        .map_err(map_pairing_error)? as u64;
    Ok(AuditClearResultDto {
        cleared_job_events: U64String(cleared_job_events),
        cleared_pairing_events: U64String(cleared_pairing_events),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FixedClock;
    use crate::jobs::{CreateJobParams, JobStore};

    /// Minted-format fixtures: 32 lowercase hex job/pairing handles and
    /// an `item-<32 hex>` item handle, exactly as producers mint them.
    const TEST_JOB_ID: &str = "0123456789abcdef0123456789abcdef";
    const TEST_PAIRING_ID: &str = "fedcba9876543210fedcba9876543210";
    const TEST_ITEM_ID: &str = "item-aaaabbbbccccddddeeeeffff00001111";

    /// Trusted sets holding the minted fixtures above as known
    /// handles (the shape fixtures alone no longer suffice).
    fn trusted_fixtures() -> TrustedHandles {
        TrustedHandles {
            job_ids: [TEST_JOB_ID.to_string()].into_iter().collect(),
            pairing_ids: [TEST_PAIRING_ID.to_string()].into_iter().collect(),
        }
    }

    /// Seed one raw job audit event carrying canary secrets in every
    /// free-form field, then prove the DTO projection contains none of
    /// them while legitimate labels survive untouched.
    #[test]
    fn audit_projection_scrubs_canary_secrets() {
        let canary = "CANARY-SECRET Bearer abc123.token/with+symbols";
        let poisoned = JobAuditEvent {
            ts_unix_secs: 42,
            event: "pairing_created Bearer CANARY-SECRET".to_string(),
            job_id: TEST_JOB_ID.to_string(),
            pairing_id: TEST_PAIRING_ID.to_string(),
            item_id: Some(canary.to_string()),
            outcome: Some(format!("deleted {canary}")),
        };
        let dto = job_entry_dto(&poisoned, &trusted_fixtures());
        let wire = serde_json::to_string(&dto).expect("serialize dto");
        assert!(!wire.contains("CANARY"), "canary must not cross: {wire}");
        assert!(
            !wire.contains("Bearer"),
            "credential text must not cross: {wire}"
        );
        assert_eq!(dto.event, "unknown_event");
        assert_eq!(dto.outcome, None);
        assert_eq!(dto.item_id, None);
        assert_eq!(dto.job_id.as_deref(), Some(TEST_JOB_ID));

        let clean = JobAuditEvent {
            ts_unix_secs: 7,
            event: "execution_item_outcome".to_string(),
            job_id: TEST_JOB_ID.to_string(),
            pairing_id: TEST_PAIRING_ID.to_string(),
            item_id: Some(TEST_ITEM_ID.to_string()),
            outcome: Some("skipped:locked".to_string()),
        };
        let dto = job_entry_dto(&clean, &trusted_fixtures());
        assert_eq!(dto.event, "execution_item_outcome");
        assert_eq!(dto.outcome.as_deref(), Some("skipped:locked"));
        assert_eq!(dto.item_id.as_deref(), Some(TEST_ITEM_ID));
    }

    /// Token-shaped canaries: a 64-hex credential (the minted
    /// credential shape) placed in any identity/event/outcome field of
    /// a handcrafted record must never cross — shape checks alone
    /// would have passed it as a plausible lower-snake/token value.
    #[test]
    fn audit_projection_scrubs_token_shaped_canaries() {
        let canary = "deadbeef".repeat(8);
        assert_eq!(canary.len(), 64);
        let poisoned = JobAuditEvent {
            ts_unix_secs: 9,
            event: canary.clone(),
            job_id: canary.clone(),
            pairing_id: canary.clone(),
            item_id: Some(canary.clone()),
            outcome: Some(canary.clone()),
        };
        let dto = job_entry_dto(&poisoned, &trusted_fixtures());
        let wire = serde_json::to_string(&dto).expect("serialize dto");
        assert!(!wire.contains("deadbeef"), "canary must not cross: {wire}");
        assert_eq!(dto.event, "unknown_event");
        assert_eq!(dto.job_id, None);
        assert_eq!(dto.pairing_id, None);
        assert_eq!(dto.item_id, None);
        assert_eq!(dto.outcome, None);
        // The colon form is no softer: a credential as the reason half
        // of an otherwise plausible outcome is withheld too.
        assert_eq!(clean_outcome(&format!("failed:{canary}")), None);
        assert_eq!(clean_outcome(&format!("{canary}:locked")), None);
        // And a pairing-store record cannot smuggle it either.
        let entry = PairingAuditEntry {
            ts_unix_secs: 3,
            event: "pairing_created".to_string(),
            pairing_id: canary,
        };
        let dto = pairing_entry_dto(&entry, &trusted_fixtures());
        assert_eq!(dto.pairing_id, None);
    }

    /// Pairing entries project event + pairing only; a poisoned event
    /// name collapses the same way.
    #[test]
    fn pairing_projection_scrubs_canary_secrets() {
        let entry = PairingAuditEntry {
            ts_unix_secs: 3,
            event: "CANARY SECRET with spaces".to_string(),
            pairing_id: TEST_PAIRING_ID.to_string(),
        };
        let dto = pairing_entry_dto(&entry, &trusted_fixtures());
        let wire = serde_json::to_string(&dto).expect("serialize dto");
        assert!(!wire.contains("CANARY"), "canary must not cross: {wire}");
        assert_eq!(dto.event, "unknown_event");
        assert_eq!(dto.source, "pairing");
        assert_eq!(dto.pairing_id.as_deref(), Some(TEST_PAIRING_ID));
    }

    /// Every fixed `skipped:<reason>` / `failed:<reason>` producer
    /// enumerated from `jobs::execution` revalidation and
    /// `jobs::worktree_run` mapping must survive projection; a
    /// produced-but-unlisted reason fails this test. Arbitrary text
    /// stays rejected.
    #[test]
    fn fixed_producer_outcome_reasons_survive_projection() {
        for reason in [
            "target_disabled",
            "custom_path_invalid",
            "unknown_category",
            "access_denied",
        ] {
            for status in ["skipped", "failed"] {
                let outcome = format!("{status}:{reason}");
                assert_eq!(
                    clean_outcome(&outcome).as_deref(),
                    Some(outcome.as_str()),
                    "producer reason must be listed: {outcome}"
                );
            }
        }
        assert_eq!(clean_outcome("skipped:not_a_producer_reason"), None);
        assert_eq!(clean_outcome("skipped:CANARY-SECRET"), None);
    }

    /// A pairing-code-shaped value (32 lowercase hex — the exact
    /// shape `random_hex(16)` mints for both codes and ids) placed
    /// in any job/pairing identity field of a handcrafted record is
    /// withheld unless that exact handle is a known job/pairing id.
    /// Valid trusted handles and the maintenance sentinels survive.
    #[test]
    fn pairing_code_shaped_identities_are_withheld_unless_trusted() {
        let code_shaped = "deadbeef".repeat(4);
        assert_eq!(code_shaped.len(), 32);
        assert!(is_minted_hex_id(&code_shaped), "shape alone would pass");
        let trusted = trusted_fixtures();
        let job_event = JobAuditEvent {
            ts_unix_secs: 11,
            event: "execution_item_outcome".to_string(),
            job_id: code_shaped.clone(),
            pairing_id: code_shaped.clone(),
            item_id: None,
            outcome: Some("skipped:locked".to_string()),
        };
        let dto = job_entry_dto(&job_event, &trusted);
        assert_eq!(dto.job_id, None, "code-shaped job id withheld");
        assert_eq!(dto.pairing_id, None, "code-shaped pairing id withheld");
        let entry = PairingAuditEntry {
            ts_unix_secs: 12,
            event: "pairing_created".to_string(),
            pairing_id: code_shaped,
        };
        let dto = pairing_entry_dto(&entry, &trusted);
        assert_eq!(dto.pairing_id, None, "code-shaped pairing id withheld");
        // The same values pass once a store actually knows them.
        let mut known = trusted_fixtures();
        known
            .job_ids
            .insert("deadbeefdeadbeefdeadbeefdeadbeef".to_string());
        known
            .pairing_ids
            .insert("deadbeefdeadbeefdeadbeefdeadbeef".to_string());
        assert_eq!(
            job_entry_dto(&job_event, &known).job_id.as_deref(),
            Some("deadbeefdeadbeefdeadbeefdeadbeef")
        );
        // Sentinels survive with no trusted sets at all.
        let empty = TrustedHandles::default();
        let retention_event = JobAuditEvent {
            job_id: "retention".to_string(),
            pairing_id: "local-user".to_string(),
            ..job_event.clone()
        };
        let dto = job_entry_dto(&retention_event, &empty);
        assert_eq!(dto.job_id.as_deref(), Some("retention"));
        assert_eq!(dto.pairing_id.as_deref(), Some("local-user"));
    }

    /// End-to-end command shape over an in-memory state: seeded job
    /// audit appears sanitized and newest-first; clear empties both
    /// stores down to their markers and reports honest counts.
    #[test]
    fn list_and_clear_audit_history_over_state() {
        let state = AppState::with_clock(FixedClock::new(5000));
        let (job, _) = state
            .jobs
            .create_or_existing(CreateJobParams {
                pairing_id: TEST_PAIRING_ID.to_string(),
                principal_name: "Host".to_string(),
                profile: crate::jobs::profile_by_name("full").expect("profile"),
                fingerprint: "fp".to_string(),
                now_unix_secs: 4000,
            })
            .expect("create job");
        assert_eq!(job.status, crate::jobs::JobStatus::Queued);
        let listed = list_audit_history(&state).expect("list");
        assert!(
            listed
                .iter()
                .any(|e| e.event == "scan_job_started" && e.source == "job"),
            "started event listed: {listed:?}"
        );
        let cleared = clear_audit_history(&state).expect("clear");
        assert!(cleared.cleared_job_events.get() >= 1);
        let after = list_audit_history(&state).expect("list after clear");
        assert!(
            after.iter().all(|e| e.event == "audit_history_cleared"),
            "only clear markers remain: {after:?}"
        );
    }

    #[test]
    fn list_audit_history_maps_store_failure() {
        let mut state = AppState::with_clock(FixedClock::new(1));
        state.jobs = std::sync::Arc::new(JobStore::unconfigured());
        // Purge-before-read is best-effort, but the read itself must
        // surface the fixed persistence error, never an empty success.
        let err = list_audit_history(&state).err();
        assert_eq!(
            err,
            Some(ContractError::Internal {
                reason: "failed to persist scan jobs".into()
            })
        );
    }
}
