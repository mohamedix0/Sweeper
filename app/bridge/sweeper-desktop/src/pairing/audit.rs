//! Pairing audit retention and review for the local audit history
//! (#201): read-back of sanitized audit entries, retention expiry, and
//! explicit clear. Split out of `pairing.rs` following the
//! `pairing::schedule` layout; the public `PairingStore` surface is
//! unchanged.

use super::{PairingError, PairingStore, RetainedDenialState};

/// One pairing audit entry as read for the local audit review (#201):
/// timestamp, fixed event name, and pairing handle only — never codes,
/// credentials, or hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingAuditEntry {
    /// Event timestamp (unix seconds).
    pub ts_unix_secs: u64,
    /// Fixed audit event name.
    pub event: String,
    /// Pairing the event concerns (`local-user` for local actions).
    pub pairing_id: String,
}

impl PairingStore {
    /// Every pairing audit entry, oldest first (#201 audit review).
    pub fn audit_entries(&self) -> Result<Vec<PairingAuditEntry>, PairingError> {
        self.with_locked_state(false, None, |state| {
            (
                Ok(state
                    .audit
                    .iter()
                    .map(|event| PairingAuditEntry {
                        ts_unix_secs: event.ts_unix_secs,
                        event: event.event.clone(),
                        pairing_id: event.pairing_id.clone(),
                    })
                    .collect()),
                false,
            )
        })
    }

    /// Expire pairing audit entries older than the retention window
    /// (#201). Returns how many were removed; when anything expired, one
    /// `retention_purge` marker for the local user is recorded. Pairings
    /// and their credentials/scopes are never touched.
    pub fn purge_audit_expired(
        &self,
        now: u64,
        retention_secs: u64,
    ) -> Result<usize, PairingError> {
        self.purge_audit_expired_with_deadline(now, retention_secs, None)
    }

    /// [`Self::purge_audit_expired`] with a caller lock deadline: GUI
    /// read paths pass their short polling budget so a contended store
    /// fails this best-effort maintenance fast instead of delaying the
    /// read by a fresh 10-second lock window.
    pub fn purge_audit_expired_with_deadline(
        &self,
        now: u64,
        retention_secs: u64,
        lock_deadline: Option<std::time::Instant>,
    ) -> Result<usize, PairingError> {
        let cutoff = now.saturating_sub(retention_secs);
        self.with_locked_state(true, lock_deadline, |state| {
            let before = state.audit.len();
            state.audit.retain(|event| event.ts_unix_secs >= cutoff);
            let removed = before - state.audit.len();
            if removed > 0 {
                Self::record(state, now, "retention_purge", "local-user");
            }
            (Ok(removed), removed > 0)
        })
    }

    /// Clear the whole local pairing audit history (explicit user
    /// action, #201). Returns how many entries were removed; one
    /// `audit_history_cleared` marker remains. Retained (unpersisted)
    /// denial events are dropped with the history they belonged to, so
    /// a later flush cannot resurrect cleared entries.
    pub fn clear_audit_history(&self, now: u64) -> Result<usize, PairingError> {
        let cleared = self.with_locked_state(true, None, |state| {
            let cleared = state.audit.len();
            state.audit.clear();
            // Persisted generation bump: retained denials captured
            // before this clear — in this process's queue/in-flight
            // set or any other process's — are dropped at replay
            // instead of resurrecting cleared history (#201). The
            // local queue reset below is only the same-process fast
            // path; the generation is the cross-process contract.
            state.audit_clear_generation = state.audit_clear_generation.wrapping_add(1).max(1);
            Self::record(state, now, "audit_history_cleared", "local-user");
            (Ok(cleared), true)
        })?;
        *self
            .retained_denials
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = RetainedDenialState::default();
        Ok(cleared)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{PairingStore, RetainedDenial};

    /// #201: pairing audit history expires by the retention window and
    /// clears on explicit user action; pairings themselves are untouched.
    #[test]
    fn pairing_audit_purge_and_clear_follow_retention() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PairingStore::with_path(dir.path().join("daemon-state.json"));
        let (_summary, _code) = store.create("Host", || 1_000).expect("create pairing");
        assert_eq!(
            store.purge_audit_expired(1_000 + 31 * 86_400, 30 * 86_400),
            Ok(1),
            "the creation entry expires"
        );
        let entries = store.audit_entries().expect("entries");
        assert!(
            entries.iter().any(|e| e.event == "retention_purge"),
            "purge is audited: {entries:?}"
        );
        assert_eq!(store.list(2_000).expect("pairings").len(), 1);
        let cleared = store.clear_audit_history(3_000).expect("clear");
        assert!(cleared >= 1, "marker + any survivors cleared: {cleared}");
        let entries = store.audit_entries().expect("entries after clear");
        assert_eq!(
            entries.len(),
            1,
            "only the clear marker remains: {entries:?}"
        );
        assert_eq!(entries[0].event, "audit_history_cleared");
        assert_eq!(entries[0].pairing_id, "local-user");
        assert_eq!(store.list(4_000).expect("pairings").len(), 1);
    }

    /// Cross-instance clear contract: a denial retained by one store
    /// instance (the daemon) before another instance (the GUI) clears
    /// must not resurrect cleared history when the daemon flushes; a
    /// denial stamped with the post-clear generation replays. An
    /// available generation-zero stamp (never cleared) replays
    /// normally, while an unavailable stamp fails closed: drained
    /// without writing, distinct from generation zero (#201 round 4).
    #[test]
    fn clear_generation_drops_pre_clear_retained_denials_across_instances() {
        use super::super::ClearGenerationStamp;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("daemon-state.json");
        let daemon = PairingStore::with_path(path.clone());
        let gui = PairingStore::with_path(path);
        let denial = |attempt_id: u64, clear_generation: ClearGenerationStamp| RetainedDenial {
            attempt_id,
            pairing_id: "pairing-1".to_string(),
            event: "agent_roots_denied_scope".to_string(),
            now: 100,
            clear_generation,
        };
        // Generation zero applies when no clear has ever happened.
        daemon.retain_denial_if_absent(&denial(40, ClearGenerationStamp::Available(0)));
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_entries().expect("entries");
        assert_eq!(entries.len(), 1, "gen-0 denial replays: {entries:?}");
        assert_eq!(entries[0].event, "agent_roots_denied_scope");

        // An unavailable stamp drops at replay (fail-closed drain).
        daemon.retain_denial_if_absent(&denial(43, ClearGenerationStamp::Unavailable));
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_entries().expect("entries");
        assert_eq!(
            entries.len(),
            1,
            "unavailable stamp must not write: {entries:?}"
        );
        assert_eq!(daemon.retained_denial_count(), 0, "unavailable drained");

        // A pre-clear generation-zero stamp is stale after a clear.
        daemon.retain_denial_if_absent(&denial(41, ClearGenerationStamp::Available(0)));
        gui.clear_audit_history(200).expect("clear");
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_entries().expect("entries");
        assert_eq!(entries.len(), 1, "only the clear marker: {entries:?}");
        assert_eq!(entries[0].event, "audit_history_cleared");

        // The post-clear generation applies again.
        daemon.retain_denial_if_absent(&denial(42, ClearGenerationStamp::Available(1)));
        daemon.flush_retained_denials(None);
        let entries = daemon.audit_entries().expect("entries after replay");
        assert_eq!(entries.len(), 2, "post-clear denial replays: {entries:?}");
        assert_eq!(entries[1].event, "agent_roots_denied_scope");
    }
}
