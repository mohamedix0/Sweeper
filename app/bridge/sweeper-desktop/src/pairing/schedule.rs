//! Agent-schedule storage operations for the pairing store (#199):
//! schedule-consent writes and the atomic evaluate-and-stamp of a
//! schedule query. Split out of `pairing.rs` following the `jobs`
//! submodule layout; the public `PairingStore` surface is unchanged.

use std::time::Instant;

use super::{PairingError, PairingStore};

/// Parameters for writing one pairing's schedule consent (#199).
/// Local-user/setup authority only (the setup answers are the user's);
/// the agent surface evaluates but never consents.
#[derive(Debug, Clone, Copy)]
pub struct SetAgentScheduleParams<'a> {
    /// Pairing whose schedule is replaced.
    pub pairing_id: &'a str,
    /// Resolved consent from the setup answers.
    pub consent: &'a crate::agent_schedule::ScheduleConsent,
    /// Audit/configuration timestamp (unix seconds).
    pub now: u64,
}

/// Parameters for evaluating one schedule query (#199). The decision
/// and its stamp commit atomically inside the store transaction
/// (see [`PairingStore::evaluate_and_stamp_agent_schedule`]); the
/// stamp is the only side effect a schedule read may have (ADR 0009).
#[derive(Debug, Clone, Copy)]
pub struct EvaluateScheduleParams<'a> {
    /// Pairing whose schedule is queried.
    pub pairing_id: &'a str,
    /// Evaluation instant (unix seconds).
    pub now: u64,
    /// Original connection deadline bounding the lock wait.
    pub lock_deadline: Option<Instant>,
}

/// Outcome of the schedule stamp transaction (see
/// `PairingStore::evaluate_and_stamp_agent_schedule`).
#[derive(Debug)]
enum ScheduleStampOutcome {
    /// Verdict decided against current state and stamped atomically.
    Done(crate::agent_schedule::ScheduleEvaluation),
    /// The schedule was reconfigured to a different trigger while its
    /// probe ran outside the lock; re-read and re-probe unlocked.
    Retry,
    /// The pairing vanished between snapshot and stamp.
    NotFound,
}

/// Parameters for `PairingStore::stamp_schedule_evaluation`: the
/// pairing, the snapshot the probe ran against, its verdict, the
/// evaluation instant, and the lock deadline.
#[derive(Debug, Clone, Copy)]
struct StampScheduleParams<'a> {
    pairing_id: &'a str,
    snapshot: &'a crate::agent_schedule::StoredAgentSchedule,
    probed: Option<bool>,
    now: u64,
    lock_deadline: Option<Instant>,
}

impl PairingStore {
    /// Write one pairing's schedule consent (#199). LOCAL-USER/setup
    /// authority only: callers are the local setup paths applying the
    /// user's answers (see `ScheduleConsent::resolve`); the agent
    /// surface only reads/evaluates. Writing a consent re-anchors any
    /// interval schedule (evaluation stamp cleared) and is audited.
    pub fn set_agent_schedule(
        &self,
        params: SetAgentScheduleParams<'_>,
    ) -> Result<(), PairingError> {
        let SetAgentScheduleParams {
            pairing_id,
            consent,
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
            pairing.schedule = crate::agent_schedule::StoredAgentSchedule {
                consent: consent.clone(),
                configured_at_unix_secs: now,
                last_evaluated_at_unix_secs: None,
                last_due_at_unix_secs: None,
            };
            let event = match consent {
                crate::agent_schedule::ScheduleConsent::Declined => "agent_schedule_declined",
                crate::agent_schedule::ScheduleConsent::Enabled(_) => "agent_schedule_updated",
            };
            Self::record(state, now, event, pairing_id);
            (Ok(()), true)
        })
    }

    /// Evaluate one schedule query and commit its stamp atomically
    /// (#199): the due verdict is computed from the CURRENT stored
    /// schedule and, for enabled schedules, the evaluation stamp (and
    /// the interval anchor when due) is persisted in the SAME locked
    /// transaction. Two concurrent queries therefore cannot both
    /// report `due: true` for one interval from stale snapshots: the
    /// second transaction recomputes against the re-anchored state
    /// and reports not-due.
    ///
    /// The trigger `probe` (volume free-space I/O, potentially slow on
    /// an unavailable share) NEVER runs under the pairing lock: the
    /// schedule is snapshotted under a shared lock, probed unlocked,
    /// then compare-and-stamped under the exclusive lock, which
    /// revalidates the verdict against current state (see
    /// `stamp_schedule_decision`). `last_evaluated_at_unix_secs` is
    /// the ONLY side effect a schedule read may have; non-due stamps
    /// never move the anchor, so polling cannot postpone due-ness;
    /// nothing fires between queries (pull-only). Not audited:
    /// evaluations are reads a polling host may perform arbitrarily
    /// often.
    pub fn evaluate_and_stamp_agent_schedule(
        &self,
        params: EvaluateScheduleParams<'_>,
        probe: &dyn Fn(&crate::agent_schedule::TriggerCondition) -> Option<bool>,
    ) -> Result<crate::agent_schedule::ScheduleEvaluation, PairingError> {
        let EvaluateScheduleParams {
            pairing_id,
            now,
            lock_deadline,
        } = params;
        self.flush_retained_denials(lock_deadline);
        // Bounded re-reads only for the rare case where the schedule
        // is reconfigured to a DIFFERENT trigger while its probe is
        // in flight (the probed verdict then names the old condition).
        const MAX_STAMP_ATTEMPTS: usize = 4;
        for _ in 0..MAX_STAMP_ATTEMPTS {
            let snapshot = self.schedule_snapshot(pairing_id, lock_deadline)?;
            let probed = Self::probed_trigger_verdict(&snapshot, probe);
            match self.stamp_schedule_evaluation(StampScheduleParams {
                pairing_id,
                snapshot: &snapshot,
                probed,
                now,
                lock_deadline,
            })? {
                ScheduleStampOutcome::Done(evaluation) => return Ok(evaluation),
                ScheduleStampOutcome::NotFound => return Err(PairingError::NotFound),
                ScheduleStampOutcome::Retry => {}
            }
        }
        // Reconfigured under every probe: fail closed rather than
        // evaluating a fresh snapshot WITHOUT stamping it. An
        // unstamped verdict could report `due` for a schedule that
        // was disabled or reconfigured after the snapshot was read,
        // and a due interval returned without stamping would never
        // advance its anchor (every later query would report due
        // again). The caller retries the whole query instead.
        Err(PairingError::PersistFailed)
    }

    /// Current stored schedule for one pairing (shared lock; the
    /// snapshot half of evaluate-and-stamp).
    fn schedule_snapshot(
        &self,
        pairing_id: &str,
        lock_deadline: Option<Instant>,
    ) -> Result<crate::agent_schedule::StoredAgentSchedule, PairingError> {
        self.with_locked_state(false, lock_deadline, |state| {
            let Some(pairing) = state.pairings.iter().find(|p| p.pairing_id == pairing_id) else {
                return (Err(PairingError::NotFound), false);
            };
            (Ok(pairing.schedule.clone()), false)
        })
    }

    /// Probe the snapshot's trigger condition, if it has one. Called
    /// ONLY outside the pairing lock (volume I/O may block).
    fn probed_trigger_verdict(
        snapshot: &crate::agent_schedule::StoredAgentSchedule,
        probe: &dyn Fn(&crate::agent_schedule::TriggerCondition) -> Option<bool>,
    ) -> Option<bool> {
        match &snapshot.consent {
            crate::agent_schedule::ScheduleConsent::Enabled(
                crate::agent_schedule::ScheduleSpec::Trigger { condition },
            ) => probe(condition),
            _ => None,
        }
    }

    /// Stamp transaction half of evaluate-and-stamp: decide against
    /// CURRENT state and persist the stamp in the same transaction.
    fn stamp_schedule_evaluation(
        &self,
        params: StampScheduleParams<'_>,
    ) -> Result<ScheduleStampOutcome, PairingError> {
        let StampScheduleParams {
            pairing_id,
            snapshot,
            probed,
            now,
            lock_deadline,
        } = params;
        self.with_locked_state(true, lock_deadline, |state| {
            let Some(pairing) = state
                .pairings
                .iter_mut()
                .find(|p| p.pairing_id == pairing_id)
            else {
                return (Ok(ScheduleStampOutcome::NotFound), false);
            };
            let (outcome, dirty) =
                Self::stamp_schedule_decision(&mut pairing.schedule, snapshot, probed, now);
            (Ok(outcome), dirty)
        })
    }

    /// Decide the verdict against `current` and stamp `current` when
    /// enabled. The unlocked probe verdict `probed` may be reused
    /// only when it still describes `current`: interval/declined
    /// verdicts never consult a probe, and a trigger verdict carries
    /// over only for the identical condition. A different current
    /// trigger means the schedule was reconfigured mid-probe: return
    /// `Retry` (no stamp) so the caller re-reads and re-probes
    /// outside the lock.
    fn stamp_schedule_decision(
        current: &mut crate::agent_schedule::StoredAgentSchedule,
        snapshot: &crate::agent_schedule::StoredAgentSchedule,
        probed: Option<bool>,
        now: u64,
    ) -> (ScheduleStampOutcome, bool) {
        use crate::agent_schedule::{ScheduleConsent, ScheduleSpec};
        let verdict_applies = match (&current.consent, &snapshot.consent) {
            (ScheduleConsent::Declined, _) => true,
            (ScheduleConsent::Enabled(ScheduleSpec::Interval { .. }), _) => true,
            (
                ScheduleConsent::Enabled(ScheduleSpec::Trigger { condition: cur }),
                ScheduleConsent::Enabled(ScheduleSpec::Trigger { condition: snap }),
            ) => cur == snap,
            _ => false,
        };
        if !verdict_applies {
            return (ScheduleStampOutcome::Retry, false);
        }
        let evaluation = crate::agent_schedule::evaluate_schedule(current, now, &|_| probed);
        let dirty = matches!(current.consent, ScheduleConsent::Enabled(_));
        if dirty {
            current.last_evaluated_at_unix_secs = Some(now);
            if evaluation.due {
                current.last_due_at_unix_secs = Some(now);
            }
        }
        (ScheduleStampOutcome::Done(evaluation), dirty)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;

    /// Trigger-enabled store with one redeemed pairing (schedule tests).
    fn trigger_schedule_store() -> (std::sync::Arc<PairingStore>, String, String) {
        let store = std::sync::Arc::new(PairingStore::new_in_memory());
        let (summary, code) = store.create("Host", || 1_000).expect("create pairing");
        let redeemed = store.redeem(&code, || 1_100, None).expect("redeem pairing");
        let consent = crate::agent_schedule::ScheduleConsent::Enabled(
            crate::agent_schedule::ScheduleSpec::Trigger {
                condition: crate::agent_schedule::TriggerCondition::FreeSpaceBelow {
                    path: "C:\\".to_string(),
                    threshold_bytes: 100,
                },
            },
        );
        store
            .set_agent_schedule(SetAgentScheduleParams {
                pairing_id: &summary.pairing_id,
                consent: &consent,
                now: 1_000,
            })
            .expect("set trigger schedule");
        (store, summary.pairing_id, redeemed.credential)
    }

    #[test]
    fn schedule_probe_runs_outside_the_pairing_lock() {
        // Regression: the volume probe must not run under the exclusive
        // pairing lock — while it waits, other pairing operations
        // (authentication here) must still be able to take the lock.
        let (store, pairing_id, credential) = trigger_schedule_store();
        let probe_store = std::sync::Arc::clone(&store);
        let probe = move |_: &crate::agent_schedule::TriggerCondition| {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let auth_store = std::sync::Arc::clone(&probe_store);
            let auth_credential = credential.clone();
            std::thread::spawn(move || {
                let _ = done_tx.send(auth_store.authenticate(&auth_credential, None).is_ok());
            });
            // False (not a hang) if the probe ran under the lock: the
            // authentication thread then cannot acquire it in time.
            done_rx.recv_timeout(Duration::from_secs(5)).ok()
        };
        let evaluation = store
            .evaluate_and_stamp_agent_schedule(
                EvaluateScheduleParams {
                    pairing_id: &pairing_id,
                    now: 1_200,
                    lock_deadline: None,
                },
                &probe,
            )
            .expect("evaluate trigger schedule");
        assert!(evaluation.due, "probe authenticated concurrently and held");
        assert_eq!(evaluation.condition_met, Some(true));
        let snapshot = store
            .agent_settings_snapshot(&pairing_id, None)
            .expect("snapshot");
        assert_eq!(snapshot.schedule.last_evaluated_at_unix_secs, Some(1_200));
    }

    #[test]
    fn schedule_reconfigured_during_probe_is_revalidated_at_stamp() {
        // The schedule changes to a DIFFERENT trigger while the first
        // probe is in flight: its stale verdict must be discarded, the
        // new condition re-probed outside the lock, and only that
        // verdict stamped.
        let (store, pairing_id, _credential) = trigger_schedule_store();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_store = std::sync::Arc::clone(&store);
        let probe_pairing_id = pairing_id.clone();
        let probe_calls = std::sync::Arc::clone(&calls);
        let probe = move |_: &crate::agent_schedule::TriggerCondition| {
            let call = probe_calls.fetch_add(1, Ordering::SeqCst);
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let reconfiguring_store = std::sync::Arc::clone(&probe_store);
            let reconfiguring_id = probe_pairing_id.clone();
            std::thread::spawn(move || {
                let consent = crate::agent_schedule::ScheduleConsent::Enabled(
                    crate::agent_schedule::ScheduleSpec::Trigger {
                        condition: crate::agent_schedule::TriggerCondition::FreeSpaceBelow {
                            path: "C:\\".to_string(),
                            threshold_bytes: 999,
                        },
                    },
                );
                let _ = reconfiguring_store.set_agent_schedule(SetAgentScheduleParams {
                    pairing_id: &reconfiguring_id,
                    consent: &consent,
                    now: 1_000,
                });
                let _ = done_tx.send(());
            });
            let reconfigured = done_rx.recv_timeout(Duration::from_secs(5)).is_ok();
            // First (stale) probe claims due; the re-probe disagrees.
            Some(reconfigured && call == 0)
        };
        let evaluation = store
            .evaluate_and_stamp_agent_schedule(
                EvaluateScheduleParams {
                    pairing_id: &pairing_id,
                    now: 1_200,
                    lock_deadline: None,
                },
                &probe,
            )
            .expect("evaluate reconfigured schedule");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "new condition was re-probed"
        );
        assert_eq!(evaluation.condition_met, Some(false));
        assert!(
            !evaluation.due,
            "stale first-probe verdict must not stamp due"
        );
        let snapshot = store
            .agent_settings_snapshot(&pairing_id, None)
            .expect("snapshot");
        assert_eq!(snapshot.schedule.last_evaluated_at_unix_secs, Some(1_200));
        assert_eq!(snapshot.schedule.last_due_at_unix_secs, None);
    }

    fn trigger_consent(threshold_bytes: u64) -> crate::agent_schedule::ScheduleConsent {
        crate::agent_schedule::ScheduleConsent::Enabled(
            crate::agent_schedule::ScheduleSpec::Trigger {
                condition: crate::agent_schedule::TriggerCondition::FreeSpaceBelow {
                    path: "C:\\".to_string(),
                    threshold_bytes,
                },
            },
        )
    }

    /// Probe that reconfigures the schedule to a fresh trigger on
    /// every call (so each stamp transaction sees a condition its
    /// snapshot did not probe and retries) and claims the condition
    /// holds. On calls past the stamp-attempt bound it instead
    /// applies `final_consent` when given: the old final-snapshot
    /// path probed a fifth time there, the fail-closed path must not.
    fn exhaustion_probe(
        store: std::sync::Arc<PairingStore>,
        pairing_id: String,
        final_consent: Option<crate::agent_schedule::ScheduleConsent>,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        impl Fn(&crate::agent_schedule::TriggerCondition) -> Option<bool>,
    ) {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probe_calls = std::sync::Arc::clone(&calls);
        let probe = move |_: &crate::agent_schedule::TriggerCondition| {
            let call = probe_calls.fetch_add(1, Ordering::SeqCst);
            let mut consent = trigger_consent(1_000 + call as u64);
            if call >= 4 {
                if let Some(final_consent) = &final_consent {
                    consent = final_consent.clone();
                }
            }
            let _ = store.set_agent_schedule(SetAgentScheduleParams {
                pairing_id: &pairing_id,
                consent: &consent,
                now: 1_000,
            });
            Some(true)
        };
        (calls, probe)
    }

    #[test]
    fn exhausted_schedule_stamps_fail_closed_when_schedule_disabled_during_probe() {
        // Regression: if every stamp attempt loses the reconfigure
        // race and the schedule is disabled during the would-be
        // final probe, the call must fail closed — an unstamped
        // snapshot verdict could report `due` for the disabled
        // schedule.
        let (store, pairing_id, _credential) = trigger_schedule_store();
        let (calls, probe) = exhaustion_probe(
            std::sync::Arc::clone(&store),
            pairing_id.clone(),
            Some(crate::agent_schedule::ScheduleConsent::Declined),
        );
        let result = store.evaluate_and_stamp_agent_schedule(
            EvaluateScheduleParams {
                pairing_id: &pairing_id,
                now: 1_200,
                lock_deadline: None,
            },
            &probe,
        );
        assert_eq!(result.err(), Some(PairingError::PersistFailed));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "exhaustion must not probe a fifth time"
        );
        let snapshot = store
            .agent_settings_snapshot(&pairing_id, None)
            .expect("snapshot");
        assert_eq!(snapshot.schedule.last_due_at_unix_secs, None);
    }

    #[test]
    fn exhausted_schedule_stamps_fail_closed_for_due_interval_snapshot() {
        // Regression: if the schedule becomes a due interval during
        // the would-be final probe, exhaustion must fail closed —
        // returning the interval verdict without stamping it would
        // leave the due anchor unadvanced, so every later query
        // would report due again.
        let (store, pairing_id, _credential) = trigger_schedule_store();
        let (calls, probe) = exhaustion_probe(
            std::sync::Arc::clone(&store),
            pairing_id.clone(),
            Some(crate::agent_schedule::ScheduleConsent::Enabled(
                crate::agent_schedule::ScheduleSpec::Interval { interval_secs: 100 },
            )),
        );
        let result = store.evaluate_and_stamp_agent_schedule(
            EvaluateScheduleParams {
                pairing_id: &pairing_id,
                now: 1_200,
                lock_deadline: None,
            },
            &probe,
        );
        assert_eq!(result.err(), Some(PairingError::PersistFailed));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "exhaustion must not probe a fifth time"
        );
        let snapshot = store
            .agent_settings_snapshot(&pairing_id, None)
            .expect("snapshot");
        assert_eq!(snapshot.schedule.last_due_at_unix_secs, None);
        assert_eq!(snapshot.schedule.last_evaluated_at_unix_secs, None);
    }
}
