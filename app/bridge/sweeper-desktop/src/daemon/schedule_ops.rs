//! Schedule service operations (#199): applying setup-answer consent
//! (local setup authority), pull-only schedule evaluation on query,
//! and the audited denial of agent trust-policy writes. See ADR 0009.
//!
//! Pull-only guarantee: there is deliberately no timer, thread, or
//! push path here. A schedule is evaluated only inside
//! [`DaemonService::evaluate_agent_schedule`] when a principal
//! queries it; a disconnected agent receives no wakeup of any kind.

use std::time::Instant;

use serde_json::{json, Value};

use crate::agent_schedule::{
    ScheduleConsent, ScheduleSpec, SetupAnswers, StoredAgentSchedule, TriggerCondition,
};
use crate::clock::Clock;
use crate::pairing::{
    AuthenticatedPrincipal, EvaluateScheduleParams, RecordDenialParams, SetAgentScheduleParams,
};

use super::agent_roots::AgentSettingsError;
use super::service::DaemonService;

#[cfg(test)]
mod tests;

impl<C: Clock> DaemonService<C> {
    /// Apply setup answers to one pairing's schedule (#199). LOCAL
    /// setup authority: callers are the local user paths that
    /// collected the answers (GUI/setup bundle); no MCP/agent surface
    /// reaches this operation, because schedule consent is the user's
    /// decision, not the agent's. Resolution is the pure
    /// [`ScheduleConsent::resolve`]: declining stores the explicit
    /// none state; accepting without a choice stores the weekly
    /// default. Invalid answers store nothing.
    pub fn configure_schedule_from_setup(
        &self,
        pairing_id: &str,
        answers: &SetupAnswers,
    ) -> Result<Value, AgentSettingsError> {
        let consent =
            ScheduleConsent::resolve(answers).map_err(AgentSettingsError::InvalidSchedule)?;
        let now = self.clock.now_unix_secs();
        self.store
            .set_agent_schedule(SetAgentScheduleParams {
                pairing_id,
                consent: &consent,
                now,
            })
            .map_err(|_| AgentSettingsError::Internal)?;
        Ok(json!({
            "consent": consent.label(),
            "schedule": schedule_payload(&consent),
            "configured_at_unix_secs": now,
        }))
    }

    /// Evaluate the principal's own schedule at query time (#199):
    /// interval due-ness from the configuration/evaluation stamps, or
    /// the trigger condition probed right now. The evaluation stamp
    /// write is the read's only side effect (enabled schedules only);
    /// nothing is evaluated, fired, or sent between queries, so a
    /// disconnected agent is never woken.
    pub fn evaluate_agent_schedule(
        &self,
        principal: &AuthenticatedPrincipal,
        lock_deadline: Instant,
    ) -> Result<Value, AgentSettingsError> {
        let now = self.clock.now_unix_secs();
        // Atomic decision+stamp (#199): the store computes the verdict
        // from current state and commits the stamp in one transaction,
        // so overlapping queries cannot both report due for one
        // interval from stale snapshots.
        let evaluation = self
            .store
            .evaluate_and_stamp_agent_schedule(
                EvaluateScheduleParams {
                    pairing_id: &principal.pairing_id,
                    now,
                    lock_deadline: Some(lock_deadline),
                },
                &production_trigger_probe,
            )
            .map_err(|_| AgentSettingsError::Internal)?;
        Ok(json!({
            "consent": evaluation.consent.label(),
            "schedule": schedule_payload(&evaluation.consent),
            "due": evaluation.due,
            "next_due_at_unix_secs": evaluation.next_due_at_unix_secs,
            "condition_met": evaluation.condition_met,
            "evaluated_at_unix_secs": evaluation.evaluated_at_unix_secs,
        }))
    }

    /// Deny an agent attempt to write the user-only trust policy
    /// (#199): always [`AgentSettingsError::TrustPolicyUserOnly`],
    /// always audited. The local GUI command remains the only writer;
    /// this seam exists so every agent-side attempt (service or MCP
    /// surface) funnels through one deterministic, audited denial.
    pub fn deny_agent_trust_write(
        &self,
        principal: &AuthenticatedPrincipal,
        lock_deadline: Instant,
    ) -> AgentSettingsError {
        // A failed audit persist retains the denial for retry inside
        // the store (`audit_agent_settings_denial`): the trust write
        // stays denied either way, but its audit record is never
        // silently lost.
        self.store.audit_agent_settings_denial(RecordDenialParams {
            pairing_id: &principal.pairing_id,
            event: "trust_policy_write_denied",
            now: self.clock.now_unix_secs(),
            lock_deadline: Some(lock_deadline),
        });
        AgentSettingsError::TrustPolicyUserOnly
    }
}

/// The production trigger probe: a free-space condition holds iff the
/// volume at the condition path currently reports fewer free bytes
/// than the threshold. An unqueryable volume yields `None`
/// (evaluation fails closed: not due).
fn production_trigger_probe(condition: &TriggerCondition) -> Option<bool> {
    match condition {
        TriggerCondition::FreeSpaceBelow {
            path,
            threshold_bytes,
        } => sweeper_core::free_bytes_at_path(path).map(|free| free < *threshold_bytes),
    }
}

/// Wire shape of a stored schedule for status/permissions payloads.
pub(crate) fn stored_schedule_payload(stored: &StoredAgentSchedule) -> Value {
    json!({
        "consent": stored.consent.label(),
        "schedule": schedule_payload(&stored.consent),
        "configured_at_unix_secs": stored.configured_at_unix_secs,
        "last_evaluated_at_unix_secs": stored.last_evaluated_at_unix_secs,
        "last_due_at_unix_secs": stored.last_due_at_unix_secs,
    })
}

/// Wire shape of a schedule consent/spec (never any host detail
/// beyond the consented trigger path the user themselves configured).
fn schedule_payload(consent: &ScheduleConsent) -> Value {
    match consent {
        ScheduleConsent::Declined => Value::Null,
        ScheduleConsent::Enabled(ScheduleSpec::Interval { interval_secs }) => json!({
            "kind": "interval",
            "interval_secs": interval_secs,
        }),
        ScheduleConsent::Enabled(ScheduleSpec::Trigger { condition }) => json!({
            "kind": "trigger",
            "condition": condition_payload(condition),
        }),
    }
}

/// Wire shape of one trigger condition.
fn condition_payload(condition: &TriggerCondition) -> Value {
    match condition {
        TriggerCondition::FreeSpaceBelow {
            path,
            threshold_bytes,
        } => json!({
            "kind": "free_space_below",
            "path": path,
            "threshold_bytes": threshold_bytes,
        }),
    }
}
