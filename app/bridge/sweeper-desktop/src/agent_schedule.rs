//! Agent schedule consent, setup answers, and pull-only evaluation
//! (#199): pure types and deterministic logic shared by the pairing
//! store (persistence), the daemon service (evaluation on query), and
//! the host setup bundle. No timers, threads, or wakeup semantics live
//! here — a schedule is only ever evaluated when a principal queries
//! it (see ADR 0009).

use serde::{Deserialize, Serialize};

#[cfg(test)]
mod tests;

/// Proposed default interval when the user accepts scheduling without
/// choosing another mode or value: one week, in seconds.
pub const WEEKLY_INTERVAL_SECS: u64 = 604_800;

/// How a consented schedule fires: on a fixed interval, or when a
/// stored condition trigger holds at query time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleMode {
    /// Fire once per elapsed interval.
    Interval,
    /// Fire when the trigger condition holds when queried.
    Trigger,
}

/// A condition evaluated (only) when the schedule is queried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerCondition {
    /// Fires when the free bytes readable at `path` drop below
    /// `threshold_bytes`. The path only selects the drive to probe; it
    /// is never opened or traversed.
    FreeSpaceBelow {
        /// Probe path whose drive free space decides the trigger.
        path: String,
        /// Fire when free bytes are strictly below this threshold.
        threshold_bytes: u64,
    },
}

/// A consented schedule specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduleSpec {
    /// Fire every `interval_secs` seconds, anchored at the last
    /// evaluation (or configuration) stamp.
    Interval {
        /// Seconds between interval firings.
        interval_secs: u64,
    },
    /// Fire when `condition` holds at query time.
    Trigger {
        /// The condition evaluated on query.
        condition: TriggerCondition,
    },
}

/// The user's scheduling decision for one pairing. `Declined` is an
/// explicit none state — persisted like any other consent, never an
/// empty/default schedule that could silently fire.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ScheduleConsent {
    /// The user declined scheduling (or was never asked): no schedule.
    #[default]
    Declined,
    /// The user consented to the carried schedule specification.
    Enabled(ScheduleSpec),
}

/// The user's answers to the setup bundle's scheduling questions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAnswers {
    /// Whether scheduling is enabled at all.
    #[serde(default)]
    pub scheduling_enabled: bool,
    /// Interval-based or trigger-based; `None` takes the proposed
    /// default (weekly interval) when scheduling is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ScheduleMode>,
    /// Requested interval in seconds; `None` takes the weekly default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    /// Requested trigger condition (trigger mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<TriggerCondition>,
}

/// Why setup answers cannot resolve to a consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleSetupError {
    /// An interval of zero would be perpetually due.
    InvalidInterval,
    /// Trigger mode was chosen without a condition, which has no safe
    /// default.
    TriggerRequired,
    /// The trigger condition is malformed (e.g. an empty probe path).
    InvalidTrigger,
}

impl ScheduleConsent {
    /// Resolve setup answers to a consent. Declining always wins: no
    /// schedule is created, whatever mode/value the bundle carried.
    /// Accepting without a mode (or with interval mode but no value)
    /// takes the proposed weekly default. Trigger mode requires an
    /// explicit condition.
    pub fn resolve(answers: &SetupAnswers) -> Result<Self, ScheduleSetupError> {
        if !answers.scheduling_enabled {
            return Ok(Self::Declined);
        }
        match answers.mode.unwrap_or(ScheduleMode::Interval) {
            ScheduleMode::Interval => interval_consent(answers.interval_secs),
            ScheduleMode::Trigger => trigger_consent(answers.trigger.as_ref()),
        }
    }

    /// The consent's wire label (`declined`/`enabled`).
    pub fn label(&self) -> &'static str {
        match self {
            Self::Declined => "declined",
            Self::Enabled(_) => "enabled",
        }
    }
}

/// Resolve the interval branch of [`ScheduleConsent::resolve`].
fn interval_consent(interval_secs: Option<u64>) -> Result<ScheduleConsent, ScheduleSetupError> {
    let interval_secs = interval_secs.unwrap_or(WEEKLY_INTERVAL_SECS);
    if interval_secs == 0 {
        return Err(ScheduleSetupError::InvalidInterval);
    }
    Ok(ScheduleConsent::Enabled(ScheduleSpec::Interval {
        interval_secs,
    }))
}

/// Resolve the trigger branch of [`ScheduleConsent::resolve`].
fn trigger_consent(
    trigger: Option<&TriggerCondition>,
) -> Result<ScheduleConsent, ScheduleSetupError> {
    let condition = trigger.ok_or(ScheduleSetupError::TriggerRequired)?;
    validate_trigger_condition(condition)?;
    Ok(ScheduleConsent::Enabled(ScheduleSpec::Trigger {
        condition: condition.clone(),
    }))
}

/// A trigger condition must name a probe path; anything else about it
/// (drive existence, free-space readability) is decided at evaluation
/// time, fail-closed.
fn validate_trigger_condition(condition: &TriggerCondition) -> Result<(), ScheduleSetupError> {
    match condition {
        TriggerCondition::FreeSpaceBelow { path, .. } if path.trim().is_empty() => {
            Err(ScheduleSetupError::InvalidTrigger)
        }
        TriggerCondition::FreeSpaceBelow { .. } => Ok(()),
    }
}

/// The persisted schedule for one pairing: the consent, when it was
/// configured, and the stamp of the most recent query evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAgentSchedule {
    /// The user's consent (explicit `Declined` by default).
    #[serde(default)]
    pub consent: ScheduleConsent,
    /// Configuration instant anchoring an interval schedule before its
    /// first evaluation.
    #[serde(default)]
    pub configured_at_unix_secs: u64,
    /// Last on-query evaluation stamp; `None` until first queried.
    #[serde(default)]
    pub last_evaluated_at_unix_secs: Option<u64>,
    /// Last evaluation instant that reported due; anchors the next
    /// interval. Non-due queries never move the anchor, so polling
    /// can never postpone due-ness indefinitely.
    #[serde(default)]
    pub last_due_at_unix_secs: Option<u64>,
}

/// The result of evaluating a stored schedule at one instant. Pure
/// output: recording the evaluation (stamping `last_evaluated`) is the
/// caller's explicit act, never a side effect of this computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleEvaluation {
    /// The consent that was evaluated.
    pub consent: ScheduleConsent,
    /// Whether the schedule fires at the queried instant.
    pub due: bool,
    /// Next instant an interval schedule becomes due, when one exists.
    pub next_due_at_unix_secs: Option<u64>,
    /// Trigger verdict when a trigger was evaluated (`None` when the
    /// probe was unavailable or no trigger exists).
    pub condition_met: Option<bool>,
    /// The queried instant this evaluation is stamped with.
    pub evaluated_at_unix_secs: u64,
}

/// Evaluate `stored` at `now`, consulting `probe` only for a trigger
/// condition. Pull-only: nothing here wakes, polls, or mutates — a
/// disconnected principal's schedule is inert until it queries.
pub fn evaluate_schedule(
    stored: &StoredAgentSchedule,
    now: u64,
    probe: &dyn Fn(&TriggerCondition) -> Option<bool>,
) -> ScheduleEvaluation {
    let base = ScheduleEvaluation {
        consent: stored.consent.clone(),
        due: false,
        next_due_at_unix_secs: None,
        condition_met: None,
        evaluated_at_unix_secs: now,
    };
    match &stored.consent {
        ScheduleConsent::Declined => base,
        ScheduleConsent::Enabled(ScheduleSpec::Interval { interval_secs }) => {
            interval_evaluation(base, stored, *interval_secs, now)
        }
        ScheduleConsent::Enabled(ScheduleSpec::Trigger { condition }) => {
            trigger_evaluation(base, condition, probe)
        }
    }
}

/// Interval verdict: due once at least one interval has elapsed since
/// the anchor (last DUE-reporting evaluation, else configuration). A
/// due verdict is reported once — the due stamp recorded by that
/// query re-anchors the next interval; non-due queries (however
/// frequent) never postpone it.
fn interval_evaluation(
    mut base: ScheduleEvaluation,
    stored: &StoredAgentSchedule,
    interval_secs: u64,
    now: u64,
) -> ScheduleEvaluation {
    let anchor = stored
        .last_due_at_unix_secs
        .unwrap_or(stored.configured_at_unix_secs);
    let next_due = anchor.saturating_add(interval_secs);
    base.due = now >= next_due;
    base.next_due_at_unix_secs = Some(next_due);
    base
}

/// Trigger verdict: due iff the probed condition holds right now. An
/// unavailable probe (`None`) never fires (fail-closed).
fn trigger_evaluation(
    mut base: ScheduleEvaluation,
    condition: &TriggerCondition,
    probe: &dyn Fn(&TriggerCondition) -> Option<bool>,
) -> ScheduleEvaluation {
    base.condition_met = probe(condition);
    base.due = base.condition_met == Some(true);
    base
}

/// One question the setup bundle asks the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupQuestion {
    /// Stable question identifier.
    pub id: String,
    /// Human-readable prompt shown to the user.
    pub prompt: String,
}

/// The host setup bundle (#199): the scheduling questions a setup flow
/// must ask, plus the proposed default applied when the user accepts
/// scheduling without choosing. Answers resolve through
/// [`ScheduleConsent::resolve`] — the same typed operation the local
/// setup path applies — so bundle output round-trips unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSetupBundle {
    /// The questions, in asking order.
    pub questions: Vec<SetupQuestion>,
    /// Proposed default when scheduling is accepted without a choice.
    pub proposed_default: ScheduleSpec,
}

/// Build the setup bundle: scheduling enabled?, interval-based or
/// trigger-based?, and what interval/trigger?
pub fn build_setup_bundle() -> AgentSetupBundle {
    AgentSetupBundle {
        questions: vec![
            SetupQuestion {
                id: "scheduling_enabled".to_string(),
                prompt: "Should Sweeper run periodic cleanup on a schedule?".to_string(),
            },
            SetupQuestion {
                id: "schedule_mode".to_string(),
                prompt: "Should the schedule be interval-based or trigger-based?".to_string(),
            },
            SetupQuestion {
                id: "schedule_value".to_string(),
                prompt: "What interval or trigger condition should the schedule use?".to_string(),
            },
        ],
        proposed_default: ScheduleSpec::Interval {
            interval_secs: WEEKLY_INTERVAL_SECS,
        },
    }
}
