//! Pure schedule-logic tests (#199): consent resolution matrix, setup
//! bundle questions/defaults, and deterministic pull-only evaluation
//! with an injected clock instant and condition probe.

use super::*;

/// Setup answers accepting scheduling with no explicit choices.
fn accepted_answers() -> SetupAnswers {
    SetupAnswers {
        scheduling_enabled: true,
        mode: None,
        interval_secs: None,
        trigger: None,
    }
}

/// A free-space trigger condition fixture (synthetic path, never probed
/// for real in the pure tests — the probe is injected).
fn free_space_trigger(threshold_bytes: u64) -> TriggerCondition {
    TriggerCondition::FreeSpaceBelow {
        path: "C:\\Temp\\Fixture".to_string(),
        threshold_bytes,
    }
}

/// Stored interval schedule configured at `configured_at`, never yet
/// evaluated.
fn stored_interval(interval_secs: u64, configured_at: u64) -> StoredAgentSchedule {
    StoredAgentSchedule {
        consent: ScheduleConsent::Enabled(ScheduleSpec::Interval { interval_secs }),
        configured_at_unix_secs: configured_at,
        last_evaluated_at_unix_secs: None,
        last_due_at_unix_secs: None,
    }
}

/// Probe reporting the condition met iff free bytes are below the
/// fixture threshold of 100.
fn below_threshold_probe(free_bytes: u64) -> impl Fn(&TriggerCondition) -> Option<bool> {
    move |condition| match condition {
        TriggerCondition::FreeSpaceBelow {
            threshold_bytes, ..
        } => Some(free_bytes < *threshold_bytes),
    }
}

#[test]
fn declined_scheduling_resolves_to_explicit_no_schedule() {
    let answers = SetupAnswers {
        scheduling_enabled: false,
        mode: Some(ScheduleMode::Interval),
        interval_secs: Some(3600),
        trigger: None,
    };
    assert_eq!(
        ScheduleConsent::resolve(&answers),
        Ok(ScheduleConsent::Declined),
        "declining scheduling must resolve to the explicit none state, \
         ignoring any mode/value the bundle still carried"
    );
}

#[test]
fn accepted_scheduling_without_choices_defaults_to_weekly_interval() {
    assert_eq!(
        ScheduleConsent::resolve(&accepted_answers()),
        Ok(ScheduleConsent::Enabled(ScheduleSpec::Interval {
            interval_secs: WEEKLY_INTERVAL_SECS,
        })),
        "accepting scheduling with no explicit choice must propose weekly"
    );
    assert_eq!(
        WEEKLY_INTERVAL_SECS, 604_800,
        "weekly is seven days in seconds"
    );
}

#[test]
fn accepted_interval_mode_uses_custom_interval_or_weekly_default() {
    let custom = SetupAnswers {
        interval_secs: Some(3_600),
        mode: Some(ScheduleMode::Interval),
        ..accepted_answers()
    };
    assert_eq!(
        ScheduleConsent::resolve(&custom),
        Ok(ScheduleConsent::Enabled(ScheduleSpec::Interval {
            interval_secs: 3_600,
        }))
    );
    let defaulted = SetupAnswers {
        mode: Some(ScheduleMode::Interval),
        ..accepted_answers()
    };
    assert_eq!(
        ScheduleConsent::resolve(&defaulted),
        Ok(ScheduleConsent::Enabled(ScheduleSpec::Interval {
            interval_secs: WEEKLY_INTERVAL_SECS,
        })),
        "interval mode without a value falls back to the weekly default"
    );
}

#[test]
fn accepted_trigger_mode_requires_a_trigger_condition() {
    let missing = SetupAnswers {
        mode: Some(ScheduleMode::Trigger),
        ..accepted_answers()
    };
    assert_eq!(
        ScheduleConsent::resolve(&missing),
        Err(ScheduleSetupError::TriggerRequired),
        "trigger mode without a condition has no safe default"
    );
    let present = SetupAnswers {
        mode: Some(ScheduleMode::Trigger),
        trigger: Some(free_space_trigger(1_000)),
        ..accepted_answers()
    };
    assert_eq!(
        ScheduleConsent::resolve(&present),
        Ok(ScheduleConsent::Enabled(ScheduleSpec::Trigger {
            condition: free_space_trigger(1_000),
        }))
    );
}

#[test]
fn zero_interval_is_rejected() {
    let answers = SetupAnswers {
        interval_secs: Some(0),
        mode: Some(ScheduleMode::Interval),
        ..accepted_answers()
    };
    assert_eq!(
        ScheduleConsent::resolve(&answers),
        Err(ScheduleSetupError::InvalidInterval),
        "a zero interval would be perpetually due"
    );
}

#[test]
fn setup_bundle_asks_scheduling_mode_and_value_with_weekly_default() {
    let bundle = build_setup_bundle();
    let ids: Vec<&str> = bundle
        .questions
        .iter()
        .map(|question| question.id.as_str())
        .collect();
    assert_eq!(
        ids,
        ["scheduling_enabled", "schedule_mode", "schedule_value"],
        "the bundle must ask enabled?, interval-or-trigger?, and what value"
    );
    for question in &bundle.questions {
        assert!(
            !question.prompt.trim().is_empty(),
            "every setup question must carry a prompt: {question:?}"
        );
    }
    assert_eq!(
        bundle.proposed_default,
        ScheduleSpec::Interval {
            interval_secs: WEEKLY_INTERVAL_SECS,
        },
        "the proposed default when accepted is weekly"
    );
}

#[test]
fn declined_evaluation_is_never_due_and_has_no_next_due() {
    let stored = StoredAgentSchedule::default();
    let evaluation = evaluate_schedule(&stored, 9_999_999, &|_| Some(true));
    assert!(!evaluation.due, "no schedule exists when declined");
    assert_eq!(evaluation.next_due_at_unix_secs, None);
    assert_eq!(evaluation.condition_met, None);
    assert_eq!(evaluation.consent, ScheduleConsent::Declined);
}

#[test]
fn interval_evaluation_is_deterministic_from_configured_anchor() {
    let stored = stored_interval(100, 1_000);
    let early = evaluate_schedule(&stored, 1_099, &|_| None);
    assert!(!early.due, "not yet one interval after configuration");
    assert_eq!(early.next_due_at_unix_secs, Some(1_100));
    let due = evaluate_schedule(&stored, 1_100, &|_| None);
    assert!(due.due, "due exactly one interval after configuration");
    assert_eq!(due.next_due_at_unix_secs, Some(1_100));
}

#[test]
fn interval_evaluation_reanchors_on_last_due_stamp_not_on_queries() {
    let mut stored = stored_interval(100, 1_000);
    // A query at the due instant reports due; recording that due
    // verdict re-anchors, so an immediate re-query is not due again
    // (due edge reported once).
    let first = evaluate_schedule(&stored, 1_100, &|_| None);
    assert!(first.due);
    stored.last_due_at_unix_secs = Some(first.evaluated_at_unix_secs);
    let second = evaluate_schedule(&stored, 1_100, &|_| None);
    assert!(!second.due, "re-query at the same instant must not re-fire");
    assert_eq!(second.next_due_at_unix_secs, Some(1_200));
    // A non-due query stamp alone must NOT move the anchor: polling
    // frequently can never postpone due-ness.
    stored.last_evaluated_at_unix_secs = Some(1_150);
    let polled = evaluate_schedule(&stored, 1_199, &|_| None);
    assert!(!polled.due);
    assert_eq!(
        polled.next_due_at_unix_secs,
        Some(1_200),
        "the anchor stays at the last due stamp, not the last query"
    );
    let later = evaluate_schedule(&stored, 1_200, &|_| None);
    assert!(later.due, "due again one interval after the due stamp");
}

#[test]
fn trigger_evaluation_reports_condition_only_when_queried() {
    let stored = StoredAgentSchedule {
        consent: ScheduleConsent::Enabled(ScheduleSpec::Trigger {
            condition: free_space_trigger(100),
        }),
        configured_at_unix_secs: 500,
        last_evaluated_at_unix_secs: None,
        last_due_at_unix_secs: None,
    };
    let calm = evaluate_schedule(&stored, 600, &below_threshold_probe(150));
    assert!(!calm.due, "150 free bytes is not below the 100 threshold");
    assert_eq!(calm.condition_met, Some(false));
    let low = evaluate_schedule(&stored, 700, &below_threshold_probe(50));
    assert!(low.due, "50 free bytes is below the 100 threshold");
    assert_eq!(low.condition_met, Some(true));
    let unknown = evaluate_schedule(&stored, 800, &|_| None);
    assert!(!unknown.due, "an unavailable probe never fires fail-closed");
    assert_eq!(unknown.condition_met, None);
}

#[test]
fn evaluation_without_query_has_no_side_effect_on_stored_schedule() {
    // Purity: evaluating is a pure function of (stored, now, probe);
    // nothing stamps or mutates until the service records the query.
    let stored = stored_interval(WEEKLY_INTERVAL_SECS, 1_000);
    let before = stored.clone();
    let _ = evaluate_schedule(&stored, 1_000 + WEEKLY_INTERVAL_SECS, &|_| Some(true));
    assert_eq!(
        stored, before,
        "evaluation itself must not mutate the schedule"
    );
}
