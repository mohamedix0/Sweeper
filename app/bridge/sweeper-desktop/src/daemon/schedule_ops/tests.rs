//! Schedule service tests (#199): consent application (declined /
//! weekly default / custom / trigger), pull-only evaluation with the
//! injected clock, bundle round-trip, and the user-only trust write
//! boundary. Trigger thresholds of 0 and u64::MAX make the real
//! free-space probe deterministic without injectable probe seams.

use super::super::agent_roots::AgentSettingsError;
use super::*;
use crate::agent_schedule::{
    build_setup_bundle, ScheduleConsent, ScheduleMode, ScheduleSpec, SetupAnswers,
    TriggerCondition, WEEKLY_INTERVAL_SECS,
};
use crate::clock::FixedClock;
use crate::pairing::{AuthenticatedPrincipal, PairingStore};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// One arranged schedule scenario: in-memory pairing store with one
/// redeemed pairing, service, and the shared test clock.
struct ScheduleFixture {
    store: Arc<PairingStore>,
    service: DaemonService<FixedClock>,
    clock: FixedClock,
    principal: AuthenticatedPrincipal,
}

impl ScheduleFixture {
    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(30)
    }

    fn snapshot_schedule(&self) -> crate::agent_schedule::StoredAgentSchedule {
        self.store
            .agent_settings_snapshot(&self.principal.pairing_id, None)
            .expect("snapshot")
            .schedule
    }

    fn evaluate(&self) -> serde_json::Value {
        self.service
            .evaluate_agent_schedule(&self.principal, self.deadline())
            .expect("evaluate")
    }

    fn audit_events(&self) -> Vec<String> {
        self.store.audit_event_names(&self.principal.pairing_id)
    }
}

fn schedule_fixture() -> ScheduleFixture {
    let store = Arc::new(PairingStore::new_in_memory());
    let (_, code) = store
        .create("Schedule Host", || 1_000)
        .expect("create pairing");
    let redeemed = store.redeem(&code, || 1_100, None).expect("redeem pairing");
    let principal = store
        .authenticate(&redeemed.credential, None)
        .expect("authenticate");
    let clock = FixedClock::new(10_000);
    let service = DaemonService::<FixedClock>::with_job_components(
        Arc::clone(&store),
        clock.clone(),
        super::super::service::JobComponents {
            jobs: Arc::new(crate::jobs::JobStore::new_in_memory()),
            runner: super::super::service::production_scan_runner(),
            settings_provider: Arc::new(|| {
                super::super::settings_provider::clean_sanitized(
                    sweeper_core::settings::SweeperSettings::default(),
                )
            }),
            spawner: super::super::service::production_thread_spawner(),
            system_anchor_provider: Arc::new(|| None),
        },
    );
    ScheduleFixture {
        store,
        service,
        clock,
        principal,
    }
}

/// Answers accepting scheduling with an explicit interval.
fn interval_answers(interval_secs: u64) -> SetupAnswers {
    SetupAnswers {
        scheduling_enabled: true,
        mode: Some(ScheduleMode::Interval),
        interval_secs: Some(interval_secs),
        trigger: None,
    }
}

/// Answers accepting scheduling with a free-space trigger.
fn trigger_answers(threshold_bytes: u64) -> SetupAnswers {
    SetupAnswers {
        scheduling_enabled: true,
        mode: Some(ScheduleMode::Trigger),
        interval_secs: None,
        trigger: Some(TriggerCondition::FreeSpaceBelow {
            path: "C:\\".to_string(),
            threshold_bytes,
        }),
    }
}

#[test]
fn declined_answers_install_no_schedule_and_evaluation_stays_inert() {
    let fx = schedule_fixture();
    let payload = fx
        .service
        .configure_schedule_from_setup(
            &fx.principal.pairing_id,
            &SetupAnswers {
                scheduling_enabled: false,
                mode: Some(ScheduleMode::Trigger),
                interval_secs: None,
                trigger: None,
            },
        )
        .expect("declined consent applies as explicit none");
    assert_eq!(payload["consent"], "declined");
    let stored = fx.snapshot_schedule();
    assert_eq!(stored.consent, ScheduleConsent::Declined);
    fx.clock.advance_secs(10 * WEEKLY_INTERVAL_SECS);
    let evaluation = fx.evaluate();
    assert_eq!(evaluation["consent"], "declined");
    assert_eq!(evaluation["due"], false, "declined schedules never fire");
    assert_eq!(
        fx.snapshot_schedule().last_evaluated_at_unix_secs,
        None,
        "a declined read stamps nothing (no schedule exists to anchor)"
    );
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "agent_schedule_declined"),
        "the declined decision is audited: {:?}",
        fx.audit_events()
    );
}

#[test]
fn accepted_answers_default_to_weekly_and_evaluate_pull_only() {
    let fx = schedule_fixture();
    fx.service
        .configure_schedule_from_setup(
            &fx.principal.pairing_id,
            &SetupAnswers {
                scheduling_enabled: true,
                mode: None,
                interval_secs: None,
                trigger: None,
            },
        )
        .expect("accepted consent applies");
    assert_eq!(
        fx.snapshot_schedule().consent,
        ScheduleConsent::Enabled(ScheduleSpec::Interval {
            interval_secs: WEEKLY_INTERVAL_SECS,
        }),
        "accepted without choices installs the weekly default"
    );
    // No evaluation happens until queried: stamps stay empty however
    // much time passes.
    fx.clock.advance_secs(WEEKLY_INTERVAL_SECS - 1);
    assert_eq!(fx.snapshot_schedule().last_evaluated_at_unix_secs, None);
    let early = fx.evaluate();
    assert_eq!(early["due"], false);
    assert_eq!(
        early["next_due_at_unix_secs"],
        10_000 + WEEKLY_INTERVAL_SECS
    );
    fx.clock.advance_secs(1);
    let due = fx.evaluate();
    assert_eq!(due["due"], true, "due one weekly interval after anchor");
    // The due query stamped the evaluation; an immediate re-query is
    // not due again (pull-only: disconnected agents never wake).
    let again = fx.evaluate();
    assert_eq!(again["due"], false, "due edge is reported once per query");
    assert_eq!(
        fx.snapshot_schedule().last_evaluated_at_unix_secs,
        Some(10_000 + WEEKLY_INTERVAL_SECS)
    );
}

#[test]
fn concurrent_interval_queries_report_due_exactly_once() {
    // Regression (#199 CodeRabbit): two workers::{evaluate} interleaved
    // between snapshot and stamp used to both report due for one
    // interval. The decision+stamp now commit in one store
    // transaction, so exactly one concurrent query wins the due edge.
    let fx = schedule_fixture();
    fx.service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &interval_answers(100))
        .expect("interval applies");
    fx.clock.advance_secs(100);

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let due_count = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let barrier = std::sync::Arc::clone(&barrier);
            let due_count = &due_count;
            let fx = &fx;
            scope.spawn(move || {
                barrier.wait();
                if fx.evaluate()["due"] == true {
                    due_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(
        due_count.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one concurrent query reports due per interval"
    );
    assert_eq!(
        fx.snapshot_schedule().last_due_at_unix_secs,
        Some(10_100),
        "the winning query re-anchors the interval"
    );
    assert_eq!(fx.evaluate()["due"], false, "re-query stays not-due");
}

#[test]
fn custom_interval_and_trigger_specs_are_stored() {
    let fx = schedule_fixture();
    fx.service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &interval_answers(3_600))
        .expect("custom interval applies");
    assert_eq!(
        fx.snapshot_schedule().consent,
        ScheduleConsent::Enabled(ScheduleSpec::Interval {
            interval_secs: 3_600
        })
    );
    fx.clock.advance_secs(3_600);
    assert_eq!(fx.evaluate()["due"], true);

    fx.service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &trigger_answers(u64::MAX))
        .expect("trigger applies");
    assert_eq!(
        fx.snapshot_schedule().consent,
        ScheduleConsent::Enabled(ScheduleSpec::Trigger {
            condition: TriggerCondition::FreeSpaceBelow {
                path: "C:\\".to_string(),
                threshold_bytes: u64::MAX,
            },
        })
    );
    let fired = fx.evaluate();
    assert_eq!(
        fired["due"], true,
        "free space is always below u64::MAX, so the trigger holds"
    );
    assert_eq!(fired["condition_met"], true);

    fx.service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &trigger_answers(0))
        .expect("zero-threshold trigger applies");
    let calm = fx.evaluate();
    assert_eq!(calm["due"], false, "free space is never below zero");
    assert_eq!(calm["condition_met"], false);
}

#[test]
fn invalid_setup_answers_are_rejected_without_storing() {
    let fx = schedule_fixture();
    let err = fx
        .service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &interval_answers(0))
        .expect_err("zero interval must be rejected");
    assert_eq!(
        err,
        AgentSettingsError::InvalidSchedule(
            crate::agent_schedule::ScheduleSetupError::InvalidInterval
        )
    );
    assert_eq!(
        fx.snapshot_schedule().consent,
        ScheduleConsent::Declined,
        "a rejected configure leaves the prior explicit-none state"
    );
}

#[test]
fn setup_bundle_round_trips_through_typed_configure() {
    let fx = schedule_fixture();
    let bundle = build_setup_bundle();
    // The bundle's proposed default applied to accepted answers
    // resolves to the same weekly interval consent.
    let accepted = SetupAnswers {
        scheduling_enabled: true,
        mode: None,
        interval_secs: None,
        trigger: None,
    };
    let from_bundle = ScheduleConsent::Enabled(bundle.proposed_default.clone());
    let resolved = ScheduleConsent::resolve(&accepted).expect("resolve bundle default");
    assert_eq!(resolved, from_bundle);
    fx.service
        .configure_schedule_from_setup(&fx.principal.pairing_id, &accepted)
        .expect("bundle answers apply through the typed op");
    assert_eq!(fx.snapshot_schedule().consent, from_bundle);
}

#[test]
fn agent_trust_write_is_denied_audited_and_local_write_still_works() {
    let fx = schedule_fixture();
    let err = fx
        .service
        .deny_agent_trust_write(&fx.principal, fx.deadline());
    assert_eq!(err, AgentSettingsError::TrustPolicyUserOnly);
    assert!(
        fx.audit_events()
            .iter()
            .any(|event| event == "trust_policy_write_denied"),
        "attempted trust writes are audited: {:?}",
        fx.audit_events()
    );
    // The local user path remains the only writer.
    fx.service
        .job_store()
        .replace_trust_rules(
            vec![crate::jobs::TrustRule {
                pairing_id: fx.principal.pairing_id.clone(),
                category: "user-temp".to_string(),
                risk: "Safe".to_string(),
                scope: "*".to_string(),
                agent_approval_sufficient: true,
            }],
            20_000,
        )
        .expect("local trust write");
    let permissions = fx
        .service
        .effective_permissions(&fx.principal)
        .expect("permissions read");
    assert_eq!(
        permissions["trust_rules"].as_array().expect("rules").len(),
        1
    );
    assert_eq!(
        permissions["trust_policy_writable"], false,
        "the trust policy is read-only for agents"
    );
    assert_eq!(
        permissions["grants_revision"], fx.principal.grants_revision,
        "the effective-permissions read carries the grant revision"
    );
    assert_eq!(permissions["schedule"]["consent"], "declined");
}
