//! Job-fixture scan-runner doubles (#193): canned/blocking/tier-respecting
//! runners injected through the daemon `ScanRunner` seam (tests never scan
//! real paths), the gate/release helpers they share, and the
//! developer-caches settings-shape assertions.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::jobfix_paths::*;
use super::jobfix_reports::canned_report;
use sweeper_core::scanner::{ScanItem, ScanProgress, TargetScanResult};
use sweeper_core::{Risk, Tier};
pub fn canned_runner() -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(|_settings, cancel: Arc<AtomicBool>, progress| {
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        if let Some(cb) = &progress {
            cb(ScanProgress {
                completed_targets: 2,
                total_targets: 2,
                current_target_id: None,
                current_target_name: None,
                scanned_items: 60,
                scanned_bytes: 600,
            });
        }
        Ok(canned_report())
    })
}

pub fn blocking_runner(
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<AtomicBool>,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel, progress| {
        entered.store(true, Ordering::Relaxed);
        let (lock, gate) = &*released;
        let mut done = lock.lock().expect("gate lock");
        while !*done {
            if cancel.load(Ordering::Relaxed) {
                return Err(sweeper_core::scanner::ScanError::Cancelled);
            }
            // Emit progress like the real scanner so cross-process cancel
            // polling (persisted flag -> worker atomic) is exercised.
            if let Some(cb) = &progress {
                cb(ScanProgress {
                    completed_targets: 0,
                    total_targets: 2,
                    current_target_id: None,
                    current_target_name: Some("User Temp".to_string()),
                    scanned_items: 1,
                    scanned_bytes: 10,
                });
            }
            let (guard, _) = gate
                .wait_timeout(done, Duration::from_millis(10))
                .expect("gate wait");
            done = guard;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        Ok(canned_report())
    })
}

pub fn release_gate(released: &Arc<(Mutex<bool>, std::sync::Condvar)>) {
    let (lock, gate) = &**released;
    *lock.lock().expect("gate lock") = true;
    gate.notify_all();
}

pub fn wait_entered(entered: &Arc<AtomicBool>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !entered.load(Ordering::Relaxed) {
        assert!(Instant::now() < deadline, "worker never entered the runner");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Assert the seen settings shape for the developer-caches profile (tiers).
pub fn assert_developer_caches_tiers(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert_eq!(seen.len(), 1, "runner invoked exactly once");
    assert!(!seen[0].enable_tier1, "Tier 1 off for developer-caches");
    assert!(seen[0].enable_tier2, "Tier 2 on for developer-caches");
}

/// Assert the seen settings exclusions for developer-caches (Tier 3, paths).
pub fn assert_developer_caches_exclusions(seen: &[sweeper_core::settings::SweeperSettings]) {
    assert!(!seen[0].enable_tier3, "Tier 3 off for developer-caches");
    assert!(
        seen[0].custom_paths.is_empty(),
        "no Custom Paths for developer-caches"
    );
}

/// A runner double that honours tier toggles exactly like the production
/// scanner (a disabled tier contributes no targets), records the settings it
/// was handed, and drops Protected-risk targets (the scanner's downstream
/// Protected Path exclusion at this seam). Optionally adds one Protected
/// Tier 1 target so tests can prove it never reaches a report.
pub fn tier_respecting_runner(
    seen: Arc<Mutex<Vec<sweeper_core::settings::SweeperSettings>>>,
    include_protected_target: bool,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |settings, _cancel, _progress| {
        seen.lock().expect("seen lock").push(settings.clone());
        let mut report = canned_report();
        if include_protected_target {
            report.targets.push(TargetScanResult {
                target_id: "protected-fixture".to_string(),
                target_name: "Protected Fixture".to_string(),
                tier: Tier::Tier1,
                risk: Risk::Protected,
                resolved_paths: vec![sandbox_fixture_path("Protected")],
                scanned: true,
                status_reason: None,
                total_bytes: 10,
                eligible_bytes: 10,
                file_count: 1,
                eligible_count: 1,
                skipped_count: 0,
                skipped_reasons: BTreeMap::new(),
                skipped_diagnostics: Vec::new(),
                items: vec![ScanItem {
                    id: "protected::x".to_string(),
                    target_id: "protected-fixture".to_string(),
                    path: sandbox_fixture_path("Protected/secret.tmp"),
                    file_identity: None,
                    size: 10,
                    mtime_unix_secs: 1_700_000_000,
                    age_eligible: true,
                }],
            });
        }
        report.targets.retain(|target| {
            let tier_enabled = match target.tier {
                Tier::Tier1 => settings.enable_tier1,
                Tier::Tier2 => settings.enable_tier2,
                Tier::Tier3 => settings.enable_tier3,
            };
            tier_enabled && target.risk != Risk::Protected
        });
        Ok(report)
    })
}

pub fn settings_provider_with(
    settings: sweeper_core::settings::SweeperSettings,
) -> sweeper_desktop::daemon::SettingsProvider {
    Arc::new(move || sweeper_core::settings::SanitizedSettings {
        settings: settings.clone(),
        warnings: Vec::new(),
        discovery_warnings: Vec::new(),
    })
}

/// A blocking runner that NEVER emits progress: the scanner cancellation
/// flag is its only exit, so persisted-cancel delivery depends entirely
/// on the worker's watcher thread polling the store.
pub fn no_progress_blocking_runner(
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<AtomicBool>,
) -> sweeper_desktop::daemon::ScanRunner {
    Arc::new(move |_settings, cancel, _progress| {
        entered.store(true, Ordering::Relaxed);
        let (lock, gate) = &*released;
        let mut done = lock.lock().expect("gate lock");
        while !*done {
            if cancel.load(Ordering::Relaxed) {
                return Err(sweeper_core::scanner::ScanError::Cancelled);
            }
            let (guard, _) = gate
                .wait_timeout(done, Duration::from_millis(10))
                .expect("gate wait");
            done = guard;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(sweeper_core::scanner::ScanError::Cancelled);
        }
        Ok(canned_report())
    })
}
