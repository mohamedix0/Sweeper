use super::*;
use crate::remover::{self, CleanOptions, ValidatedItem};
use crate::scanner::allowlist::{scan_resolved_roots, ResolvedRootsScanCtx};
use sweeper_knowledge::{KnownFolder, Risk, Scope, Tier};

/// Parameters that differ between test targets. Shared so every test target
/// is assembled by exactly one builder and cannot drift in its fixed fields.
struct TargetSpec<'a> {
    id: &'a str,
    name: &'a str,
    tier: Tier,
    risk: Risk,
    known_folder: KnownFolder,
    relative_subpath: &'a str,
    scope: Scope,
    min_age_hours: u32,
}

const WHOLE_CACHE_TEST_SPEC: TargetSpec<'static> = TargetSpec {
    id: "uv-cache",
    name: "uv Cache",
    tier: Tier::Tier2,
    risk: Risk::Caution,
    known_folder: KnownFolder::LocalAppData,
    relative_subpath: r"uv\cache",
    scope: Scope::WholeCache,
    min_age_hours: 0,
};

/// The single assembly point for test TargetDefinitions.
fn build_target(spec: &TargetSpec<'_>) -> TargetDefinition {
    TargetDefinition {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        tier: spec.tier,
        risk: spec.risk,
        known_folder: spec.known_folder,
        relative_subpath: spec.relative_subpath.to_string(),
        scope: spec.scope,
        min_age_hours: spec.min_age_hours,
        description: "test".to_string(),
        requires_elevation: false,
    }
}

fn sample_target(id: &str, rel: &str) -> TargetDefinition {
    let spec = TargetSpec {
        id,
        name: id,
        tier: Tier::Tier1,
        risk: Risk::Safe,
        known_folder: KnownFolder::LocalAppData,
        relative_subpath: rel,
        scope: Scope::Contents,
        min_age_hours: 24,
    };
    build_target(&spec)
}

fn seed_node_modules_cache(sb: &sweeper_testkit::Sandbox) -> (std::path::PathBuf, CanonicalPath) {
    let root = sb.create_dir("uv-cache").unwrap();
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    std::fs::write(root.join("node_modules").join("pkg.bin"), vec![b'x'; 4096]).unwrap();
    std::fs::write(root.join("normal.bin"), vec![b'y'; 1024]).unwrap();
    let canon = CanonicalPath::from_existing_path(&root.to_string_lossy())
        .unwrap()
        .into_canonical();
    (root, canon)
}

fn whole_cache_test_target() -> TargetDefinition {
    build_target(&WHOLE_CACHE_TEST_SPEC)
}

fn estimate_whole_cache(target: &TargetDefinition, canon: &CanonicalPath) -> u64 {
    let roots = vec![(target.id.clone(), canon.clone())];
    let mut progress =
        ScanProgressRuntime::new(1, std::sync::Arc::new(AtomicBool::new(false)), None);
    let mut ctx = ResolvedRootsScanCtx {
        target,
        roots: &roots,
        min_age: Duration::from_secs(24 * 3600),
        now: SystemTime::now(),
        progress: &mut progress,
    };
    let mut out = empty_target_result(TargetResultMeta {
        target_id: target.id.clone(),
        target_name: target.name.clone(),
        tier: target.tier,
        risk: target.risk,
    });
    scan_resolved_roots(&mut ctx, &mut out).expect("whole-cache scan");
    assert_eq!(out.items.len(), 1);
    out.items[0].size
}

fn clean_whole_cache(
    sb: &sweeper_testkit::Sandbox,
    canon: &CanonicalPath,
    estimate: u64,
) -> remover::CleanReport {
    let item =
        ValidatedItem::from_whole_cache_root("wc-nm-1", "uv-cache", canon.as_str(), estimate)
            .expect("whole-cache root must validate");
    let journal = sb.create_dir("journal").unwrap();
    remover::execute_clean(
        vec![item],
        CleanOptions {
            preview_estimated_bytes: estimate,
            min_age: Duration::from_secs(24 * 3600),
            now: SystemTime::now(),
            journal_base_dir: Some(journal),
        },
    )
    .expect("whole-cache clean")
}

fn assert_estimate_and_clean(report: &remover::CleanReport, root: &std::path::Path, estimate: u64) {
    assert!(
        !report.aborted,
        "120% breaker must not trip: {:?}",
        report.abort_reason
    );
    assert!(!root.exists(), "whole cache root must be removed");
    assert!(
        report.bytes_freed >= estimate,
        "deleted bytes must cover the estimate: {} < {}",
        report.bytes_freed,
        estimate
    );
}

#[test]
fn whole_cache_estimate_matches_deleted_bytes_with_node_modules() {
    let sb = sweeper_testkit::Sandbox::new();
    let (root, canon) = seed_node_modules_cache(&sb);
    let estimated = estimate_whole_cache(&whole_cache_test_target(), &canon);
    assert_eq!(
        estimated,
        4096 + 1024,
        "node_modules bytes must be in the Preview estimate"
    );
    let canary =
        sweeper_testkit::CanaryTree::seed_external("whole-cache-parity").expect("seed canary");

    // The canary must be checked after a failure OR panic (plan §6.1), so run
    // the deletion and its assertions inside catch_unwind and verify before
    // resuming the panic. No Drop impl that can panic during unwinding.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let report = clean_whole_cache(&sb, &canon, estimated);
        assert_estimate_and_clean(&report, &root, estimated);
    }));
    sb.assert_sentinel_present();
    canary.verify().expect("canary must remain intact");
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn rejects_caller_supplied_target_shapes_via_lint() {
    let bad = vec![sample_target("bad", "Foo\\**\\Bar")];
    let err = scan_targets(bad, 24).unwrap_err().to_string();
    assert!(err.contains("**") || err.contains("glob"), "{err}");
}

#[test]
fn whole_cache_scan_emits_single_root_item_with_all_files_age_eligible() {
    let sb = sweeper_testkit::Sandbox::new();
    let root = sb.create_dir("uv-cache").unwrap();
    let nested = root.join("v1");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(nested.join("a.bin"), b"aaa").unwrap();
    std::fs::write(nested.join("b.bin"), b"bbbb").unwrap();
    let canon = CanonicalPath::from_existing_path(&root.to_string_lossy())
        .unwrap()
        .into_canonical();

    let target = TargetDefinition {
        id: "uv-cache".to_string(),
        name: "uv Cache".to_string(),
        tier: Tier::Tier2,
        risk: Risk::Caution,
        known_folder: KnownFolder::LocalAppData,
        relative_subpath: r"uv\cache".to_string(),
        scope: Scope::WholeCache,
        min_age_hours: 0,
        description: "test".to_string(),
        requires_elevation: false,
    };
    let roots = vec![(target.id.clone(), canon.clone())];
    let mut progress =
        ScanProgressRuntime::new(1, std::sync::Arc::new(AtomicBool::new(false)), None);
    let mut ctx = ResolvedRootsScanCtx {
        target: &target,
        roots: &roots,
        min_age: Duration::from_secs(24 * 3600),
        now: SystemTime::now(),
        progress: &mut progress,
    };
    let mut out = empty_target_result(TargetResultMeta {
        target_id: target.id.clone(),
        target_name: target.name.clone(),
        tier: target.tier,
        risk: target.risk,
    });

    scan_resolved_roots(&mut ctx, &mut out).expect("whole-cache scan");

    assert_eq!(out.items.len(), 1, "whole cache must be a single item");
    assert_eq!(out.items[0].path, canon.as_str());
    assert!(out.items[0].age_eligible, "no per-file age filtering");
    assert_eq!(out.items[0].size, 7);
    assert_eq!(out.eligible_bytes, 7);
    assert_eq!(out.eligible_count, 1);
}

fn assert_redirected_temp_guard_disabled(candidate: &str, expected_reason_fragment: &str) {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    let guard = evaluate_redirected_temp_candidate(Some(candidate), &user_temp);
    match guard {
        TempGuard::Disabled(reason) => {
            assert!(reason.contains(expected_reason_fragment), "{reason}");
        }
        TempGuard::Use(p) => panic!("expected disabled, got {p}"),
    }
}

#[test]
fn redirected_temp_guard_depth_lt_3_drive_root_disabled() {
    assert_redirected_temp_guard_disabled(r"C:\", "depth < 3");
}

#[test]
fn redirected_temp_guard_identical_to_user_temp_disabled() {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    assert_redirected_temp_guard_disabled(user_temp.as_str(), "identical");
}

#[test]
fn redirected_temp_guard_profile_root_disabled_as_protected_container() {
    let local = sweeper_winfs::resolve_known_folder(KnownFolderId::LocalAppData)
        .expect("resolve local appdata");
    let user_temp = CanonicalPath::from_existing_path(&local.join("Temp").to_string_lossy())
        .expect("user temp")
        .into_canonical();
    let profile =
        sweeper_winfs::resolve_known_folder(KnownFolderId::UserProfile).expect("resolve profile");
    let guard = evaluate_redirected_temp_candidate(Some(&profile.to_string_lossy()), &user_temp);
    match guard {
        TempGuard::Disabled(reason) => {
            assert!(
                reason.contains("protected") || reason.contains("depth < 3"),
                "{reason}"
            )
        }
        TempGuard::Use(p) => panic!("expected disabled, got {p}"),
    }
}

#[test]
fn progress_callback_invoked_for_target_lifecycle() {
    let target = sample_target("missing-target-progress", "SweeperNonExistentProgress\\Sub");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ScanProgress>::new()));
    let seen_cb = seen.clone();
    let cb: ScanProgressCallback = std::sync::Arc::new(move |p| {
        seen_cb.lock().unwrap().push(p);
    });
    let report = scan_targets_with_redirected_temp_and_elevation_overrides_with_progress(
        vec![target],
        AllowlistedScanControl {
            min_age_hours: 24,
            redirected_temp_candidate: None,
            elevation_target_root_overrides: &BTreeMap::new(),
            cancel: std::sync::Arc::new(AtomicBool::new(false)),
            progress_cb: Some(cb),
        },
    )
    .expect("scan should succeed");
    assert_eq!(report.targets.len(), 1);
    let events = seen.lock().unwrap();
    assert!(!events.is_empty(), "expected progress callbacks");
    assert_eq!(events[0].total_targets, 1);
    assert_eq!(
        events[0].current_target_id.as_deref(),
        Some("missing-target-progress")
    );
    let last = events.last().unwrap();
    assert_eq!(last.completed_targets, 1);
    assert_eq!(last.total_targets, 1);
}

#[test]
fn cooperative_cancel_returns_cancelled_error() {
    let targets = vec![
        sample_target("missing-cancel-a", "SweeperNonExistentCancel\\A"),
        sample_target("missing-cancel-b", "SweeperNonExistentCancel\\B"),
    ];
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cb: ScanProgressCallback = std::sync::Arc::new(move |_p| {
        cancel_cb.store(true, Ordering::Relaxed);
    });
    let err = scan_targets_with_redirected_temp_and_elevation_overrides_with_progress(
        targets,
        AllowlistedScanControl {
            min_age_hours: 24,
            redirected_temp_candidate: None,
            elevation_target_root_overrides: &BTreeMap::new(),
            cancel,
            progress_cb: Some(cb),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ScanError::Cancelled));
}

#[test]
fn settings_scan_cancel_interrupts_custom_path_phase() {
    let settings = crate::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: false,
        custom_paths: vec![r"C:\SweeperNonExistentCustomPathCancel\Nested".to_string()],
        ..crate::settings::SweeperSettings::default()
    };

    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cb: ScanProgressCallback = std::sync::Arc::new(move |p| {
        if p.current_target_id.as_deref() == Some("custom-path-1") {
            cancel_cb.store(true, Ordering::Relaxed);
        }
    });
    let err = scan_with_settings_options_and_elevation_with_progress(
        &settings,
        ScanSettingsOptions::default(),
        crate::ScanElevationContext::default(),
        ScanRunControl {
            cancel,
            progress_cb: Some(cb),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ScanError::Cancelled));
}

#[test]
fn settings_scan_cancel_interrupts_recycle_bin_phase() {
    let settings = crate::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: true,
        ..crate::settings::SweeperSettings::default()
    };

    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cb: ScanProgressCallback = std::sync::Arc::new(move |p| {
        if p.current_target_id.as_deref() == Some("recycle-bin") {
            cancel_cb.store(true, Ordering::Relaxed);
        }
    });
    let opts = ScanSettingsOptions {
        recycle_bin_roots: vec![r"C:\SweeperNonExistentRecycleBinCancel\Root".to_string()],
        ..ScanSettingsOptions::default()
    };
    let err = scan_with_settings_options_and_elevation_with_progress(
        &settings,
        opts,
        crate::ScanElevationContext::default(),
        ScanRunControl {
            cancel,
            progress_cb: Some(cb),
        },
    )
    .unwrap_err();
    assert!(matches!(err, ScanError::Cancelled));
}

#[test]
fn summarize_directory_for_scan_honors_cancellation() {
    use std::fs;
    let td = tempfile::tempdir().expect("tempdir");
    let root = td.path().join("stale-target");
    fs::create_dir_all(root.join("nested")).expect("nested dir");
    for i in 0..200u32 {
        fs::write(root.join(format!("f{i}.bin")), vec![b'x'; 16]).expect("write file");
    }
    for i in 0..50u32 {
        fs::write(root.join("nested").join(format!("n{i}.bin")), vec![b'y'; 8])
            .expect("write nested file");
    }
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_cb = cancel.clone();
    let cb: ScanProgressCallback = std::sync::Arc::new(move |_p| {
        cancel_cb.store(true, Ordering::Relaxed);
    });
    let mut progress = super::ScanProgressRuntime::new(1, cancel, Some(cb));
    let err = super::custom_tier3::summarize_directory_for_scan(
        &root,
        &mut progress,
        Some("stale-rust-target"),
        Some("Stale Rust target/"),
    )
    .unwrap_err();
    assert!(matches!(err, ScanError::Cancelled));
}

/// The guaranteed system-drive anchor (#193): with every tier off and only a
/// configured Custom Path present, the anchor target is still scanned in
/// the same run (configured locations kept), proving the Full profile's C:
/// guarantee does not depend on Known Folders, Windows location, or config.
#[test]
fn system_drive_anchor_is_scanned_in_sandbox_run() {
    let sb = sweeper_testkit::Sandbox::new();
    let anchor = sb
        .create_dir("Windows/SoftwareDistribution/Download")
        .unwrap();
    std::fs::write(anchor.join("seed.bin"), vec![b'x'; 64]).unwrap();
    let custom = sb.create_dir("configured-custom").unwrap();
    std::fs::write(custom.join("keep.bin"), vec![b'y'; 32]).unwrap();

    let settings = crate::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: false,
        custom_paths: vec![custom.to_string_lossy().into_owned()],
        system_drive_anchor_path: Some(anchor.to_string_lossy().into_owned()),
        ..crate::settings::SweeperSettings::default()
    };
    let report = scan_with_settings_options_and_elevation_with_progress(
        &settings,
        ScanSettingsOptions::default(),
        crate::ScanElevationContext::default(),
        ScanRunControl::default(),
    )
    .expect("sandbox scan");

    let anchor_target = report
        .targets
        .iter()
        .find(|target| target.target_id == "system-drive-anchor")
        .expect("anchor target present");
    assert!(
        anchor_target.scanned,
        "anchor must be scanned: {anchor_target:?}"
    );
    assert_eq!(anchor_target.resolved_paths.len(), 1);
    assert!(
        anchor_target.file_count >= 1,
        "anchor contents observed: {anchor_target:?}"
    );
    let custom_target = report
        .targets
        .iter()
        .find(|target| target.target_id == "custom-path-1")
        .expect("configured custom path kept in the same run");
    assert!(
        custom_target.scanned,
        "custom target scanned: {custom_target:?}"
    );
}

/// A system-drive anchor pointing at a protected location is excluded by
/// the same validation every target root passes: present in the report as
/// unscanned, with no items — never scanned through.
#[test]
fn system_drive_anchor_at_protected_location_is_excluded() {
    let sb = sweeper_testkit::Sandbox::new();
    let protected_anchor = sb.create_dir(".ssh").unwrap();
    std::fs::write(protected_anchor.join("id_ed25519"), b"must-not-scan").unwrap();

    let settings = crate::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: false,
        system_drive_anchor_path: Some(protected_anchor.to_string_lossy().into_owned()),
        ..crate::settings::SweeperSettings::default()
    };
    let report = scan_with_settings_options_and_elevation_with_progress(
        &settings,
        ScanSettingsOptions::default(),
        crate::ScanElevationContext::default(),
        ScanRunControl::default(),
    )
    .expect("sandbox scan");

    let anchor_target = report
        .targets
        .iter()
        .find(|target| target.target_id == "system-drive-anchor")
        .expect("anchor target present");
    assert!(
        !anchor_target.scanned,
        "protected anchor must not scan: {anchor_target:?}"
    );
    assert!(anchor_target.items.is_empty());
    assert_eq!(anchor_target.file_count, 0);
}

fn anchor_canon_string(path: &std::path::Path) -> String {
    CanonicalPath::from_existing_path(&path.to_string_lossy())
        .unwrap()
        .into_canonical()
        .as_str()
        .to_string()
}

fn seed_old_anchor_file(dir: &std::path::Path) {
    let file = dir.join("seed.bin");
    std::fs::write(&file, vec![b'x'; 64]).unwrap();
    let old_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(48 * 3600);
    sweeper_testkit::set_last_write_time(&file, sweeper_testkit::filetime_from_unix_secs(old_secs))
        .unwrap();
}

fn run_elevated_anchor_scan(
    wu_root: &std::path::Path,
    anchor_root: &std::path::Path,
) -> ScanReport {
    let mut overrides = std::collections::BTreeMap::new();
    overrides.insert(
        "windows-update-download-cache".to_string(),
        anchor_canon_string(wu_root),
    );
    let settings = crate::settings::SweeperSettings {
        enable_tier1: false,
        enable_tier2: false,
        enable_tier3: true,
        enable_elevation_targets: true,
        min_age_hours: 0,
        system_drive_anchor_path: Some(anchor_root.to_string_lossy().into_owned()),
        ..crate::settings::SweeperSettings::default()
    };
    scan_with_settings_options_and_elevation_with_progress(
        &settings,
        ScanSettingsOptions {
            elevation_target_root_overrides: overrides,
            ..ScanSettingsOptions::default()
        },
        crate::ScanElevationContext {
            process_elevated: true,
        },
        ScanRunControl::default(),
    )
    .expect("elevated anchor scan")
}

/// Elevated Full: the allowlisted Windows Update cache and the guaranteed
/// anchor resolve to the same directory, so its contents must be counted
/// once. The anchor plan entry stays in the report (progress slot kept)
/// but contributes no second copy of the items.
#[test]
fn elevated_anchor_overlapping_wu_cache_is_counted_once() {
    let sb = sweeper_testkit::Sandbox::new();
    let shared = sb
        .create_dir("Windows/SoftwareDistribution/Download")
        .unwrap();
    seed_old_anchor_file(&shared);

    let report = run_elevated_anchor_scan(&shared, &shared);

    let wu = report
        .targets
        .iter()
        .find(|target| target.target_id == "windows-update-download-cache")
        .expect("wu cache target present");
    assert!(wu.scanned, "wu cache must scan: {wu:?}");
    assert!(!wu.items.is_empty(), "wu cache contents observed: {wu:?}");
    let anchor = report
        .targets
        .iter()
        .find(|target| target.target_id == "system-drive-anchor")
        .expect("anchor plan entry retained");
    assert!(
        anchor.items.is_empty(),
        "overlapping anchor must not recount items: {anchor:?}"
    );
    assert_eq!(anchor.file_count, 0);
    assert_eq!(anchor.eligible_bytes, 0);
}

/// A distinct anchor root (not covered by any prior target) is still
/// scanned in the same elevated run.
#[test]
fn elevated_anchor_distinct_root_is_still_scanned() {
    let sb = sweeper_testkit::Sandbox::new();
    let wu_root = sb.create_dir("wu-cache-root").unwrap();
    seed_old_anchor_file(&wu_root);
    let anchor_root = sb.create_dir("distinct-anchor-root").unwrap();
    seed_old_anchor_file(&anchor_root);

    let report = run_elevated_anchor_scan(&wu_root, &anchor_root);

    let anchor = report
        .targets
        .iter()
        .find(|target| target.target_id == "system-drive-anchor")
        .expect("anchor target present");
    assert!(anchor.scanned, "distinct anchor must scan: {anchor:?}");
    assert!(
        anchor.file_count >= 1,
        "distinct anchor contents observed: {anchor:?}"
    );
    assert!(!anchor.items.is_empty());
}
