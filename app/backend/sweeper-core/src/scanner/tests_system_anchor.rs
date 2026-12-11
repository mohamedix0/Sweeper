//! Guaranteed system-drive anchor tests for the scanner (#193).
//!
//! These exercise the scanner-level scan entry point (anchor alongside
//! configured custom paths and the elevated Windows Update cache), so they
//! live in their own scanner test module rather than inside
//! `custom_tier3::system_anchor`, whose private helpers they do not call.

use super::*;

fn anchor_canon_string(path: &std::path::Path) -> String {
    CanonicalPath::from_existing_path(&path.to_string_lossy())
        .unwrap()
        .into_canonical()
        .as_str()
        .to_string()
}

/// Assert that every elevation target enabled in this scan (enumerated
/// from the same embedded definitions the scanner collects) plus the
/// recycle-bin target resolved only sandbox-owned roots, so the test
/// never discovers real machine locations.
fn assert_elevated_scan_stays_in_sandbox(sb: &sweeper_testkit::Sandbox, report: &ScanReport) {
    let canon = std::fs::canonicalize(sb.root()).unwrap();
    let prefix = canon
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    let elevation_ids: Vec<String> = sweeper_knowledge::embedded_targets()
        .into_iter()
        .filter(|t| t.requires_elevation)
        .map(|t| t.id)
        .collect();
    for id in &elevation_ids {
        assert!(
            report.targets.iter().any(|t| &t.target_id == id),
            "elevation target {id} present in elevated scan"
        );
    }
    for target in &report.targets {
        if elevation_ids.contains(&target.target_id) || target.target_id == "recycle-bin" {
            for resolved in &target.resolved_paths {
                let r = resolved.trim_start_matches(r"\\?\").to_ascii_lowercase();
                assert!(
                    r.starts_with(&prefix),
                    "{} resolved outside sandbox: {resolved}",
                    target.target_id
                );
            }
        }
    }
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
    sb: &sweeper_testkit::Sandbox,
    wu_root: &std::path::Path,
    anchor_root: &std::path::Path,
) -> ScanReport {
    // Sandbox-owned roots for every enabled elevation target, enumerated
    // from the same embedded definitions the scan collects, so no target
    // falls back to a real Known Folder on this machine. The Windows
    // Update cache keeps the caller-provided root (shared with the anchor
    // in the overlap case).
    let mut overrides = std::collections::BTreeMap::new();
    for target in sweeper_knowledge::embedded_targets()
        .into_iter()
        .filter(|t| t.requires_elevation)
    {
        let root = if target.id == "windows-update-download-cache" {
            wu_root.to_path_buf()
        } else {
            sb.create_dir(format!("elevated-roots/{}", target.id))
                .unwrap()
        };
        overrides.insert(target.id, anchor_canon_string(&root));
    }
    let recycle_root = sb.create_dir("recycle-bin-root").unwrap();
    let project_search_root = sb.create_dir("tier3-project-search-root").unwrap();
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
            recycle_bin_roots: vec![recycle_root.to_string_lossy().into_owned()],
            tier3_project_search_roots: vec![project_search_root.to_string_lossy().into_owned()],
            ..ScanSettingsOptions::default()
        },
        crate::ScanElevationContext {
            process_elevated: true,
        },
        ScanRunControl::default(),
    )
    .expect("elevated anchor scan")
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
        .find(|target| target.target_id.starts_with("custom-path-"))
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

    let report = run_elevated_anchor_scan(&sb, &shared, &shared);
    assert_elevated_scan_stays_in_sandbox(&sb, &report);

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

    let report = run_elevated_anchor_scan(&sb, &wu_root, &anchor_root);
    assert_elevated_scan_stays_in_sandbox(&sb, &report);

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
