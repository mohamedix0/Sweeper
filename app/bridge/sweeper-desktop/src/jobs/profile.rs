//! sweeper-owned scan profiles (#193): hosts name a profile, never a
//! path. Owns the profile registry, the profile-to-effective-settings
//! contract, and the configuration fingerprint used for dedupe.

use sha2::{Digest, Sha256};
use sweeper_core::settings::SweeperSettings;

use crate::pairing::hash_hex;

/// A Sweeper-owned named cleanup profile (#193). Hosts name a profile; they
/// can never name paths. `Full` includes a system-drive anchor target in
/// its scan plan plus the configured locations (the user's settings,
/// including Custom Paths): the anchor is the validated system-drive
/// target the bridge resolves per job
/// ([`effective_settings_with_system_anchor`]) — whatever letter
/// `SystemDrive` denotes — present in the plan even when Windows, the
/// Known Folders, and every configured location sit on another drive.
/// The anchor may still end unscanned; including it in the plan is not
/// a guarantee that system-drive contents were scanned (see ADR 0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanProfile {
    /// Wire name a host passes (`full`, `developer-caches`).
    pub name: &'static str,
    /// Principal scope required to start this profile.
    pub required_scope: &'static str,
    /// Whether the profile includes the system-drive anchor in its scan
    /// plan (not a guarantee the anchor ends up scanned).
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels reported for the profile.
    pub scope_labels: &'static [&'static str],
}

/// Wire name of the Worktrees Only profile (#197).
pub const WORKTREES_ONLY_PROFILE: &str = "worktrees-only";

/// Every profile this ticket offers. Project profiles belong to later
/// tickets and are rejected here.
pub const SCAN_PROFILES: [ScanProfile; 3] = [
    ScanProfile {
        name: "full",
        required_scope: "scan:full",
        includes_c_scan: true,
        scope_labels: &["C:", "configured-locations"],
    },
    ScanProfile {
        name: "developer-caches",
        required_scope: "scan:developer-caches",
        includes_c_scan: false,
        scope_labels: &["developer-caches"],
    },
    ScanProfile {
        name: WORKTREES_ONLY_PROFILE,
        required_scope: "scan:worktrees",
        includes_c_scan: false,
        scope_labels: &["worktrees"],
    },
];

/// Resolve a host-supplied profile name to its server-side definition.
pub fn profile_by_name(name: &str) -> Option<ScanProfile> {
    SCAN_PROFILES
        .iter()
        .find(|profile| profile.name == name)
        .copied()
}

/// Apply a profile to the user's settings, producing the effective scan
/// settings. A profile is a contract: `developer-caches` scans Tier 2
/// developer caches only (Tier 2 forced on regardless of the user's toggle,
/// no configured Custom Paths); `full` includes the system-drive anchor
/// in its plan, so every tier enable is forced on for this profile —
/// optional GUI tier toggles
/// alone must never let `full` degrade to an empty scan while it advertises
/// `includes_c_scan`. Configured Custom Paths and every other setting
/// (minimum age, elevation targets) are preserved for `full`; downstream
/// Protected Path / allowlist rules still apply inside the scanner.
pub fn effective_settings(profile: ScanProfile, settings: &SweeperSettings) -> SweeperSettings {
    // Explicit arms only: an unrecognized profile name must NEVER fall
    // through to the `full` tier-forcing behavior. (`profile_by_name`
    // gates unknown names at the service boundary before this is called;
    // the safe fallback here keeps the contract honest regardless.)
    match profile.name {
        "full" => {
            let mut effective = settings.clone();
            effective.enable_tier1 = true;
            effective.enable_tier2 = true;
            effective.enable_tier3 = true;
            effective
        }
        "developer-caches" => {
            let mut effective = settings.clone();
            effective.enable_tier1 = false;
            effective.enable_tier2 = true;
            effective.enable_tier3 = false;
            effective.enable_elevation_targets = false;
            effective.custom_paths.clear();
            effective
        }
        // Worktrees Only (#197): no target tiers are scanned; the
        // worker discovers Git worktrees under the configured
        // `git_worktree_roots` instead. Settings pass through
        // unchanged so those roots reach the worker verbatim.
        WORKTREES_ONLY_PROFILE => settings.clone(),
        _ => settings.clone(),
    }
}

/// [`effective_settings`] plus the guaranteed system-drive anchor (#193):
/// `full` records the bridge-resolved anchor path so the scanner always
/// includes a validated system-drive target in the run — independent of
/// the Windows/Known Folders locations and of the configured locations
/// (which are kept unchanged). Every other profile is untouched (the
/// anchor is dropped), leaving `developer-caches` exactly as before. The
/// anchor is a machine constant, so it stays out of the dedupe
/// fingerprint ([`config_fingerprint`]).
pub fn effective_settings_with_system_anchor(
    profile: ScanProfile,
    settings: &SweeperSettings,
    system_anchor: Option<String>,
) -> SweeperSettings {
    let mut effective = effective_settings(profile, settings);
    if profile.name == "full" {
        effective.system_drive_anchor_path = system_anchor;
    }
    effective
}

/// Fixed anchor subpath segments under the system-drive root: the Windows
/// Update download cache — present on a normal Windows install, deep
/// enough for target-root validation, outside every Protected Path.
const SYSTEM_ANCHOR_SEGMENTS: [&str; 3] = ["Windows", "SoftwareDistribution", "Download"];

/// Resolve the guaranteed system-drive anchor path from an already-read
/// `SystemDrive` value (the settings-store resolver pattern): the first
/// alphabetic character, uppercased, names the drive; absent, empty, or
/// non-letter values fall back to the C: letter (built from the char, so
/// tracked source carries no drive-path literal). The anchor subpath is
/// appended segment-by-segment and the result is a plain path string —
/// the scanner still validates it like any other target root.
pub fn resolve_system_drive_anchor_path(
    system_drive: Option<std::ffi::OsString>,
) -> Option<String> {
    let letter = system_drive
        .and_then(|value| {
            let text = value.to_string_lossy();
            let mut chars = text.chars();
            let first = chars.next().filter(|c| c.is_ascii_alphabetic())?;
            // Drive-prefix shape only (`C`, `C:`, `C:\`): a bare word's
            // first letter is not a drive and falls back below.
            match chars.next() {
                None | Some(':') => Some(first),
                _ => None,
            }
        })
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C');
    // Rooted from the start: a bare `{letter}:` prefix pushed with segments
    // stays drive-relative on Windows (no separator after the colon —
    // rejected by the scanner's lexical validation), so the separator
    // segment comes first.
    let mut root = std::path::PathBuf::from(format!("{letter}:{}", std::path::MAIN_SEPARATOR));
    for segment in SYSTEM_ANCHOR_SEGMENTS {
        root.push(segment);
    }
    Some(root.to_string_lossy().into_owned())
}

/// The system-drive anchor from the current process environment
/// (`SystemDrive`, set by Windows on every normal boot).
pub fn configured_system_drive_anchor_path() -> Option<String> {
    resolve_system_drive_anchor_path(std::env::var_os("SystemDrive"))
}

/// Configuration fingerprint for dedupe: a SHA-256 over the profile name and
/// the effective settings shape. Custom Paths enter only as hashes, so the
/// fingerprint itself never reveals a local path.
pub fn config_fingerprint(profile: &str, settings: &SweeperSettings) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile.as_bytes());
    // `allow_delete_unknown` is deliberately excluded: it governs analyzer
    // selection, not scan scope, so it must not split dedupe.
    hasher.update(
        format!(
            "|t1={}|t2={}|t3={}|elev={}|age={}|stale={}",
            settings.enable_tier1,
            settings.enable_tier2,
            settings.enable_tier3,
            settings.enable_elevation_targets,
            settings.min_age_hours,
            settings.stale_project_days,
        )
        .as_bytes(),
    );
    // Custom Paths enter sorted, so the same path set in a different order
    // fingerprints identically (order-insensitive dedupe).
    // Field separators with counts keep the two path lists distinct:
    // without them `custom=[] roots=[A,B]` and `custom=[A] roots=[B]`
    // would hash the identical byte stream and split no dedupe.
    hasher.update(format!("|custom_paths={}|", settings.custom_paths.len()).as_bytes());
    let mut sorted_paths: Vec<&str> = settings.custom_paths.iter().map(String::as_str).collect();
    sorted_paths.sort_unstable();
    for path in sorted_paths {
        hasher.update(hash_hex(path).as_bytes());
    }
    hasher.update(format!("|git_worktree_roots={}|", settings.git_worktree_roots.len()).as_bytes());
    // Worktree roots (#197) likewise enter only as hashes, sorted:
    // a roots change must split dedupe for worktrees-only starts
    // without the fingerprint itself revealing a local path.
    let mut sorted_roots: Vec<&str> = settings
        .git_worktree_roots
        .iter()
        .map(String::as_str)
        .collect();
    sorted_roots.sort_unstable();
    for root in sorted_roots {
        hasher.update(hash_hex(root).as_bytes());
    }
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings_with_tiers_off_and_paths(paths: &[&str]) -> SweeperSettings {
        SweeperSettings {
            enable_tier1: false,
            enable_tier2: false,
            enable_tier3: false,
            enable_elevation_targets: false,
            custom_paths: paths.iter().map(|path| path.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn unknown_profile_effective_settings_are_unchanged() {
        // `profile_by_name` gates unknown names at the service boundary, but
        // the settings contract itself must never force tiers (or clear
        // Custom Paths) for a profile it does not explicitly recognize.
        let unknown = ScanProfile {
            name: "unknown-future",
            required_scope: "scan:unknown",
            includes_c_scan: false,
            scope_labels: &[],
        };
        let settings = settings_with_tiers_off_and_paths(&["alpha", "beta"]);
        let effective = effective_settings(unknown, &settings);
        assert_eq!(effective, settings);
    }

    /// The system-drive resolver seam: the anchor is built segment-by-segment
    /// from the injected `SystemDrive` value (no drive-path literal in
    /// source), with the C: letter as fallback for absent/empty/non-letter
    /// values — mirroring the recycle-bin discovery fallback.
    #[test]
    fn system_drive_anchor_resolves_from_injected_drive_value() {
        let from_c = resolve_system_drive_anchor_path(Some(std::ffi::OsString::from("C:")))
            .expect("C: resolves an anchor");
        let c_path = std::path::Path::new(&from_c);
        assert!(from_c.starts_with("C:"), "anchor on C: {from_c}");
        assert_eq!(
            c_path.file_name().and_then(|n| n.to_str()),
            Some("Download"),
            "anchor names the WU download cache: {from_c}"
        );
        assert!(from_c.contains("SoftwareDistribution"), "{from_c}");

        let from_d = resolve_system_drive_anchor_path(Some(std::ffi::OsString::from("d:\\")))
            .expect("lowercase drive with separator resolves");
        assert!(from_d.starts_with("D:"), "letter uppercased: {from_d}");
        assert!(from_d.ends_with("Download"), "{from_d}");

        for fallback in [
            None,
            Some(std::ffi::OsString::new()),
            Some(std::ffi::OsString::from("9:")),
            Some(std::ffi::OsString::from("relative")),
        ] {
            let resolved = resolve_system_drive_anchor_path(fallback)
                .expect("fallback still resolves the C: anchor");
            assert!(resolved.starts_with("C:"), "fallback is C:: {resolved}");
            assert!(resolved.ends_with("Download"), "{resolved}");
        }
    }

    /// The production resolver must yield a ROOTED anchor: a bare drive
    /// prefix pushed with segments stays drive-relative on Windows (no
    /// separator after the colon) and the scanner's lexical validation
    /// rejects it, so the anchor would never actually be scanned. The
    /// drive letter is built from a char, keeping tracked source free of
    /// drive literals.
    #[cfg(windows)]
    #[test]
    fn system_drive_anchor_is_rooted_and_passes_lexical_validation() {
        let drive = format!("{}:", 'C');
        for resolved in [
            resolve_system_drive_anchor_path(Some(std::ffi::OsString::from(drive)))
                .expect("injected drive resolves an anchor"),
            resolve_system_drive_anchor_path(None).expect("fallback resolves an anchor"),
        ] {
            let path = std::path::Path::new(&resolved);
            assert!(path.is_absolute(), "anchor must be rooted: {resolved}");
            sweeper_core::paths::CanonicalPath::parse_lexical(&resolved)
                .expect("anchor must pass the scanner's lexical validation");
        }
    }

    /// Full carries the bridge-resolved anchor into effective settings
    /// (configured Custom Paths preserved); developer-caches never does.
    #[test]
    fn full_effective_settings_carry_system_anchor_developer_caches_do_not() {
        let settings = settings_with_tiers_off_and_paths(&["alpha", "beta"]);
        let anchor = "anchor-root".to_string();

        let full = effective_settings_with_system_anchor(
            profile_by_name("full").expect("full profile"),
            &settings,
            Some(anchor.clone()),
        );
        assert_eq!(full.system_drive_anchor_path, Some(anchor.clone()));
        assert!(full.enable_tier1 && full.enable_tier2 && full.enable_tier3);
        assert_eq!(full.custom_paths, settings.custom_paths);

        let full_none = effective_settings_with_system_anchor(
            profile_by_name("full").expect("full profile"),
            &settings,
            None,
        );
        assert_eq!(full_none.system_drive_anchor_path, None);

        let dev = effective_settings_with_system_anchor(
            profile_by_name("developer-caches").expect("developer-caches profile"),
            &settings,
            Some(anchor),
        );
        assert_eq!(
            dev.system_drive_anchor_path, None,
            "developer-caches unchanged: no anchor"
        );
        assert!(dev.custom_paths.is_empty());
    }

    #[test]
    fn fingerprint_is_custom_path_order_insensitive() {
        let forward = settings_with_tiers_off_and_paths(&["alpha", "beta", "gamma"]);
        let reversed = settings_with_tiers_off_and_paths(&["gamma", "beta", "alpha"]);
        assert_eq!(
            config_fingerprint("full", &forward),
            config_fingerprint("full", &reversed),
            "same Custom Path set in a different order must dedupe together"
        );
    }

    #[test]
    fn fingerprint_separates_custom_paths_from_worktree_roots() {
        let roots_only = SweeperSettings {
            git_worktree_roots: vec!["alpha".to_string(), "beta".to_string()],
            ..settings_with_tiers_off_and_paths(&[])
        };
        let split_lists = SweeperSettings {
            git_worktree_roots: vec!["beta".to_string()],
            ..settings_with_tiers_off_and_paths(&["alpha"])
        };
        assert_ne!(
            config_fingerprint("full", &roots_only),
            config_fingerprint("full", &split_lists),
            "the same hashes in different lists must not dedupe together"
        );
        let roots_reordered = SweeperSettings {
            git_worktree_roots: vec!["beta".to_string(), "alpha".to_string()],
            ..settings_with_tiers_off_and_paths(&[])
        };
        assert_eq!(
            config_fingerprint("full", &roots_only),
            config_fingerprint("full", &roots_reordered),
            "root order-insensitivity is preserved within the list"
        );
    }

    #[test]
    fn fingerprint_excludes_allow_delete_unknown() {
        let denied = SweeperSettings {
            allow_delete_unknown: false,
            ..settings_with_tiers_off_and_paths(&["alpha"])
        };
        let allowed = SweeperSettings {
            allow_delete_unknown: true,
            ..settings_with_tiers_off_and_paths(&["alpha"])
        };
        assert_eq!(
            config_fingerprint("full", &denied),
            config_fingerprint("full", &allowed),
            "allow_delete_unknown is not part of the dedupe fingerprint shape"
        );
    }
}
