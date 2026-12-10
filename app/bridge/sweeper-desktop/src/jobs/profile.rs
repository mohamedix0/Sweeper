//! sweeper-owned scan profiles (#193): hosts name a profile, never a
//! path. Owns the profile registry, the profile-to-effective-settings
//! contract, and the configuration fingerprint used for dedupe.

use sha2::{Digest, Sha256};
use sweeper_core::settings::SweeperSettings;

use crate::pairing::hash_hex;

/// A Sweeper-owned named cleanup profile (#193). Hosts name a profile; they
/// can never name paths. `Full` always includes the C: scan plus the
/// configured locations (the user's settings, including Custom Paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanProfile {
    /// Wire name a host passes (`full`, `developer-caches`).
    pub name: &'static str,
    /// Principal scope required to start this profile.
    pub required_scope: &'static str,
    /// Whether the profile always includes a C: scan.
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels reported for the profile.
    pub scope_labels: &'static [&'static str],
}

/// Every profile this ticket offers. Worktree/project profiles belong to
/// the later worktree-classification tickets and are rejected here.
pub const SCAN_PROFILES: [ScanProfile; 2] = [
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
/// no configured Custom Paths); `full` always includes a C: scan, so every
/// tier enable is forced on for this profile — optional GUI tier toggles
/// alone must never let `full` degrade to an empty scan while it advertises
/// `includes_c_scan`. Configured Custom Paths and every other setting
/// (minimum age, elevation targets) are preserved for `full`; downstream
/// Protected Path / allowlist rules still apply inside the scanner.
pub fn effective_settings(profile: ScanProfile, settings: &SweeperSettings) -> SweeperSettings {
    if profile.name == "developer-caches" {
        let mut effective = settings.clone();
        effective.enable_tier1 = false;
        effective.enable_tier2 = true;
        effective.enable_tier3 = false;
        effective.enable_elevation_targets = false;
        effective.custom_paths.clear();
        effective
    } else {
        let mut effective = settings.clone();
        effective.enable_tier1 = true;
        effective.enable_tier2 = true;
        effective.enable_tier3 = true;
        effective
    }
}

/// Configuration fingerprint for dedupe: a SHA-256 over the profile name and
/// the effective settings shape. Custom Paths enter only as hashes, so the
/// fingerprint itself never reveals a local path.
pub fn config_fingerprint(profile: &str, settings: &SweeperSettings) -> String {
    let mut hasher = Sha256::new();
    hasher.update(profile.as_bytes());
    hasher.update(
        format!(
            "|t1={}|t2={}|t3={}|elev={}|age={}|unknown={}|stale={}",
            settings.enable_tier1,
            settings.enable_tier2,
            settings.enable_tier3,
            settings.enable_elevation_targets,
            settings.min_age_hours,
            settings.allow_delete_unknown,
            settings.stale_project_days,
        )
        .as_bytes(),
    );
    for path in &settings.custom_paths {
        hasher.update(hash_hex(path).as_bytes());
    }
    hex::encode(hasher.finalize())
}
