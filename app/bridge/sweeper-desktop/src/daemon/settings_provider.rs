//! Settings and system-anchor sampling seams for the daemon service:
//! each job start (and each fresh execution) samples the GUI
//! `settings.json` through the validated loader and the system-drive
//! anchor through the bridge resolver seam. Split out of `service` so
//! the service keeps transport/application operations only.

use std::sync::Arc;

use sweeper_core::settings::{SanitizedSettings, SweeperSettings};

/// Injected settings source: each job start samples the user's current
/// settings (the daemon reloads the GUI `settings.json` on every start).
/// The full sanitized load (settings + warnings) is returned so the
/// execution path can fail closed when the read reported a failure or
/// an invalid-field fallback, instead of silently using defaults.
pub type SettingsProvider = Arc<dyn Fn() -> SanitizedSettings + Send + Sync>;

/// A clean sanitized load of `settings` (no warnings): the test/default
/// provider value.
pub(crate) fn clean_sanitized(settings: SweeperSettings) -> SanitizedSettings {
    SanitizedSettings {
        settings,
        warnings: Vec::new(),
        discovery_warnings: Vec::new(),
    }
}

/// Injected system-drive anchor source (#193): each job start samples the
/// guaranteed Full-profile anchor path from the bridge's system-drive
/// resolver seam (production reads `SystemDrive` via
/// `crate::jobs::resolve_system_drive_anchor_path`; tests fake it).
pub type SystemAnchorProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The production anchor provider: resolves the anchor from the current
/// process `SystemDrive` environment value.
pub fn production_system_anchor_provider() -> SystemAnchorProvider {
    Arc::new(crate::jobs::configured_system_drive_anchor_path)
}

/// Settings provider reading one explicit settings file through the existing
/// validated loader. Warnings are preserved (missing/invalid file yields
/// safe defaults PLUS a warning): scan starts keep the defaults, fresh
/// execution refuses on any warning.
pub fn settings_provider_for_path(path: std::path::PathBuf) -> SettingsProvider {
    Arc::new(move || SweeperSettings::load_untrusted(&path))
}

/// The daemon binary's settings provider: resolves `settings.json` through
/// the same shared APPDATA resolver the GUI uses
/// ([`crate::settings_store::configured_settings_path`]), never beside the
/// daemon state file — a `SWEEPER_DAEMON_STATE` override relocates state,
/// not settings, so GUI Custom Paths always reach profile scans. When no
/// settings path can be derived the provider yields safe defaults with a
/// warning (scan starts proceed on defaults; fresh execution refuses).
pub fn configured_settings_provider() -> SettingsProvider {
    match crate::settings_store::configured_settings_path() {
        Some(path) => settings_provider_for_path(path),
        None => Arc::new(|| SanitizedSettings {
            settings: SweeperSettings::default(),
            warnings: vec!["settings path unavailable; using safe defaults".to_string()],
            discovery_warnings: Vec::new(),
        }),
    }
}
