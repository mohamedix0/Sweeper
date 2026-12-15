//! Settings validation and persistence helpers.
//!
//! Settings JSON is treated as untrusted input and re-validated/sanitized on every load.
//! `Protected Path`s are never stored in or overridable via settings.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::CanonicalPath;

/// Maximum allowed `minimum_age_hours` (1 year).
pub const MAX_MIN_AGE_HOURS: u32 = 24 * 365;
/// Default `minimum_age_hours`.
pub const DEFAULT_MIN_AGE_HOURS: u32 = 24;
/// Default `stale_project_days` for Tier 3 project staleness discovery.
pub const DEFAULT_STALE_PROJECT_DAYS: u32 = 30;
/// Minimum allowed `stale_project_days`.
pub const MIN_STALE_PROJECT_DAYS: u32 = 1;
/// Maximum allowed `stale_project_days` (~10 years).
pub const MAX_STALE_PROJECT_DAYS: u32 = 3650;
/// Default `report_retention_days` (#201): durable scan reports/plans and
/// audit history older than this are purged. Follows the
/// `stale_project_days` analogue (30 days, bounded 1..=3650).
pub const DEFAULT_REPORT_RETENTION_DAYS: u32 = 30;
/// Minimum allowed `report_retention_days`.
pub const MIN_REPORT_RETENTION_DAYS: u32 = 1;
/// Maximum allowed `report_retention_days` (~10 years).
pub const MAX_REPORT_RETENTION_DAYS: u32 = 3650;
/// Default `worktree_inactivity_days` (#215): a clean attached
/// Safe Merged worktree is proven inactive only when its last
/// activity is at least this many days in the past. Follows the
/// `stale_project_days` analogue (30 days, bounded 1..=3650); a
/// value of 0 is out of bounds and resets to the default, never
/// "always inactive" — inactivity is a safety proof, so there is
/// no disabling value.
pub const DEFAULT_WORKTREE_INACTIVITY_DAYS: u32 = 30;
/// Minimum allowed `worktree_inactivity_days`.
pub const MIN_WORKTREE_INACTIVITY_DAYS: u32 = 1;
/// Maximum allowed `worktree_inactivity_days` (~10 years).
pub const MAX_WORKTREE_INACTIVITY_DAYS: u32 = 3650;

/// Validated, safe-by-default settings model for scan/clean/analyzer behavior.
///
/// Fields are independently sanitized when loaded from untrusted JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SweeperSettings {
    /// Enable Tier 1 targets.
    pub enable_tier1: bool,
    /// Enable Tier 2 targets.
    pub enable_tier2: bool,
    /// Enable Tier 3 targets (strictly opt-in, disabled by default).
    pub enable_tier3: bool,
    /// Allow elevation-gated targets (requires running elevated process). Default false.
    pub enable_elevation_targets: bool,
    /// Minimum file age in hours before eligibility.
    /// Bounded to `0..=8760`; untrusted out-of-bounds values are reset to 24.
    /// `0` is allowed (explicit opt-in/warning handled by UI/bridge layers).
    pub min_age_hours: u32,
    /// Allow selecting/converting Unknown analyzer directories when explicitly enabled.
    pub allow_delete_unknown: bool,
    /// Validated canonical Custom Path roots (contents-only). Untrusted/missing/unsafe entries are dropped.
    pub custom_paths: Vec<String>,
    /// Validated read-only Git worktree scan roots (#196). Unlike Custom
    /// Paths these are search roots: they may contain `.git` descendants
    /// and sit under protected container roots' subtrees, but are still
    /// deny-by-default validated (`validate_worktree_root`); unsafe,
    /// missing, or duplicate entries are dropped with a warning.
    #[serde(default)]
    pub git_worktree_roots: Vec<String>,
    /// Project staleness threshold in days for Tier 3 Rust `target/` and `node_modules` discovery.
    /// Bounded to `1..=3650`; untrusted out-of-bounds values are reset to 30.
    #[serde(default = "default_stale_project_days")]
    pub stale_project_days: u32,
    /// Retention window in days for durable agent scan reports/plans and
    /// local audit history (#201). Bounded to `1..=3650`; untrusted
    /// out-of-bounds values are reset to 30. Jobs with unresolved pending
    /// notifications or in-progress executions are never purged by age.
    #[serde(default = "default_report_retention_days")]
    pub report_retention_days: u32,
    /// Inactivity threshold in days for attached Safe Merged Git
    /// worktrees (#215): automatic cleanup requires proven
    /// inactivity beyond this window (plus pushed evidence).
    /// Bounded to `1..=3650`; untrusted out-of-bounds values
    /// (including 0) are reset to 30.
    #[serde(default = "default_worktree_inactivity_days")]
    pub worktree_inactivity_days: u32,
    /// In-memory-only system-drive anchor root for the guaranteed
    /// Full-profile scan target (#193): the bridge sets it per job from its
    /// system-drive resolver seam; it is never persisted to or read from
    /// `settings.json` (skipped in both directions), and the untrusted
    /// loader always leaves it `None`. The scanner validates it like any
    /// other target root before scanning.
    #[serde(default, skip)]
    pub system_drive_anchor_path: Option<String>,
}

fn default_stale_project_days() -> u32 {
    DEFAULT_STALE_PROJECT_DAYS
}

fn default_report_retention_days() -> u32 {
    DEFAULT_REPORT_RETENTION_DAYS
}

fn default_worktree_inactivity_days() -> u32 {
    DEFAULT_WORKTREE_INACTIVITY_DAYS
}

impl Default for SweeperSettings {
    fn default() -> Self {
        Self {
            enable_tier1: true,
            enable_tier2: true,
            enable_tier3: false,
            enable_elevation_targets: false,
            min_age_hours: DEFAULT_MIN_AGE_HOURS,
            allow_delete_unknown: false,
            custom_paths: Vec::new(),
            git_worktree_roots: Vec::new(),
            stale_project_days: DEFAULT_STALE_PROJECT_DAYS,
            report_retention_days: DEFAULT_REPORT_RETENTION_DAYS,
            worktree_inactivity_days: DEFAULT_WORKTREE_INACTIVITY_DAYS,
            system_drive_anchor_path: None,
        }
    }
}

/// Result of parsing untrusted settings JSON with field-level sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedSettings {
    /// Sanitized, safe settings value.
    pub settings: SweeperSettings,
    /// Cleanup-blocking sanitization warnings (malformed JSON fallback,
    /// dropped Custom Paths, invalid numeric/tier fields): any entry
    /// makes fresh execution refuse fail-closed.
    pub warnings: Vec<String>,
    /// Discovery-scoped warnings (`git_worktree_roots` sanitization
    /// drops): surfaced in discovery/GUI diagnostics, excluded from
    /// discovery, but NEVER blocking cleanup execution — worktree roots
    /// feed read-only discovery only and cannot change what a cleanup
    /// deletes.
    pub discovery_warnings: Vec<String>,
}

impl SweeperSettings {
    /// Load and sanitize untrusted settings JSON from disk.
    ///
    /// - A CONFIRMED-ABSENT file (`NotFound`) on a GENUINE first run
    ///   (never initialized: no settings file and no initialization
    ///   marker beside it) => safe defaults WITHOUT a warning, so
    ///   execution is not bricked before the first save (round-10 #6).
    /// - `NotFound` AFTER settings were previously saved (the
    ///   initialization marker survives beside the missing file) =>
    ///   safe defaults WITH a warning (round-13 #1): defaults must
    ///   never silently govern execution the user configured away
    ///   (e.g. a saved 168h Minimum Age falling back to 24h would
    ///   delete a 48h item the user expected to keep). Fresh execution
    ///   then refuses fail-closed until settings are restored or
    ///   saved again (the explicit reset); scans keep the loader's
    ///   safe-defaults behavior. Scan and execution sample this same
    ///   loader, so both stay consistent.
    /// - Any other read failure / malformed JSON => safe defaults with a
    ///   non-fatal warning (execution then refuses fail-closed).
    /// - Each field is sanitized independently.
    /// - Protected-path override fields (if injected) are ignored and never stored.
    pub fn load_untrusted(path: &Path) -> SanitizedSettings {
        match fs::read_to_string(path) {
            Ok(s) => Self::load_present_settings(path, &s),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Self::load_missing_settings(path)
            }
            Err(_) => SanitizedSettings {
                settings: Self::default(),
                warnings: vec![
                    "settings file missing or unreadable; using safe defaults".to_string()
                ],
                discovery_warnings: Vec::new(),
            },
        }
    }

    /// Successful-read path of [`Self::load_untrusted`]: parse the file,
    /// then apply the initialization-marker upgrade. A settings file
    /// that predates the marker gains one on first load, so a LATER
    /// loss of the file is detected too. A marker that cannot be
    /// established is NOT silent (round-15 #2): the load warns, so
    /// fresh execution refuses fail-closed until a successful save
    /// establishes the marker, instead of trusting settings whose
    /// later loss would silently fall back to defaults.
    fn load_present_settings(path: &Path, text: &str) -> SanitizedSettings {
        let mut loaded = Self::parse_untrusted_json(text);
        if ensure_initialization_marker(path).is_err() {
            loaded.warnings.push(
                "settings initialization marker could not be created; \
                 settings loss may not be detected"
                    .to_string(),
            );
        }
        loaded
    }

    /// Confirmed-absent path of [`Self::load_untrusted`]: a genuine
    /// first run (never initialized) loads clean defaults, while a
    /// loss after a previous save warns so fresh execution refuses
    /// fail-closed (round-13 #1).
    fn load_missing_settings(path: &Path) -> SanitizedSettings {
        if settings_were_initialized(path) {
            SanitizedSettings {
                settings: Self::default(),
                warnings: vec![
                    "settings file missing after settings were previously saved; using safe defaults"
                        .to_string(),
                ],
                discovery_warnings: Vec::new(),
            }
        } else {
            SanitizedSettings {
                settings: Self::default(),
                warnings: Vec::new(),
                discovery_warnings: Vec::new(),
            }
        }
    }

    /// Parse and sanitize untrusted settings JSON text.
    pub fn parse_untrusted_json(text: &str) -> SanitizedSettings {
        let value = match serde_json::from_str::<serde_json::Value>(text) {
            Ok(v) => v,
            Err(_) => {
                return SanitizedSettings {
                    settings: Self::default(),
                    warnings: vec![
                        "settings JSON malformed or corrupt; using safe defaults".to_string()
                    ],
                    discovery_warnings: Vec::new(),
                };
            }
        };
        Self::sanitize_untrusted_value(&value)
    }

    /// Sanitize an untrusted JSON value into validated settings.
    pub fn sanitize_untrusted_value(value: &serde_json::Value) -> SanitizedSettings {
        let mut warnings = Vec::new();
        let mut settings = Self::default();

        let Some(obj) = value.as_object() else {
            warnings.push("settings JSON must be an object; using safe defaults".to_string());
            return SanitizedSettings {
                settings,
                warnings,
                discovery_warnings: Vec::new(),
            };
        };

        apply_tier_flags(obj, &mut settings, &mut warnings);
        apply_numeric_fields(obj, &mut settings, &mut warnings);
        settings.custom_paths = parse_path_list_field(obj, CUSTOM_PATH_SPEC, &mut warnings);
        // Worktree roots feed discovery only: their sanitization drops
        // are discovery-scoped and must never set the cleanup refusal.
        let mut discovery_warnings = Vec::new();
        settings.git_worktree_roots =
            parse_path_list_field(obj, GIT_WORKTREE_ROOT_SPEC, &mut discovery_warnings);
        push_protected_override_warning(obj, &mut warnings);

        SanitizedSettings {
            settings,
            warnings,
            discovery_warnings,
        }
    }
}

/// Validate and sanitize settings-like values in place.
pub fn sanitize_min_age_hours(min_age_hours: u32) -> u32 {
    if min_age_hours > MAX_MIN_AGE_HOURS {
        DEFAULT_MIN_AGE_HOURS
    } else {
        min_age_hours
    }
}

/// Validate settings fields that affect scanning/analysis.
///
/// - `min_age_hours` must be within bounds.
/// - Any custom paths present in settings JSON must pass `policy::validate_custom_path`.
pub fn validate_settings_json<T>(settings: &T) -> Result<(), String>
where
    T: Serialize,
{
    let value = serde_json::to_value(settings).map_err(|e| format!("invalid settings: {e}"))?;
    validate_settings_value(&value)
}

fn validate_settings_value(value: &serde_json::Value) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err("settings must be an object".to_string());
    };
    validate_bounded_field(obj, &MIN_AGE_FIELD_SPEC)?;
    validate_bounded_field(obj, &STALE_PROJECT_DAYS_FIELD_SPEC)?;
    validate_bounded_field(obj, &REPORT_RETENTION_DAYS_FIELD_SPEC)?;
    validate_bounded_field(obj, &WORKTREE_INACTIVITY_DAYS_FIELD_SPEC)?;
    validate_path_list_field(obj, CUSTOM_PATH_SPEC)?;
    validate_path_list_field(obj, GIT_WORKTREE_ROOT_SPEC)
}

/// Bounds/messages for one validated integer settings field.
struct BoundedFieldSpec {
    keys: &'static [&'static str],
    range: std::ops::RangeInclusive<u64>,
    invalid_message: &'static str,
    out_of_bounds_message: &'static str,
}

const MIN_AGE_FIELD_SPEC: BoundedFieldSpec = BoundedFieldSpec {
    keys: &["min_age_hours", "minAgeHours"],
    range: 0..=MAX_MIN_AGE_HOURS as u64,
    invalid_message: "minimum_age_hours must be a non-negative integer",
    out_of_bounds_message: "minimum_age_hours is out of bounds",
};

const STALE_PROJECT_DAYS_FIELD_SPEC: BoundedFieldSpec = BoundedFieldSpec {
    keys: &["stale_project_days", "staleProjectDays"],
    range: MIN_STALE_PROJECT_DAYS as u64..=MAX_STALE_PROJECT_DAYS as u64,
    invalid_message: "stale_project_days must be a positive integer",
    out_of_bounds_message: "stale_project_days is out of bounds",
};

const REPORT_RETENTION_DAYS_FIELD_SPEC: BoundedFieldSpec = BoundedFieldSpec {
    keys: &["report_retention_days", "reportRetentionDays"],
    range: MIN_REPORT_RETENTION_DAYS as u64..=MAX_REPORT_RETENTION_DAYS as u64,
    invalid_message: "report_retention_days must be a positive integer",
    out_of_bounds_message: "report_retention_days is out of bounds",
};

const WORKTREE_INACTIVITY_DAYS_FIELD_SPEC: BoundedFieldSpec = BoundedFieldSpec {
    keys: &["worktree_inactivity_days", "worktreeInactivityDays"],
    range: MIN_WORKTREE_INACTIVITY_DAYS as u64..=MAX_WORKTREE_INACTIVITY_DAYS as u64,
    invalid_message: "worktree_inactivity_days must be a positive integer",
    out_of_bounds_message: "worktree_inactivity_days is out of bounds",
};

fn validate_bounded_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    spec: &BoundedFieldSpec,
) -> Result<(), String> {
    let Some(value) = get_field(obj, spec.keys) else {
        return Ok(());
    };
    let Some(n) = value.as_u64() else {
        return Err(spec.invalid_message.to_string());
    };
    if !spec.range.contains(&n) {
        return Err(spec.out_of_bounds_message.to_string());
    }
    Ok(())
}

fn validate_path_list_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    spec: PathListSpec,
) -> Result<(), String> {
    for key in spec.keys {
        if let Some(paths) = obj.get(*key) {
            validate_path_list_value(paths, spec)?;
        }
    }
    Ok(())
}

/// Single source for one validated path-list settings field (#196):
/// Custom Paths and Git worktree roots share keys/validation/sanitize
/// flow and differ only in these labels and their validator.
#[derive(Clone, Copy)]
struct PathListSpec {
    keys: &'static [&'static str],
    array_message: &'static str,
    entry_message: &'static str,
    not_allowed_prefix: &'static str,
    duplicate_message: &'static str,
    array_warning: &'static str,
    entry_warning: &'static str,
    dropped_prefix: &'static str,
    validate: fn(&str) -> crate::policy::ValidationVerdict,
}

const CUSTOM_PATH_SPEC: PathListSpec = PathListSpec {
    keys: &["custom_paths", "customPaths"],
    array_message: "custom paths must be an array",
    entry_message: "custom path entries must be strings",
    not_allowed_prefix: "custom path not allowed",
    duplicate_message: "custom path entries must be unique",
    array_warning: "custom_paths invalid; expected array (dropped)",
    entry_warning: "custom path entry dropped: not a string",
    dropped_prefix: "custom path dropped",
    validate: crate::policy::validate_custom_path,
};

const GIT_WORKTREE_ROOT_SPEC: PathListSpec = PathListSpec {
    keys: &["git_worktree_roots", "gitWorktreeRoots"],
    array_message: "git worktree roots must be an array",
    entry_message: "git worktree root entries must be strings",
    not_allowed_prefix: "git worktree root not allowed",
    duplicate_message: "git worktree root entries must be unique",
    array_warning: "git_worktree_roots invalid; expected array (dropped)",
    entry_warning: "git_worktree_roots entry dropped: not a string",
    dropped_prefix: "git_worktree_roots dropped",
    validate: crate::git_worktrees::validate_worktree_root,
};

fn validate_path_list_value(value: &serde_json::Value, spec: PathListSpec) -> Result<(), String> {
    let Some(arr) = value.as_array() else {
        return Err(spec.array_message.to_string());
    };
    let mut seen: HashSet<String> = HashSet::new();
    for p in arr {
        let Some(s) = p.as_str() else {
            return Err(spec.entry_message.to_string());
        };
        let verdict = (spec.validate)(s);
        if !verdict.allowed {
            return Err(format!("{}: {}", spec.not_allowed_prefix, verdict.reason));
        }
        let canon = CanonicalPath::parse_lexical(s)
            .map_err(|e| format!("{}: {e}", spec.not_allowed_prefix))?
            .as_str()
            .to_ascii_uppercase();
        if !seen.insert(canon) {
            return Err(spec.duplicate_message.to_string());
        }
    }
    Ok(())
}

fn get_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<&'a serde_json::Value> {
    keys.iter().find_map(|k| obj.get(*k))
}

/// Shared extraction context: the untrusted object plus the warning sink.
struct FieldCtx<'a> {
    obj: &'a serde_json::Map<String, serde_json::Value>,
    warnings: &'a mut Vec<String>,
}

fn apply_tier_flags(
    obj: &serde_json::Map<String, serde_json::Value>,
    settings: &mut SweeperSettings,
    warnings: &mut Vec<String>,
) {
    let mut ctx = FieldCtx { obj, warnings };
    extract_bool_field(
        &mut ctx,
        &["enable_tier1", "enableTier1"],
        &mut settings.enable_tier1,
        "enable_tier1",
    );
    extract_bool_field(
        &mut ctx,
        &["enable_tier2", "enableTier2"],
        &mut settings.enable_tier2,
        "enable_tier2",
    );
    extract_bool_field(
        &mut ctx,
        &["enable_tier3", "enableTier3"],
        &mut settings.enable_tier3,
        "enable_tier3",
    );
    extract_bool_field(
        &mut ctx,
        &["enable_elevation_targets", "enableElevationTargets"],
        &mut settings.enable_elevation_targets,
        "enable_elevation_targets",
    );
}

fn apply_numeric_fields(
    obj: &serde_json::Map<String, serde_json::Value>,
    settings: &mut SweeperSettings,
    warnings: &mut Vec<String>,
) {
    let mut ctx = FieldCtx { obj, warnings };
    extract_u32_field(
        &mut ctx,
        U32FieldSpec {
            keys: &["min_age_hours", "minAgeHours"],
            min: 0,
            max: MAX_MIN_AGE_HOURS,
            default: DEFAULT_MIN_AGE_HOURS,
            invalid_name: "min_age_hours",
            out_of_bounds_warning: "min_age_hours out of bounds; reset to default (24h)",
        },
        &mut settings.min_age_hours,
    );
    extract_bool_field(
        &mut ctx,
        &["allow_delete_unknown", "allowDeleteUnknown"],
        &mut settings.allow_delete_unknown,
        "allow_delete_unknown",
    );
    extract_u32_field(
        &mut ctx,
        U32FieldSpec {
            keys: &["stale_project_days", "staleProjectDays"],
            min: MIN_STALE_PROJECT_DAYS,
            max: MAX_STALE_PROJECT_DAYS,
            default: DEFAULT_STALE_PROJECT_DAYS,
            invalid_name: "stale_project_days",
            out_of_bounds_warning: "stale_project_days out of bounds; reset to default (30d)",
        },
        &mut settings.stale_project_days,
    );
    extract_u32_field(
        &mut ctx,
        U32FieldSpec {
            keys: &["report_retention_days", "reportRetentionDays"],
            min: MIN_REPORT_RETENTION_DAYS,
            max: MAX_REPORT_RETENTION_DAYS,
            default: DEFAULT_REPORT_RETENTION_DAYS,
            invalid_name: "report_retention_days",
            out_of_bounds_warning: "report_retention_days out of bounds; reset to default (30d)",
        },
        &mut settings.report_retention_days,
    );
    extract_u32_field(
        &mut ctx,
        U32FieldSpec {
            keys: &["worktree_inactivity_days", "worktreeInactivityDays"],
            min: MIN_WORKTREE_INACTIVITY_DAYS,
            max: MAX_WORKTREE_INACTIVITY_DAYS,
            default: DEFAULT_WORKTREE_INACTIVITY_DAYS,
            invalid_name: "worktree_inactivity_days",
            out_of_bounds_warning: "worktree_inactivity_days out of bounds; reset to default (30d)",
        },
        &mut settings.worktree_inactivity_days,
    );
}

fn extract_bool_field(ctx: &mut FieldCtx<'_>, keys: &[&str], target: &mut bool, field_name: &str) {
    let Some(v) = get_field(ctx.obj, keys) else {
        return;
    };
    match v.as_bool() {
        Some(b) => *target = b,
        None => ctx
            .warnings
            .push(format!("{field_name} invalid; using default")),
    }
}

struct U32FieldSpec<'a> {
    keys: &'a [&'a str],
    min: u32,
    max: u32,
    default: u32,
    invalid_name: &'a str,
    out_of_bounds_warning: &'a str,
}

fn extract_u32_field(ctx: &mut FieldCtx<'_>, spec: U32FieldSpec<'_>, target: &mut u32) {
    let Some(v) = get_field(ctx.obj, spec.keys) else {
        return;
    };
    match v.as_u64() {
        Some(n) if (u64::from(spec.min)..=u64::from(spec.max)).contains(&n) => *target = n as u32,
        Some(_) => {
            *target = spec.default;
            ctx.warnings.push(spec.out_of_bounds_warning.to_string());
        }
        None => ctx
            .warnings
            .push(format!("{} invalid; using default", spec.invalid_name)),
    }
}

fn parse_path_list_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    spec: PathListSpec,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let Some(v) = get_field(obj, spec.keys) else {
        return Vec::new();
    };
    sanitize_path_list_value(v, warnings, spec)
}

fn push_protected_override_warning(
    obj: &serde_json::Map<String, serde_json::Value>,
    warnings: &mut Vec<String>,
) {
    let has_override = ["protected_paths", "protectedPaths", "exclusions"]
        .iter()
        .any(|key| obj.contains_key(*key));
    if has_override {
        warnings.push(
            "protected path/exclusion overrides are ignored (not configurable via settings)"
                .to_string(),
        );
    }
}

fn sanitize_path_list_value(
    value: &serde_json::Value,
    warnings: &mut Vec<String>,
    spec: PathListSpec,
) -> Vec<String> {
    let Some(arr) = value.as_array() else {
        warnings.push(spec.array_warning.to_string());
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for p in arr {
        let Some(s) = p.as_str() else {
            warnings.push(spec.entry_warning.to_string());
            continue;
        };
        match try_normalize_path(s, &mut seen, spec) {
            Ok(canon) => out.push(canon),
            Err(msg) => warnings.push(msg),
        }
    }
    out
}

/// Validate + lexically canonicalize + dedupe one path-list entry.
/// The spec's validator/labels are the only difference between Custom
/// Paths (must not contain protected descendants) and worktree roots
/// (search roots may contain `.git` descendants).
fn try_normalize_path(
    s: &str,
    seen: &mut HashSet<String>,
    spec: PathListSpec,
) -> Result<String, String> {
    let verdict = (spec.validate)(s);
    if !verdict.allowed {
        return Err(format!("{}: {}", spec.dropped_prefix, verdict.reason));
    }
    let canon = CanonicalPath::parse_lexical(s)
        .map_err(|_| format!("{}: invalid path", spec.dropped_prefix))?
        .as_str()
        .to_string();
    if !seen.insert(canon.to_ascii_uppercase()) {
        return Err(format!("{}: duplicate", spec.dropped_prefix));
    }
    Ok(canon)
}

/// Content of the settings initialization marker (round-13 #1): a
/// fixed, content-free token — its EXISTENCE is the signal, never its
/// bytes.
const SETTINGS_INITIALIZED_MARKER_CONTENT: &[u8] = b"sweeper-settings-initialized\n";

/// The initialization-marker path beside a settings file:
/// `settings.json` -> `settings.initialized` (the extension is
/// replaced, so any settings filename derives its own marker in the
/// same directory).
fn initialization_marker_path(path: &Path) -> PathBuf {
    path.with_extension("initialized")
}

/// Whether settings at `path` were EVER initialized (saved): the
/// marker beside the settings file exists. An unreadable marker fails
/// closed as "initialized" — only a confirmed-absent marker counts as
/// a genuine first run.
fn settings_were_initialized(path: &Path) -> bool {
    match fs::read(initialization_marker_path(path)) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Establishment of the initialization marker when a settings file
/// loads successfully but no marker FILE exists yet (the upgrade path
/// for files saved before markers existed). Returns the write error so
/// the caller can warn (round-15 #2): a marker path that is a directory
/// counts as not-established — `settings_were_initialized` read-probes
/// it as initialized, but no marker file exists to survive a later loss.
fn ensure_initialization_marker(path: &Path) -> Result<(), std::io::Error> {
    let marker = initialization_marker_path(path);
    if fs::metadata(&marker).map(|m| m.is_file()).unwrap_or(false) {
        return Ok(());
    }
    fs::write(&marker, SETTINGS_INITIALIZED_MARKER_CONTENT)
}

/// Sibling temp path for the atomic settings replacement (round-16
/// #6): `settings.json` -> `settings.json.tmp` in the same directory,
/// so the rename over the target stays on one filesystem.
fn settings_temp_path(path: &Path) -> PathBuf {
    let mut temp = path.to_path_buf();
    temp.as_mut_os_string().push(".tmp");
    temp
}

/// Write the initialization marker beside `path`; its failure is the
/// error the caller surfaces (round-15 #1/#2).
fn write_initialization_marker(path: &Path) -> Result<(), String> {
    fs::write(
        initialization_marker_path(path),
        SETTINGS_INITIALIZED_MARKER_CONTENT,
    )
    .map_err(|e| format!("failed to write settings initialization marker: {e}"))
}

/// Persist settings JSON to disk safely (creates parent directories).
///
/// When a settings file ALREADY exists, the initialization marker is
/// established BEFORE the replacement commits (round-15 #1): a marker
/// failure (e.g. the marker path is a directory) fails the save with
/// the OLD settings file untouched, so disk and the caller's in-memory
/// settings can never diverge. On the FIRST save (round-20 MINOR-2)
/// there is no old file to protect, so the marker is established only
/// AFTER the temp+rename commit: a failed first save (e.g. the temp
/// write is blocked) leaves neither a settings file nor a marker, and
/// the next load stays a warning-free genuine first run instead of
/// being poisoned into the lost-settings path forever. The narrow
/// first-save crash window (rename committed, marker not yet written)
/// is safe: the next load takes the present-file path, which
/// establishes the marker then (round-15 #2) and warns if it cannot.
/// The new JSON is written to a sibling temp file and renamed over
/// `settings.json` (round-16 #6): a mid-write failure leaves the
/// previous file byte-identical (or absent only if it never existed)
/// instead of a truncated partial file, and the error still
/// propagates. A failed temp write may leave the temp sibling behind;
/// the next save truncates and reuses it.
pub fn persist_settings_json<T>(path: &Path, settings: &T) -> Result<(), String>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create settings dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("failed to serialize settings: {e}"))?;
    let had_settings_file = path.is_file();
    if had_settings_file {
        write_initialization_marker(path)?;
    }
    let temp_path = settings_temp_path(path);
    fs::write(&temp_path, json.as_bytes()).map_err(|e| format!("failed to write settings: {e}"))?;
    fs::rename(&temp_path, path).map_err(|e| format!("failed to write settings: {e}"))?;
    if !had_settings_file {
        write_initialization_marker(path)?;
    }
    Ok(())
}

/// Load settings JSON from disk.
///
/// For `SweeperSettings`, this performs untrusted parsing with field-level sanitization and
/// safe-default fallback (never panics on malformed/tampered input). For other types, it
/// preserves the legacy strict behavior (deserialize + validate, else `None`).
pub fn load_settings_json<T>(path: &Path) -> Option<T>
where
    T: for<'de> Deserialize<'de> + Serialize,
{
    let s = fs::read_to_string(path).ok()?;
    let parsed = serde_json::from_str::<T>(&s).ok()?;
    if validate_settings_json(&parsed).is_err() {
        return None;
    }
    Some(parsed)
}

/// Load untrusted `SweeperSettings` from disk with sanitization and non-fatal warnings.
pub fn load_untrusted_settings(path: &Path) -> SanitizedSettings {
    SweeperSettings::load_untrusted(path)
}

/// Parse untrusted `SweeperSettings` JSON with sanitization and non-fatal warnings.
pub fn parse_untrusted_settings_json(text: &str) -> SanitizedSettings {
    SweeperSettings::parse_untrusted_json(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed write must propagate out of `persist_settings_json` rather than
    /// being silently discarded. The failure is injected with a path whose parent
    /// is a regular file (so directory creation fails deterministically), via the
    /// shared `sweeper_testkit` fixture — runtime temp dir only, no real paths.
    #[test]
    fn persist_settings_json_propagates_write_error() {
        let (_dir, settings_path) = sweeper_testkit::blocked_settings_path();

        let err = persist_settings_json(&settings_path, &SweeperSettings::default())
            .expect_err("write failure must propagate");
        assert!(
            err.contains("failed to create settings dir")
                || err.contains("failed to write settings"),
            "unexpected error: {err}"
        );
    }

    /// First run: a CONFIRMED-ABSENT settings file loads the safe
    /// defaults WITHOUT a warning, so execution is not bricked before
    /// the user has ever saved settings (round-10 #6).
    #[test]
    fn missing_settings_file_loads_defaults_without_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        assert!(!path.exists());
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(
            loaded,
            SanitizedSettings {
                settings: SweeperSettings::default(),
                warnings: Vec::new(),
                discovery_warnings: Vec::new(),
            },
            "confirmed-absent settings file must load clean defaults"
        );
    }

    /// Round-13 (#1): settings that were SAVED and then lost must not
    /// silently fall back to warning-free defaults — a 168h Minimum Age
    /// disappearing must not let a 48h item execute under the 24h
    /// default. Persisting stamps an initialization marker beside the
    /// settings file; the loader state after a loss (marker present,
    /// settings file absent — reproduced here without deleting files)
    /// WARNS so fresh execution refuses fail-closed.
    #[test]
    fn saved_then_removed_settings_file_loads_with_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        let saved = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        persist_settings_json(&path, &saved).expect("persist settings");
        // Round-trip while present: saved values, no warning, and the
        // initialization marker was stamped beside the settings file.
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(loaded.settings.min_age_hours, 168);
        assert!(loaded.warnings.is_empty(), "clean load must not warn");
        let marker = path.with_extension("initialized");
        assert!(marker.exists(), "save must stamp the init marker");
        // Post-loss loader state: a fresh directory holding ONLY the
        // marker (the settings file was lost) still warns.
        let lost_dir = tempfile::tempdir().expect("tempdir");
        let lost_path = lost_dir.path().join("settings.json");
        std::fs::write(lost_path.with_extension("initialized"), b"marker").expect("marker");
        assert!(!lost_path.exists());
        let loaded = SweeperSettings::load_untrusted(&lost_path);
        assert_eq!(loaded.settings, SweeperSettings::default());
        assert!(
            !loaded.warnings.is_empty(),
            "loss of previously saved settings must warn (fail-closed)"
        );
    }

    /// Round-15 (#1): the initialization marker is established BEFORE
    /// `settings.json` is written. When the marker path is a directory,
    /// the save must fail with the OLD settings file untouched — never
    /// new settings on disk while the caller keeps the old in-memory
    /// values (disk/memory divergence could silently lower Minimum Age).
    #[test]
    fn marker_directory_save_failure_leaves_old_settings_untouched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        let old = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        persist_settings_json(&path, &old).expect("persist old settings");
        let marker = path.with_extension("initialized");
        std::fs::rename(&marker, dir.path().join("marker.bak")).expect("move marker aside");
        std::fs::create_dir(&marker).expect("marker path as directory");
        let new = SweeperSettings {
            min_age_hours: 24,
            ..SweeperSettings::default()
        };
        let err = persist_settings_json(&path, &new).expect_err("marker failure must fail save");
        assert!(err.contains("marker"), "error names marker: {err}");
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(
            loaded.settings.min_age_hours, 168,
            "failed save must leave old settings on disk"
        );
    }

    /// Round-15 (#2): a pre-marker settings file whose marker cannot be
    /// created (marker path is a directory) must load WITH a warning —
    /// fresh execution refuses fail-closed instead of silently trusting
    /// settings whose later loss would be undetectable. A later
    /// successful save (marker establishable again) recovers clean loads.
    #[test]
    fn legacy_file_with_uncreatable_marker_warns_then_save_recovers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        std::fs::write(&path, "{\"min_age_hours\":168}").expect("legacy settings file");
        let marker = path.with_extension("initialized");
        std::fs::create_dir(&marker).expect("marker path as directory");
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(loaded.settings.min_age_hours, 168);
        assert!(
            loaded.warnings.iter().any(|w| w.contains("marker")),
            "uncreatable marker must warn: {:?}",
            loaded.warnings
        );
        std::fs::rename(&marker, dir.path().join("marker.gone")).expect("clear marker dir");
        persist_settings_json(&path, &loaded.settings).expect("save recovers");
        assert!(marker.is_file(), "save establishes marker file");
        let reloaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(reloaded.settings.min_age_hours, 168);
        assert!(reloaded.warnings.is_empty(), "recovered load is clean");
    }

    /// Round-16 (#6): a write failure mid-persist (the sibling temp path
    /// is a directory, so the temp write fails) must leave the previous
    /// `settings.json` byte-identical and loadable without warnings —
    /// the old settings are never truncated away. Once unblocked, the
    /// success path replaces the file atomically and round-trips.
    #[test]
    fn failed_settings_write_mid_persist_leaves_previous_file_byte_identical() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        let old = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        persist_settings_json(&path, &old).expect("persist old settings");
        let old_bytes = std::fs::read(&path).expect("read old settings bytes");
        let temp_path = dir.path().join("settings.json.tmp");
        std::fs::create_dir(&temp_path).expect("temp path as directory");
        let new = SweeperSettings {
            min_age_hours: 24,
            ..SweeperSettings::default()
        };
        let err = persist_settings_json(&path, &new).expect_err("mid-persist failure propagates");
        assert!(
            err.contains("failed to write settings"),
            "error names settings write: {err}"
        );
        assert_eq!(
            std::fs::read(&path).expect("settings file survives"),
            old_bytes,
            "failed save must leave previous settings.json byte-identical"
        );
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(
            loaded.settings.min_age_hours, 168,
            "old settings still load"
        );
        assert!(loaded.warnings.is_empty(), "surviving file loads clean");
        std::fs::rename(&temp_path, dir.path().join("blocked.tmpdir"))
            .expect("clear temp blockage");
        persist_settings_json(&path, &new).expect("save succeeds once unblocked");
        let reloaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(
            reloaded.settings.min_age_hours, 24,
            "new settings round-trip"
        );
        assert!(reloaded.warnings.is_empty(), "recovered load is clean");
        assert!(!temp_path.exists(), "atomic rename consumes the temp file");
    }

    /// Round-20 (MINOR-2): a FAILED first-ever save (temp write blocked)
    /// must not poison first-run detection — no settings file and no
    /// initialization marker are committed, so a later load is still a
    /// warning-free genuine first run instead of the loss-warning path.
    #[test]
    fn failed_first_save_leaves_no_file_or_marker_and_loads_warning_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        std::fs::create_dir(dir.path().join("settings.json.tmp")).expect("temp path as directory");
        let new = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        let err = persist_settings_json(&path, &new).expect_err("first save must fail");
        assert!(
            err.contains("failed to write settings"),
            "error names settings write: {err}"
        );
        assert!(!path.exists(), "no settings file committed");
        assert!(
            !path.with_extension("initialized").exists(),
            "failed first save must not stamp the marker"
        );
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(loaded.settings, SweeperSettings::default());
        assert!(
            loaded.warnings.is_empty(),
            "later load stays a warning-free first run: {:?}",
            loaded.warnings
        );
    }

    /// Round-20 (MINOR-2): a SUCCESSFUL first save still stamps the
    /// marker (after the commit), so losing the file afterwards warns
    /// exactly like the round-13 saved-then-lost path.
    #[test]
    fn successful_first_save_then_lost_file_warns_on_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        let saved = SweeperSettings {
            min_age_hours: 168,
            ..SweeperSettings::default()
        };
        persist_settings_json(&path, &saved).expect("first save succeeds");
        assert!(
            path.with_extension("initialized").is_file(),
            "successful first save stamps the marker"
        );
        std::fs::rename(&path, dir.path().join("lost.json")).expect("simulate file loss");
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(loaded.settings, SweeperSettings::default());
        assert!(
            !loaded.warnings.is_empty(),
            "loss after a committed first save must warn"
        );
    }

    /// #196: worktree roots sanitize like Custom Paths (validated,
    /// deduped, unsafe dropped with a warning) but roots CONTAINING
    /// repositories are allowed — the Custom Path descendant rule must
    /// not apply to read-only search roots.
    /// Canonical (long-form, extended-prefix-stripped) spelling of an
    /// existing fixture path: the form `validate_worktree_root`
    /// accepts (raw `%TEMP%` may be an 8.3 short-name alias on CI).
    fn canonical_stripped(path: &Path) -> PathBuf {
        let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
        let text = canon.to_string_lossy();
        match text.strip_prefix(r"\\?\") {
            Some(rest) => PathBuf::from(rest.to_string()),
            None => canon,
        }
    }

    #[test]
    fn git_worktree_roots_sanitize_valid_and_drop_protected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = canonical_stripped(dir.path()).join("scan-root");
        std::fs::create_dir_all(&root).expect("root");
        let json = format!(
            "{{\"git_worktree_roots\":[{:?},\"C:\\\\\",\"C:\\\\Windows\"]}}",
            root.to_string_lossy()
        );
        let loaded = SweeperSettings::parse_untrusted_json(&json);
        assert_eq!(
            loaded.settings.git_worktree_roots,
            vec![root.to_string_lossy().into_owned()],
            "valid root kept, drive/container roots dropped: {:?}",
            loaded.warnings
        );
        assert!(
            loaded
                .discovery_warnings
                .iter()
                .any(|w| w.contains("git_worktree_roots")),
            "dropped roots must warn as discovery-scoped: {:?}",
            loaded.discovery_warnings
        );
        assert!(
            loaded.warnings.is_empty(),
            "worktree-root drops must NOT block cleanup execution: {:?}",
            loaded.warnings
        );
    }

    /// #201: report/audit retention follows the `stale_project_days`
    /// pattern: default 30 days, valid values kept, out-of-bounds or
    /// non-integer values reset to the default with a warning.
    #[test]
    fn report_retention_days_defaults_and_sanitizes() {
        let loaded = SweeperSettings::parse_untrusted_json("{}");
        assert_eq!(loaded.settings.report_retention_days, 30);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        let loaded = SweeperSettings::parse_untrusted_json("{\"report_retention_days\":45}");
        assert_eq!(loaded.settings.report_retention_days, 45);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        for bad in [
            "{\"report_retention_days\":0}",
            "{\"report_retention_days\":99999}",
            "{\"report_retention_days\":\"x\"}",
        ] {
            let loaded = SweeperSettings::parse_untrusted_json(bad);
            assert_eq!(loaded.settings.report_retention_days, 30, "{bad}");
            assert!(
                loaded
                    .warnings
                    .iter()
                    .any(|w| w.contains("report_retention_days")),
                "{bad} must warn: {:?}",
                loaded.warnings
            );
        }
        let bad_value = serde_json::json!({"reportRetentionDays": 0});
        assert!(
            validate_settings_value(&bad_value).is_err(),
            "camelCase key must validate too"
        );
    }

    /// #215: worktree inactivity follows the same pattern, and 0
    /// resets to the default — it never means "always inactive".
    #[test]
    fn worktree_inactivity_days_defaults_and_sanitizes() {
        let loaded = SweeperSettings::parse_untrusted_json("{}");
        assert_eq!(loaded.settings.worktree_inactivity_days, 30);
        let loaded = SweeperSettings::parse_untrusted_json("{\"worktree_inactivity_days\":7}");
        assert_eq!(loaded.settings.worktree_inactivity_days, 7);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        for bad in [
            "{\"worktree_inactivity_days\":0}",
            "{\"worktree_inactivity_days\":99999}",
            "{\"worktree_inactivity_days\":\"x\"}",
        ] {
            let loaded = SweeperSettings::parse_untrusted_json(bad);
            assert_eq!(loaded.settings.worktree_inactivity_days, 30, "{bad}");
            assert!(
                loaded
                    .warnings
                    .iter()
                    .any(|w| w.contains("worktree_inactivity_days")),
                "{bad} must warn: {:?}",
                loaded.warnings
            );
        }
        let bad_value = serde_json::json!({"worktreeInactivityDays": 0});
        assert!(
            validate_settings_value(&bad_value).is_err(),
            "camelCase key must validate too"
        );
    }

    /// A present-but-corrupt settings file keeps its warning, so fresh
    /// execution still refuses fail-closed (round-10 #6).
    #[test]
    fn corrupt_settings_file_loads_defaults_with_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        std::fs::write(&path, "{not json").expect("write corrupt settings");
        let loaded = SweeperSettings::load_untrusted(&path);
        assert_eq!(loaded.settings, SweeperSettings::default());
        assert!(!loaded.warnings.is_empty(), "corrupt file must warn");
    }
}
