#![allow(missing_docs)] // docs preserved on items; module-level handled by lib

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use specta::datatype::DataType;
use specta::{Generics, Type, TypeCollection};

/// Decimal-string wrapper for `u64` values.
/// Serializes/deserializes as a JSON string to avoid JS number precision loss and BigInt issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct U64String(pub u64);

impl U64String {
    /// Returns the inner `u64`.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for U64String {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<U64String> for u64 {
    fn from(value: U64String) -> Self {
        value.0
    }
}

impl fmt::Display for U64String {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for U64String {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for U64String {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let v = u64::from_str(&s).map_err(serde::de::Error::custom)?;
        Ok(Self(v))
    }
}

impl Type for U64String {
    fn inline(type_map: &mut TypeCollection, generics: Generics<'_>) -> DataType {
        <String as Type>::inline(type_map, generics)
    }
}

/// Target tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub enum TierDto {
    /// System temp and caches.
    Tier1,
    /// Developer caches.
    Tier2,
    /// Heavy or risky items.
    Tier3,
}

/// Risk classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub enum RiskDto {
    /// Safe to remove when eligible.
    Safe,
    /// Recoverable but potentially costly.
    Caution,
    /// Not recognized.
    Unknown,
    /// Protected; never selectable.
    Protected,
}

/// Reason an item was skipped (scan/preview/clean contexts as applicable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub enum SkipReasonDto {
    /// Symlink or junction.
    LinkPoint,
    /// Cloud placeholder.
    CloudPlaceholder,
    /// Other reparse tag.
    OtherReparse,
    /// Unreadable.
    Unreadable,
    /// Too recent by minimum age.
    TooRecent,
    /// Session/token/validation issue or not eligible.
    NotEligible,
}

/// Aggregated skipped-reason entry for clean summaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SkippedReasonDto {
    /// Human-safe reason label/text.
    pub reason: String,
    /// Number of items skipped for this reason (decimal string).
    pub count: U64String,
}

/// Progress event for analyzer operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzerProgressEvent {
    /// Analyzer session identifier.
    pub session_id: String,
    /// True only for the initial event of a run; lets clients latch the
    /// authoritative session id before any walk progress is emitted.
    pub is_start: bool,
    /// Number of directories scanned/enumerated (decimal string).
    pub scanned_dirs: U64String,
    /// Number of files observed (decimal string).
    pub scanned_files: U64String,
    /// Sum of logical file sizes observed in bytes (decimal string).
    pub scanned_bytes: U64String,
    /// Current/last path being processed (best-effort).
    pub current_path: Option<String>,
}

/// Analyzer tree node DTO (recursive).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzerNodeDto {
    /// Stable node identifier (deterministic for canonical path).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Canonical/display path.
    pub path: String,
    /// Whether this node represents a directory/container in the tree.
    pub is_dir: bool,
    /// Recursive total logical size in bytes (decimal string).
    pub size_bytes: U64String,
    /// Recursive item count under/including this node as applicable (decimal string).
    pub item_count: U64String,
    /// Risk classification.
    pub risk: RiskDto,
    /// Knowledge-base/annotation description.
    pub description: String,
    /// Selection/annotation reason (diagnostic, if any).
    pub reason: Option<String>,
    /// Owning tier when known.
    pub tier: Option<TierDto>,
    /// Matched allowlist target id when known.
    pub target_id: Option<String>,
    /// True if the node itself is a `Link Point`.
    pub is_link_point: bool,
    /// True if the node itself is a cloud placeholder.
    pub is_cloud_placeholder: bool,
    /// True if display-only (never cleanable in v1 flows).
    pub display_only: bool,
    /// Whether selectable for routing into standard Preview -> Clean.
    pub selectable: bool,
    /// Child nodes.
    pub children: Vec<AnalyzerNodeDto>,
}

/// Response from starting an analyzer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StartAnalyzerResponse {
    /// Analyzer session identifier.
    pub session_id: String,
    /// Canonical/root path analyzed.
    pub root_path: String,
    /// Total recursive bytes for the root (decimal string).
    pub total_bytes: U64String,
    /// Total recursive items for the root (decimal string).
    pub total_items: U64String,
    /// Directories scanned (decimal string).
    pub scanned_dirs: U64String,
    /// Files scanned (decimal string).
    pub scanned_files: U64String,
    /// Whether the analysis was cancelled before completion.
    pub cancelled: bool,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// Root tree node.
    pub root: AnalyzerNodeDto,
}

/// Verdict from custom path validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ValidateCustomPathResponse {
    /// Normalized/canonical path when available, otherwise the input.
    pub path: String,
    /// Whether the path is allowed as a custom path root.
    pub allowed: bool,
    /// Human-safe reason/verdict text.
    pub reason: String,
}

/// Display metadata for a scanned item (path is display-only; never submitted for deletion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanItemDto {
    /// Stable per-scan item identifier.
    pub id: String,
    /// Owning target identifier.
    pub target_id: String,
    /// Display path.
    pub path: String,
    /// Logical size in bytes (decimal string).
    pub size: U64String,
    /// Last modified time as unix seconds (decimal string).
    pub mtime_unix_secs: U64String,
    /// Whether eligible by minimum age.
    pub age_eligible: bool,
}

/// Per-target scan result for UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TargetScanResultDto {
    /// Target identifier.
    pub target_id: String,
    /// Human-readable target name.
    pub target_name: String,
    /// Tier.
    pub tier: TierDto,
    /// Risk.
    pub risk: RiskDto,
    /// Resolved concrete paths scanned (display).
    pub resolved_paths: Vec<String>,
    /// Whether scanned.
    pub scanned: bool,
    /// Status/disable reason.
    pub status_reason: Option<String>,
    /// Total bytes (decimal string).
    pub total_bytes: U64String,
    /// Eligible bytes (decimal string).
    pub eligible_bytes: U64String,
    /// Total file count (decimal string).
    pub file_count: U64String,
    /// Eligible file count (decimal string).
    pub eligible_count: U64String,
    /// Skipped count (decimal string).
    pub skipped_count: U64String,
    /// Items for this target.
    pub items: Vec<ScanItemDto>,
}

/// Scan results payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanResultsDto {
    /// Session identifier.
    pub session_id: String,
    /// When scan started (unix seconds, decimal string).
    pub started_unix_secs: U64String,
    /// Minimum age applied (hours).
    pub min_age_hours: u32,
    /// Per-target results.
    pub targets: Vec<TargetScanResultDto>,
}

/// Response from starting a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct StartScanResponse {
    /// Created scan session identifier.
    pub session_id: String,
}

/// Confirmation payload for preview when required.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, Default)]
#[serde(rename_all = "camelCase")]
pub struct PreviewConfirmationsDto {
    /// Typed confirmation for custom path / unknown selections when required.
    pub typed_confirmation: Option<String>,
}

/// Per-target breakdown entry in preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PreviewTargetBreakdownDto {
    /// Target identifier.
    pub target_id: String,
    /// Target name.
    pub target_name: String,
    /// Selected item count (decimal string).
    pub selected_count: U64String,
    /// Selected total bytes estimate (decimal string).
    pub selected_bytes: U64String,
}

/// Preview response including single-use preview token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PreviewCleanResponse {
    /// Preview token (single-use, TTL-bounded).
    pub preview_token: String,
    /// Per-target breakdown.
    pub breakdown: Vec<PreviewTargetBreakdownDto>,
    /// Total selected items (decimal string).
    pub total_selected_count: U64String,
    /// Total selected bytes estimate (decimal string).
    pub total_selected_bytes: U64String,
    /// Number of selected items skipped during preview validation (decimal string).
    #[serde(default)]
    pub skipped_count: U64String,
    /// Distinct skip reasons recorded during preview validation.
    #[serde(default)]
    pub skipped_reasons: Vec<String>,
}

/// Progress event for clean operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CleanProgressEvent {
    /// Preview token for the active clean.
    pub preview_token: String,
    /// Target identifier for the current/last processed item.
    pub target_id: String,
    /// Completed item count (decimal string).
    pub completed_items: U64String,
    /// Total item count (decimal string).
    pub total_items: U64String,
    /// Bytes freed so far (decimal string).
    pub bytes_freed_so_far: U64String,
    /// Status label for the current progress update.
    pub status: String,
}

/// Final response from executing a clean operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteCleanResponse {
    /// Bytes freed (decimal string).
    pub bytes_freed: U64String,
    /// Deleted item count (decimal string).
    pub deleted_count: U64String,
    /// Skipped item count (decimal string).
    pub skipped_count: U64String,
    /// Aggregated skipped reasons.
    pub skipped_reasons: Vec<SkippedReasonDto>,
    /// Whether clean aborted early.
    pub aborted: bool,
    /// Abort reason if aborted.
    pub abort_reason: Option<String>,
    /// Associated log identifier for viewing operation log.
    pub log_id: Option<String>,
    /// Non-fatal journal failures recorded after a deletion already happened.
    #[serde(default)]
    pub journal_errors: Vec<String>,
}

/// Explanation for an item or target (read-only knowledge).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ExplainItemResponse {
    /// Subject identifier.
    pub item_id: String,
    /// Title/name.
    pub title: String,
    /// Description.
    pub description: String,
    /// Risk classification.
    pub risk: RiskDto,
}

/// Elevation status for the current process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ElevationStatusDto {
    /// Whether the current process is running elevated (administrator).
    pub is_elevated: bool,
}

/// Result of attempting to relaunch the app elevated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct RelaunchResultDto {
    /// Whether a relaunch was initiated/launched.
    pub launched: bool,
}

/// Default `report_retention_days` when a client omits the field (#201).
/// Mirrors `sweeper_core::settings::DEFAULT_REPORT_RETENTION_DAYS`; the
/// contract crate deliberately does not depend on core, so keep in sync.
pub const DEFAULT_REPORT_RETENTION_DAYS: u32 = 30;

fn default_report_retention_days() -> u32 {
    DEFAULT_REPORT_RETENTION_DAYS
}

/// Default `worktree_inactivity_days` when a client omits the field (#215).
/// Mirrors `sweeper_core::settings::DEFAULT_WORKTREE_INACTIVITY_DAYS`; the
/// contract crate deliberately does not depend on core, so keep in sync.
pub const DEFAULT_WORKTREE_INACTIVITY_DAYS: u32 = 30;

fn default_worktree_inactivity_days() -> u32 {
    DEFAULT_WORKTREE_INACTIVITY_DAYS
}

/// Settings DTO (validated, safe defaults on invalid input at bridge layer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SettingsDto {
    /// Whether Tier 1 targets are enabled.
    pub enable_tier1: bool,
    /// Whether Tier 2 targets are enabled.
    pub enable_tier2: bool,
    /// Whether Tier 3 targets are enabled (disabled by default in v1).
    pub enable_tier3: bool,
    /// Allow elevation-gated targets (requires running elevated process). Default false.
    #[serde(default)]
    pub enable_elevation_targets: bool,
    /// Minimum age in hours (default 24). Values below 24 are allowed but should be warned in UI.
    pub min_age_hours: u32,
    /// Allow deleting/cleaning `Unknown` analyzer selections when explicitly enabled and confirmed.
    pub allow_delete_unknown: bool,
    /// Validated canonical Custom Path roots (contents-only). Protected paths are never stored.
    pub custom_paths: Vec<String>,
    /// Validated read-only Git worktree scan roots (#196). Search roots
    /// only: they may contain `.git` descendants. Protected locations,
    /// missing paths, and duplicates are dropped at the settings layer.
    #[serde(default)]
    pub git_worktree_roots: Vec<String>,
    /// Project staleness threshold in days for Tier 3 stale Rust `target/` and `node_modules` discovery.
    pub stale_project_days: u32,
    /// Retention window in days for durable agent scan reports/plans and
    /// local audit history (#201; default 30, bounded 1..=3650 in core).
    #[serde(default = "default_report_retention_days")]
    pub report_retention_days: u32,
    /// Inactivity threshold in days for attached Safe Merged Git
    /// worktrees (#215; default 30, bounded 1..=3650 in core).
    #[serde(default = "default_worktree_inactivity_days")]
    pub worktree_inactivity_days: u32,
    /// Non-fatal sanitization warnings from the last load/parse (#146).
    ///
    /// Diagnostic only: this field is never trusted as input and is regenerated
    /// by the store on every load/update. `serde(default)` keeps older clients
    /// and persisted payloads compatible.
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl Default for SettingsDto {
    fn default() -> Self {
        Self {
            enable_tier1: true,
            enable_tier2: true,
            enable_tier3: false,
            enable_elevation_targets: false,
            min_age_hours: 24,
            allow_delete_unknown: false,
            custom_paths: Vec::new(),
            git_worktree_roots: Vec::new(),
            stale_project_days: 30,
            report_retention_days: DEFAULT_REPORT_RETENTION_DAYS,
            worktree_inactivity_days: DEFAULT_WORKTREE_INACTIVITY_DAYS,
            warnings: Vec::new(),
        }
    }
}

/// Log file metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LogMetadataDto {
    /// Log identifier (filename stem or stable id).
    pub id: String,
    /// Display name.
    pub name: String,
    /// Last modified unix seconds (decimal string) if known.
    pub modified_unix_secs: Option<U64String>,
    /// Size in bytes (decimal string) if known.
    pub size_bytes: Option<U64String>,
}

/// Log contents response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct LogReadResponse {
    /// Log identifier.
    pub id: String,
    /// Raw log text (JSON lines or plain text as stored).
    pub content: String,
}

/// Progress event for scan operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ScanProgressEvent {
    /// Scan started.
    Started {
        /// Session identifier.
        session_id: String,
    },
    /// Incremental scan progress.
    Progress {
        /// Session identifier.
        session_id: String,
        /// Number of targets completed so far.
        completed_targets: u32,
        /// Total number of targets in this scan run.
        total_targets: u32,
        /// Currently scanning target id, if any.
        current_target_id: Option<String>,
        /// Currently scanning target name, if any.
        current_target_name: Option<String>,
        /// Aggregate scanned/observed items so far (decimal string).
        scanned_items: String,
        /// Aggregate scanned/observed bytes so far (decimal string).
        scanned_bytes: String,
    },
    /// Scan cancelled.
    Cancelled {
        /// Session identifier.
        session_id: String,
    },
    /// Scan completed.
    Completed {
        /// Session identifier.
        session_id: String,
    },
    /// Scan failed.
    Failed {
        /// Session identifier.
        session_id: String,
        /// Structured error.
        error: ContractError,
    },
}

/// A deferred close request issued by the host. The id is echoed on the
/// decision so a late answer for an older request cannot close a newer one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CloseRequestDto {
    /// Monotonic generation id for this close handshake (decimal string).
    pub request_id: String,
}

/// Answer to the listener-ready handshake: the close request, if any, that the
/// host is still waiting on and that the newly registered listener must deliver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CloseReadyResultDto {
    /// Pending close request to deliver immediately, if one is outstanding.
    pub pending_request: Option<CloseRequestDto>,
}

/// Lifecycle state of a named host pairing (daemon pairing tracer, #192).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub enum PairingStatusDto {
    /// Created in the GUI; the one-time code has not been redeemed yet.
    PendingRedeem,
    /// A test host redeemed the one-time code exactly once.
    Redeemed,
    /// Revoked by the user in the GUI; credentials are rejected immediately.
    Revoked,
    /// The one-time code expired before redemption.
    Expired,
}

/// A named pairing as shown in the GUI. Never carries the one-time code or
/// any credential material (only hashes are stored, and never exposed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PairingDto {
    /// Stable pairing identifier (opaque, not a secret).
    pub pairing_id: String,
    /// User-chosen name for the paired host installation.
    pub name: String,
    /// Current lifecycle state (expiry is derived at read time).
    pub status: PairingStatusDto,
    /// Creation time as unix seconds (decimal string).
    pub created_at_unix_secs: U64String,
    /// One-time code expiry as unix seconds (decimal string) while pending.
    pub expires_at_unix_secs: Option<U64String>,
    /// Effective scopes granted to the paired principal.
    pub scopes: Vec<String>,
    /// Granted root labels (#195; empty = unrestricted by label). Shown
    /// in the GUI grant editor so the operator can inspect what a
    /// pairing may see before narrowing or clearing it.
    #[serde(default)]
    pub granted_roots: Vec<String>,
    /// Granted project labels (#195; empty likewise).
    #[serde(default)]
    pub granted_projects: Vec<String>,
}

/// Result of creating a pairing: the one-time code is returned exactly once
/// here and is never stored or listed in plaintext afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct CreatePairingResponse {
    /// Stable pairing identifier.
    pub pairing_id: String,
    /// User-chosen pairing name.
    pub name: String,
    /// Short-lived one-time pairing code (shown once; redeem promptly).
    pub code: String,
    /// Code expiry as unix seconds (decimal string).
    pub expires_at_unix_secs: U64String,
}

/// One pairing's stored schedule (#199), as shown in the GUI agent
/// settings editor. Consent/spec detail only — never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AgentScheduleDto {
    /// `declined` (explicit none) or `enabled`.
    pub consent: String,
    /// `interval` / `trigger` when enabled; otherwise none.
    pub kind: Option<String>,
    /// Interval seconds when interval-based (decimal string).
    pub interval_secs: Option<U64String>,
    /// Free-space trigger probe path (user-configured) when trigger-based.
    pub trigger_path: Option<String>,
    /// Free-space trigger threshold bytes when trigger-based.
    pub trigger_threshold_bytes: Option<U64String>,
    /// When the consent was configured (decimal string).
    pub configured_at_unix_secs: U64String,
    /// Last on-query evaluation stamp, when one exists.
    pub last_evaluated_at_unix_secs: Option<U64String>,
    /// Last due-reporting evaluation stamp (interval anchor).
    pub last_due_at_unix_secs: Option<U64String>,
}

/// One pairing's agent-settings state (#199): the user-consented root
/// envelopes, the agent-active roots + revision, and the schedule.
/// Read/written only by local GUI commands — no MCP surface writes
/// envelopes or schedule consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AgentSettingsDto {
    /// User-consented scan-root envelope (canonical directories).
    pub consented_scan_roots: Vec<String>,
    /// User-consented worktree-root envelope.
    pub consented_worktree_roots: Vec<String>,
    /// Agent-active scan roots within the envelope.
    pub scan_roots: Vec<String>,
    /// Agent-active worktree roots within the envelope.
    pub worktree_roots: Vec<String>,
    /// Monotonic agent-roots revision (decimal string).
    pub roots_revision: U64String,
    /// The pairing's stored schedule.
    pub schedule: AgentScheduleDto,
}

/// One question of the host setup bundle (#199).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct SetupQuestionDto {
    /// Stable question identifier.
    pub id: String,
    /// Human-readable prompt shown to the user.
    pub prompt: String,
}

/// The host setup bundle (#199): the scheduling questions the local
/// setup flow asks, plus the proposed default applied when the user
/// accepts scheduling without choosing another mode/value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AgentSetupBundleDto {
    /// The questions, in asking order.
    pub questions: Vec<SetupQuestionDto>,
    /// Proposed default spec kind (`interval`).
    pub proposed_default_kind: String,
    /// Proposed default interval seconds (decimal string).
    pub proposed_default_interval_secs: U64String,
}

/// Inputs for `configure_agent_schedule` (#199): grouped into one
/// params object so the Tauri command takes a single argument besides
/// app state. Numeric fields travel as decimal strings, mirroring the
/// previous flat wire shape's field names and types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ConfigureAgentScheduleParams {
    /// Pairing whose schedule is configured.
    pub pairing_id: String,
    /// Whether scheduling is enabled (`false` declines any schedule).
    pub scheduling_enabled: bool,
    /// `interval` / `trigger` when enabled; none defaults to interval.
    pub mode: Option<String>,
    /// Interval seconds for interval mode (decimal string).
    pub interval_secs: Option<String>,
    /// Free-space trigger probe path for trigger mode.
    pub trigger_path: Option<String>,
    /// Free-space trigger threshold bytes (decimal string).
    pub trigger_threshold_bytes: Option<String>,
}

/// Lifecycle state of a durable profile-scan job (#193).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
pub enum ScanJobStatusDto {
    /// Created; the worker has not started yet.
    Queued,
    /// The background scan is running.
    Running,
    /// Scan finished; the minimized report is available.
    Completed,
    /// Cancellation was honored at a safe boundary.
    Cancelled,
    /// The scan failed (sanitized reason only).
    Failed,
    /// The daemon stopped mid-job; never blindly resumed.
    Interrupted,
}

/// Per-category summary of a scan job's report (#193). Carries no paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanJobCategoryDto {
    /// Category identifier (the Target id).
    pub category: String,
    /// Non-sensitive label (the Target name).
    pub label: String,
    /// Risk classification.
    pub risk: RiskDto,
    /// Eligible bytes in this category (decimal string).
    pub size_bytes: U64String,
    /// Item count in this category (decimal string).
    pub item_count: U64String,
    /// Skipped entry count in this category (decimal string).
    pub skipped_count: U64String,
    /// Skip reason codes observed in this category.
    pub skip_reason_codes: Vec<String>,
}

/// A durable profile-scan job as shown in the GUI (#193). Never carries
/// local paths, codes, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanJobDto {
    /// High-entropy durable job handle (principal-bound).
    pub job_id: String,
    /// Owning principal (pairing) name.
    pub principal_name: String,
    /// Profile name (`full` / `developer-caches`).
    pub profile: String,
    /// Current lifecycle status.
    pub status: ScanJobStatusDto,
    /// Whether the profile includes the system-drive anchor in its scan
    /// plan (not a guarantee the anchor ends up scanned).
    pub includes_c_scan: bool,
    /// Non-sensitive scope labels for the profile.
    pub scope_labels: Vec<String>,
    /// Creation time as unix seconds (decimal string).
    pub created_at_unix_secs: U64String,
    /// Last update time as unix seconds (decimal string).
    pub updated_at_unix_secs: U64String,
    /// Targets completed so far.
    pub completed_targets: u32,
    /// Total targets in this scan.
    pub total_targets: u32,
    /// Items observed so far (decimal string).
    pub scanned_items: U64String,
    /// Bytes observed so far (decimal string).
    pub scanned_bytes: U64String,
    /// Whether cancellation was requested.
    pub cancel_requested: bool,
    /// Sanitized failure reason code when the job failed.
    pub failure_reason: Option<String>,
    /// Total report items (completed jobs).
    pub total_item_count: U64String,
    /// Total skipped entries across categories.
    pub total_skipped_count: U64String,
    /// Total eligible bytes across categories.
    pub total_size_bytes: U64String,
    /// Per-category summaries.
    pub categories: Vec<ScanJobCategoryDto>,
    /// Current plan version (decimal string): decision submission and
    /// execution must present this version; it bumps on every recorded
    /// decision submission, local resolution, and completed execution.
    /// Absent when no durable version can be handed out (a retained
    /// terminal outcome whose durable write has not landed, or a failed
    /// version lookup): absence is never a usable execution token.
    #[serde(default)]
    pub plan_version: Option<U64String>,
    /// Visible cross-principal decision conflicts on this job (#195):
    /// items carrying both an approval and a reject/defer/hold. Empty
    /// when no decisions disagree (or none were recorded yet).
    #[serde(default)]
    pub conflicts: Vec<ItemConflictDto>,
}

/// One visible decision conflict on a scan job (#195). Never carries paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ItemConflictDto {
    /// Item whose decisions disagree.
    pub item_id: String,
    /// Effective decision after precedence (the winner).
    pub effective: String,
    /// Distinct decision kinds present (`approve`/`reject`/`defer`/`hold`).
    pub kinds: Vec<String>,
    /// Distinct deciding pairings.
    pub pairings: Vec<String>,
}

/// One minimized report item (#193): stable opaque id, category, Risk,
/// size, and reason codes — never a full local path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanReportItemDto {
    /// Stable opaque item identifier (unique within the job).
    pub item_id: String,
    /// Category identifier (the Target id).
    pub category: String,
    /// Non-sensitive label (the Target name).
    pub label: String,
    /// Risk classification.
    pub risk: RiskDto,
    /// Item size in bytes (decimal string).
    pub size_bytes: U64String,
    /// Machine-readable reason codes.
    pub reason_codes: Vec<String>,
}

/// One paginated page of a scan job's minimized report (#193).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ScanReportPageDto {
    /// The job this page belongs to.
    pub job_id: String,
    /// Job lifecycle status at read time.
    pub status: ScanJobStatusDto,
    /// Minimized items on this page.
    pub items: Vec<ScanReportItemDto>,
    /// Opaque cursor for the next page; `null` when exhausted.
    pub next_cursor: Option<String>,
    /// Total report items across all pages (decimal string).
    pub total_item_count: U64String,
}

/// One user-only trust-policy rule (#194), as shown in the GUI matrix.
/// Written only by GUI commands; MCP exposes no write operation for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct TrustRuleDto {
    /// Principal (pairing id) the rule applies to.
    pub pairing_id: String,
    /// Principal name for display (never an authorization input).
    pub principal_name: String,
    /// Target category id, or `*`.
    pub category: String,
    /// Risk label (`Safe`/`Caution`/`Unknown`/`Protected`), or `*`.
    pub risk: String,
    /// Scope label (job profile name or a job scope label), or `*`.
    pub scope: String,
    /// Whether the agent's approval alone is sufficient for this class.
    pub agent_approval_sufficient: bool,
}

/// One sensitive item awaiting (or resolved by) local confirmation (#194),
/// as shown in the GUI notification center. Pending items are never
/// deleted by timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PendingNotificationDto {
    /// Notification handle (resolution addresses this, never a path).
    pub notification_id: String,
    /// Job (plan) the item belongs to.
    pub job_id: String,
    /// Item awaiting confirmation (opaque id).
    pub item_id: String,
    /// Owning principal (pairing id).
    pub pairing_id: String,
    /// Owning principal name.
    pub principal_name: String,
    /// Item category (Target id).
    pub category: String,
    /// Non-sensitive item label.
    pub label: String,
    /// Item risk classification.
    pub risk: RiskDto,
    /// Fixed reason code (`agent_approval_insufficient`).
    pub reason: String,
    /// `pending` / `approved_locally` / `rejected_locally`.
    pub status: String,
    /// Creation time as unix seconds (decimal string).
    pub created_at_unix_secs: U64String,
    /// Linked-worktree items (#198): repository (main worktree)
    /// path, presented in the GUI notification center. `None` for
    /// ordinary items. Local GUI surface only.
    pub repository_path: Option<String>,
    /// Linked-worktree items (#198): checked-out worktree path,
    /// presented in the GUI notification center. `None` for
    /// ordinary items. Local GUI surface only.
    pub worktree_path: Option<String>,
    /// Linked-worktree items (#198): branch observed at scan time
    /// (`None` for a detached HEAD or an ordinary item).
    pub branch: Option<String>,
    /// Linked-worktree items (#216): validated scan-time HEAD oid
    /// (full 40/64-hex, lowercase) the approval binds to; shown
    /// short-form in the GUI. `None` for ordinary items and legacy
    /// records. Local GUI surface only.
    pub head_oid: Option<String>,
    /// Determining scan-time reason codes snapshotted when the
    /// notification was created (#198): for sensitive worktrees,
    /// the classifier evidence the local user is confirming.
    pub reason_codes: Vec<String>,
}

/// Per-item outcome of a plan execution (#194).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PlanExecutionItemDto {
    /// Item this outcome concerns.
    pub item_id: String,
    /// `deleted` / `skipped` / `failed`.
    pub status: String,
    /// Fixed reason code when not deleted.
    pub reason: Option<String>,
}

/// Recorded result of executing a plan (#194), per item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct PlanExecutionDto {
    /// Job (plan) executed.
    pub job_id: String,
    /// Plan version the execution claimed (decimal string).
    pub plan_version: U64String,
    /// Idempotency key used.
    pub idempotency_key: String,
    /// Whether this is a recorded replay (no removal re-ran).
    pub replayed: bool,
    /// Per-item outcomes covering every plan item, in plan order.
    pub results: Vec<PlanExecutionItemDto>,
}

/// Worktree classification (#196), mirroring the backend evidence
/// ladder: fail-closed `Uncertain` whenever evidence is incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum WorktreeClassificationDto {
    /// The repository's main worktree (never an ordinary linked worktree).
    Main,
    /// Clean, unlocked linked worktree directly merged into the default branch.
    SafeMerged,
    /// Patch-equivalent to the default branch (likely squash/rebase
    /// merged); sensitive, never automatically safe.
    LikelyMerged,
    /// Tracked or untracked changes present.
    Dirty,
    /// Locked via `git worktree lock`.
    Locked,
    /// Checked-out directory gone; only administrative residue may remain.
    Prunable,
    /// Bare repository (no working tree).
    Bare,
    /// Gitdir lives under `.git/modules/` (submodule checkout).
    SubmoduleNested,
    /// `.git` linkage exists but is positively broken.
    Broken,
    /// Evidence incomplete or ambiguous; fail-closed default.
    Uncertain,
}

/// One discovered Git worktree (#196). Read-only display metadata:
/// nothing here is ever submitted back as a deletion path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WorktreeDto {
    /// Repository path (the main worktree when known).
    pub repository_path: String,
    /// Checked-out worktree path.
    pub worktree_path: String,
    /// Short branch name when a branch is attached.
    pub branch: Option<String>,
    /// Evidence-based classification.
    pub classification: WorktreeClassificationDto,
    /// Machine-readable reason codes explaining the classification.
    pub reason_codes: Vec<String>,
    /// Checked-out content size in bytes (decimal string), excluding
    /// every `.git` entry including the shared object store.
    pub size_bytes: U64String,
    /// Stale administrative residue size in bytes (decimal string),
    /// reported separately from checked-out size.
    pub prunable_residue_bytes: U64String,
    /// False when the checked-out size traversal was capped or hit
    /// unreadable entries: `size_bytes` is then a partial lower bound
    /// and the GUI marks the checked-out size partial. This never
    /// speaks for residue completeness.
    pub size_complete: bool,
    /// Residue completeness, separate from `size_complete`: false
    /// when the residue bytes are a partial lower bound or an
    /// unknown-target admin entry could be this prunable entry's
    /// residue (then zero is unmeasured, never complete). The GUI
    /// marks the residue size partial wherever shown.
    pub prunable_residue_complete: bool,
}

/// Result of one read-only worktree discovery pass (#196).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct WorktreeDiscoveryDto {
    /// Discovered worktree records across all configured roots.
    pub worktrees: Vec<WorktreeDto>,
    /// Path-free warning codes for skipped roots (e.g.
    /// `invalid_worktree_root`) and incomplete discovery
    /// (`discovery_truncated`, `discovery_incomplete`): results are
    /// partial whenever either appears.
    pub warnings: Vec<String>,
}

/// Verdict from worktree-root validation (#196, no side effects).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct ValidateWorktreeRootResponse {
    /// Normalized path when available, otherwise the input.
    pub path: String,
    /// Whether the path is allowed as a worktree scan root.
    pub allowed: bool,
    /// Human-safe reason/verdict text.
    pub reason: String,
}

/// One sanitized entry of the local audit review (#201): outcomes and
/// decisions only. Event/outcome/identity fields are allow-list-shaped at
/// the projection boundary — credentials, tokens, paths, and free-form
/// parameters never cross into this DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AuditReviewEntryDto {
    /// Which local store recorded the event (`job` or `pairing`).
    pub source: String,
    /// Event timestamp as unix seconds (decimal string).
    pub ts_unix_secs: U64String,
    /// Fixed audit event name (allow-list shaped; otherwise `unknown_event`).
    pub event: String,
    /// Job handle the event concerns, when applicable.
    pub job_id: Option<String>,
    /// Pairing handle the event concerns, when applicable.
    pub pairing_id: Option<String>,
    /// Report item the event concerns, when applicable.
    pub item_id: Option<String>,
    /// Recorded outcome label (`deleted`, `skipped:<code>`, a decision
    /// label, …) when the event records one.
    pub outcome: Option<String>,
}

/// Result of explicitly clearing local audit history (#201): how many
/// entries each local store dropped. The clear itself is recorded as one
/// fresh marker event per store, so the counts exclude the marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct AuditClearResultDto {
    /// Job-store audit entries removed (decimal string).
    pub cleared_job_events: U64String,
    /// Pairing-store audit entries removed (decimal string).
    pub cleared_pairing_events: U64String,
}

/// Structured contract error variants (no internal paths or stack traces).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, thiserror::Error)]
#[serde(tag = "code", content = "details", rename_all = "camelCase")]
pub enum ContractError {
    /// Session not found or expired/invalidated.
    #[error("session invalid")]
    SessionInvalid {
        /// Human-safe reason.
        reason: String,
    },
    /// One or more item IDs were unknown for the session.
    #[error("unknown item")]
    UnknownItem {
        /// Count of unknown items (decimal string).
        count: U64String,
    },
    /// Preview token invalid, expired, tampered, or already used.
    #[error("preview token invalid")]
    PreviewTokenInvalid {
        /// Human-safe reason.
        reason: String,
    },
    /// Input validation failed.
    #[error("invalid input")]
    InvalidInput {
        /// Human-safe reason.
        reason: String,
    },
    /// Requested resource not found.
    #[error("not found")]
    NotFound {
        /// Human-safe reason.
        reason: String,
    },
    /// Operation failed internally (sanitized).
    #[error("internal error")]
    Internal {
        /// Human-safe reason.
        reason: String,
    },
    /// A Scan was cooperatively cancelled (e.g. via `cancel_scan` or a close request).
    /// The typed `code` is the discriminator; no English reason string is matched (#94).
    #[error("scan cancelled")]
    ScanCancelled {
        /// Session identifier that was cancelled.
        session_id: String,
    },
}
