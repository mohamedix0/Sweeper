//! Safe plan execution (#194): policy-checked, revalidated removal through
//! the existing handle-based remover.
//!
//! The caller (daemon service or GUI command) has already authenticated and
//! authorized the principal; this module owns the execution claim
//! (idempotency + single-writer), trust-policy evaluation, validated-item
//! construction from the scan-time record, and the per-item outcome
//! recording. Removal itself always goes through
//! `sweeper_core::remover`, whose moment-of-deletion revalidation (handle
//! identity, Protected Paths, Link Points, cloud placeholders, Minimum
//! Age, target-root containment) stays authoritative — agent approval is
//! input to policy here, never a bypass of the remover.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use sweeper_core::knowledge::{TargetDefinition, Tier};
use sweeper_core::policy;
use sweeper_core::remover::{
    AllowlistedScanInput, CleanOptions, CleanReport, Tier3ProjectDirectoryInput, ValidatedItem,
};
use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

use super::decisions::{
    agent_approval_sufficient, effective_decision, AbandonExecutionParams, ClaimExecutionParams,
    CompleteExecutionParams, DecisionContext, DecisionContextQuery, EffectiveDecision,
    EnsurePendingParams, ExecutionClaim, ItemExecutionResult, ItemOutcomeStatus,
    TrustApprovalQuery,
};
use super::model::{JobError, StoredReportItem};
use super::store::JobStore;

/// Injected removal seam: production runs the handle-based remover; tests
/// inject a fake returning canned per-item outcomes without touching disk.
pub type CleanRunner =
    Arc<dyn Fn(Vec<ValidatedItem>, CleanOptions) -> Result<CleanReport, String> + Send + Sync>;

/// The production clean runner: the existing `sweeper_core::remover`
/// entry point, unchanged. The journal base dir rides in `CleanOptions`.
pub fn production_clean_runner() -> CleanRunner {
    Arc::new(|items, opts| {
        sweeper_core::remover::execute_clean(items, opts).map_err(|error| error.to_string())
    })
}

/// Production runner with an explicit journal base directory (tests point
/// it at a tempdir so no real log directory is ever written).
pub fn production_clean_runner_with_journal(base_dir: Option<PathBuf>) -> CleanRunner {
    Arc::new(move |items, mut opts| {
        opts.journal_base_dir = base_dir.clone();
        sweeper_core::remover::execute_clean(items, opts).map_err(|error| error.to_string())
    })
}

/// Parameters for one plan execution.
#[derive(Clone)]
pub struct ExecutePlanParams<'a> {
    /// Job (plan) handle.
    pub job_id: &'a str,
    /// Ownership restriction (`None` is the local GUI user, who may execute
    /// any plan but still obeys the owner's trust policy for agent items).
    pub pairing_id: Option<&'a str>,
    /// Plan version the caller observed.
    pub expected_plan_version: u64,
    /// Client idempotency key (required, non-empty).
    pub idempotency_key: &'a str,
    /// Execution time (unix seconds).
    pub now_unix_secs: u64,
    /// Caller's absolute lock deadline, when carried.
    pub lock_deadline: Option<std::time::Instant>,
    /// Profile-effective settings sampled at execution time (Minimum Age
    /// and tier toggles are re-read here, never trusted from scan time).
    pub settings: SweeperSettings,
    /// Removal seam.
    pub runner: &'a CleanRunner,
    /// Journal base directory override (production: `None` = default).
    pub journal_base_dir: Option<PathBuf>,
}

/// Recorded result of one plan execution (or its replay).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanExecution {
    /// Job (plan) executed.
    pub job_id: String,
    /// Plan version the execution claimed.
    pub plan_version: u64,
    /// Idempotency key used.
    pub idempotency_key: String,
    /// Whether this is a recorded replay (no removal re-ran).
    pub replayed: bool,
    /// Per-item outcomes covering every plan item, in plan order.
    pub results: Vec<ItemExecutionResult>,
}

fn skipped(item_id: &str, reason: &str) -> ItemExecutionResult {
    ItemExecutionResult {
        item_id: item_id.to_string(),
        status: ItemOutcomeStatus::Skipped,
        reason: Some(reason.to_string()),
    }
}

/// Execute one approved plan end-to-end: claim (idempotency/stale/single-
/// writer), evaluate decisions + trust policy, build validated items,
/// run the handle-based remover, record per-item results. A stale plan
/// errors before any removal and deletes nothing.
pub fn execute_plan(
    store: &JobStore,
    params: ExecutePlanParams<'_>,
) -> Result<PlanExecution, JobError> {
    let claim = store.claim_execution(ClaimExecutionParams {
        job_id: params.job_id,
        pairing_id: params.pairing_id,
        expected_plan_version: params.expected_plan_version,
        idempotency_key: params.idempotency_key,
        now_unix_secs: params.now_unix_secs,
        lock_deadline: params.lock_deadline,
    })?;
    let owner_pairing = match &claim {
        ExecutionClaim::Replay {
            plan_version,
            results,
        } => {
            return Ok(PlanExecution {
                job_id: params.job_id.to_string(),
                plan_version: *plan_version,
                idempotency_key: params.idempotency_key.trim().to_string(),
                replayed: true,
                results: results.clone(),
            });
        }
        ExecutionClaim::Claimed { pairing_id, .. } => pairing_id.clone(),
    };
    let results = match run_claimed_execution(store, &params) {
        Ok(results) => results,
        Err(error) => {
            // Release the claim so a retry is not blocked forever; the
            // plan version is unchanged and nothing was recorded.
            let _ = store.abandon_execution(AbandonExecutionParams {
                job_id: params.job_id,
                pairing_id: &owner_pairing,
                idempotency_key: params.idempotency_key.trim(),
            });
            return Err(error);
        }
    };
    store.complete_execution(CompleteExecutionParams {
        job_id: params.job_id.to_string(),
        pairing_id: owner_pairing,
        idempotency_key: params.idempotency_key.trim().to_string(),
        results: results.clone(),
        now_unix_secs: params.now_unix_secs,
    })?;
    Ok(PlanExecution {
        job_id: params.job_id.to_string(),
        plan_version: params.expected_plan_version,
        idempotency_key: params.idempotency_key.trim().to_string(),
        replayed: false,
        results,
    })
}

/// The claimed-execution body: evaluate every plan item, run the remover
/// for the executable subset, and assemble per-item results in plan order.
fn run_claimed_execution(
    store: &JobStore,
    params: &ExecutePlanParams<'_>,
) -> Result<Vec<ItemExecutionResult>, JobError> {
    let context = store.decision_context(DecisionContextQuery {
        job_id: params.job_id,
        pairing_id: params.pairing_id,
    })?;
    let targets = embedded_target_map();
    let mut preliminary: HashMap<String, ItemExecutionResult> = HashMap::new();
    let mut pending_ids: Vec<String> = Vec::new();
    let mut candidates: Vec<ValidatedItem> = Vec::new();
    for item in &context.items {
        evaluate_item(
            ItemEvaluation {
                context: &context,
                targets: &targets,
                settings: &params.settings,
                preliminary: &mut preliminary,
                pending_ids: &mut pending_ids,
                candidates: &mut candidates,
            },
            item,
        );
    }
    if !pending_ids.is_empty() {
        store.ensure_pending_notifications(EnsurePendingParams {
            job_id: params.job_id,
            item_ids: &pending_ids,
            now_unix_secs: params.now_unix_secs,
        })?;
    }
    let candidate_outcomes = run_candidates(candidates, params);
    for (item_id, outcome) in candidate_outcomes {
        preliminary.insert(item_id, outcome);
    }
    Ok(context
        .items
        .iter()
        .map(|item| {
            preliminary
                .remove(&item.item_id)
                .unwrap_or_else(|| skipped(&item.item_id, "skipped"))
        })
        .collect())
}

/// Everything one item evaluation needs: the plan context, embedded
/// targets, execution settings, and the accumulating outputs.
struct ItemEvaluation<'a> {
    context: &'a DecisionContext,
    targets: &'a HashMap<String, TargetDefinition>,
    settings: &'a SweeperSettings,
    preliminary: &'a mut HashMap<String, ItemExecutionResult>,
    pending_ids: &'a mut Vec<String>,
    candidates: &'a mut Vec<ValidatedItem>,
}

/// Evaluate one item into a preliminary outcome, a pending marker, or a
/// removal candidate.
fn evaluate_item(evaluation: ItemEvaluation<'_>, item: &StoredReportItem) {
    let records: Vec<_> = evaluation
        .context
        .decisions
        .iter()
        .filter(|record| record.item_id == item.item_id)
        .cloned()
        .collect();
    match effective_decision(&records) {
        EffectiveDecision::None => {
            evaluation
                .preliminary
                .insert(item.item_id.clone(), skipped(&item.item_id, "no_approval"));
        }
        EffectiveDecision::Reject => {
            evaluation
                .preliminary
                .insert(item.item_id.clone(), skipped(&item.item_id, "rejected"));
        }
        EffectiveDecision::Defer => {
            evaluation
                .preliminary
                .insert(item.item_id.clone(), skipped(&item.item_id, "deferred"));
        }
        EffectiveDecision::Approve | EffectiveDecision::ApproveLocal => {
            evaluate_approval(evaluation, item);
        }
    }
}

fn evaluate_approval(evaluation: ItemEvaluation<'_>, item: &StoredReportItem) {
    if item.risk == Risk::Protected {
        evaluation.preliminary.insert(
            item.item_id.clone(),
            skipped(&item.item_id, "protected_path"),
        );
        return;
    }
    let local = evaluation.context.decisions.iter().any(|record| {
        record.item_id == item.item_id
            && record.source == super::decisions::DecisionSource::LocalUser
            && record.decision == super::decisions::DecisionKind::Approve
    });
    let sufficient = local
        || agent_approval_sufficient(TrustApprovalQuery {
            rules: &evaluation.context.trust_rules,
            pairing_id: &evaluation.context.job.pairing_id,
            item,
            job: &evaluation.context.job,
        });
    if !sufficient {
        evaluation.pending_ids.push(item.item_id.clone());
        evaluation.preliminary.insert(
            item.item_id.clone(),
            skipped(&item.item_id, "pending_local_confirmation"),
        );
        return;
    }
    match build_validated_item(item, evaluation.settings, evaluation.targets) {
        Ok(validated) => evaluation.candidates.push(validated),
        Err(reason) => {
            evaluation
                .preliminary
                .insert(item.item_id.clone(), skipped(&item.item_id, reason));
        }
    }
}

/// Run the remover for the executable subset and map its report back to
/// per-item outcomes (fixed reason codes only — remover detail strings
/// never cross this boundary verbatim).
fn run_candidates(
    candidates: Vec<ValidatedItem>,
    params: &ExecutePlanParams<'_>,
) -> Vec<(String, ItemExecutionResult)> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let estimated: u64 = candidates.iter().map(ValidatedItem::size_bytes).sum();
    let opts = CleanOptions {
        preview_estimated_bytes: estimated,
        min_age: std::time::Duration::from_secs(u64::from(params.settings.min_age_hours) * 3600),
        now: std::time::UNIX_EPOCH + std::time::Duration::from_secs(params.now_unix_secs),
        journal_base_dir: params.journal_base_dir.clone(),
    };
    let candidate_ids: Vec<String> = candidates
        .iter()
        .map(|item| item.id().to_string())
        .collect();
    match (params.runner)(candidates, opts) {
        Ok(report) => candidate_ids
            .into_iter()
            .map(|id| {
                let outcome = report
                    .items
                    .iter()
                    .find(|result| result.id == id)
                    .map(map_clean_outcome)
                    .unwrap_or_else(|| ItemExecutionResult {
                        item_id: id.clone(),
                        status: ItemOutcomeStatus::Failed,
                        reason: Some("clean_failed".to_string()),
                    });
                (id, outcome)
            })
            .collect(),
        Err(_) => candidate_ids
            .into_iter()
            .map(|id| {
                (
                    id.clone(),
                    ItemExecutionResult {
                        item_id: id,
                        status: ItemOutcomeStatus::Failed,
                        reason: Some("clean_failed".to_string()),
                    },
                )
            })
            .collect(),
    }
}

fn map_clean_outcome(result: &sweeper_core::remover::ItemCleanResult) -> ItemExecutionResult {
    if result.status == "deleted" {
        return ItemExecutionResult {
            item_id: result.id.clone(),
            status: ItemOutcomeStatus::Deleted,
            reason: None,
        };
    }
    if result.status == "Skipped" || result.status == "aborted" {
        return ItemExecutionResult {
            item_id: result.id.clone(),
            status: ItemOutcomeStatus::Skipped,
            reason: Some(map_clean_reason(&result.reason).to_string()),
        };
    }
    ItemExecutionResult {
        item_id: result.id.clone(),
        status: ItemOutcomeStatus::Failed,
        reason: Some("clean_failed".to_string()),
    }
}

/// Keyword-to-code rules for remover reason strings, in priority
/// order: the first rule with any matching keyword wins.
const CLEAN_REASON_RULES: &[(&[&str], &str)] = &[
    (&["protected"], "protected_path"),
    (&["file changed since preview"], "identity_changed"),
    (
        &["minimum age", "newer than", "future mtime", "too recent"],
        "minimum_age",
    ),
    (&["cloud"], "cloud_placeholder"),
    (&["link point"], "link_point"),
    (&["reparse"], "reparse_skipped"),
    (&["escape", "final path"], "escape_detected"),
    (&["target root"], "target_root"),
];

fn contains_any_keyword(lower: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|keyword| lower.contains(keyword))
}

/// Map a remover reason string to a fixed reason code (no paths, OS detail,
/// or verbatim internal text ever leaves the execution boundary).
fn map_clean_reason(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    for &(keywords, code) in CLEAN_REASON_RULES {
        if contains_any_keyword(&lower, keywords) {
            return code;
        }
    }
    "skipped"
}

fn embedded_target_map() -> HashMap<String, TargetDefinition> {
    sweeper_core::knowledge::embedded_targets()
        .into_iter()
        .map(|target| (target.id.clone(), target))
        .collect()
}

fn tier_enabled(settings: &SweeperSettings, tier: Tier) -> bool {
    match tier {
        Tier::Tier1 => settings.enable_tier1,
        Tier::Tier2 => settings.enable_tier2,
        Tier::Tier3 => settings.enable_tier3,
    }
}

/// Revalidate classification against current knowledge: an embedded target
/// must still exist with the same risk and an enabled tier; a custom-path
/// category must still validate as a Custom Path root. Anything else is
/// skipped fail-closed before any removal is attempted.
fn check_classification(
    item: &StoredReportItem,
    settings: &SweeperSettings,
    targets: &HashMap<String, TargetDefinition>,
) -> Result<(), &'static str> {
    if let Some(definition) = targets.get(&item.category) {
        return check_embedded_classification(definition, item, settings);
    }
    if item.category.starts_with("custom-path-") {
        return check_custom_path_classification(item);
    }
    Err("unknown_category")
}

/// An embedded target must still exist with the same risk and an
/// enabled tier.
fn check_embedded_classification(
    definition: &TargetDefinition,
    item: &StoredReportItem,
    settings: &SweeperSettings,
) -> Result<(), &'static str> {
    if definition.risk != item.risk {
        return Err("classification_changed");
    }
    if !tier_enabled(settings, definition.tier) {
        return Err("target_disabled");
    }
    Ok(())
}

/// A custom-path category must still validate as a Caution Custom Path
/// root.
fn check_custom_path_classification(item: &StoredReportItem) -> Result<(), &'static str> {
    if item.risk != Risk::Caution {
        return Err("classification_changed");
    }
    if !policy::validate_custom_path(&item.target_root).allowed {
        return Err("custom_path_invalid");
    }
    Ok(())
}

fn same_path(a: &str, b: &str) -> bool {
    match (
        sweeper_core::paths::CanonicalPath::parse_lexical(a),
        sweeper_core::paths::CanonicalPath::parse_lexical(b),
    ) {
        (Ok(left), Ok(right)) => left.is_same_path(&right),
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Build the remover's validated item for one executable plan item, or a
/// fixed skip reason. Mirrors the GUI preview pipeline: existence is
/// checked symlink-aware, whole-cache/tier3/custom root items use their
/// root constructors, everything else must sit inside its target root,
/// and the scan-time filesystem identity is bound for moment-of-deletion
/// revalidation (a missing identity fails closed).
fn build_validated_item(
    item: &StoredReportItem,
    settings: &SweeperSettings,
    targets: &HashMap<String, TargetDefinition>,
) -> Result<ValidatedItem, &'static str> {
    if item.target_root.is_empty() {
        return Err("target_root_unavailable");
    }
    check_classification(item, settings, targets)?;
    match std::fs::symlink_metadata(&item.local_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err("not_found"),
        Err(_) => return Err("inaccessible"),
    }
    let Some(identity) = item.file_identity else {
        return Err("identity_unavailable");
    };
    let validated = if same_path(&item.target_root, &item.local_path) {
        build_root_item(item)?
    } else {
        ValidatedItem::from_allowlisted_scan(AllowlistedScanInput {
            id: item.item_id.clone(),
            target_id: item.category.clone(),
            target_root: item.target_root.clone(),
            path: item.local_path.clone(),
            size_bytes: item.size_bytes,
            mtime_unix_secs: item.mtime_unix_secs,
        })
        .map_err(|_| "validation_failed")?
    };
    Ok(validated.with_identity_binding(Some(identity.into())))
}

fn build_root_item(item: &StoredReportItem) -> Result<ValidatedItem, &'static str> {
    if sweeper_core::scanner::is_whole_cache_target_id(&item.category) {
        return ValidatedItem::from_whole_cache_root(
            item.item_id.clone(),
            item.category.clone(),
            item.local_path.clone(),
            item.size_bytes,
        )
        .map_err(|_| "validation_failed");
    }
    if matches!(
        item.category.as_str(),
        "stale-rust-target" | "stale-node-modules"
    ) {
        return ValidatedItem::from_tier3_project_directory(Tier3ProjectDirectoryInput {
            id: item.item_id.clone(),
            logical_target_id: item.category.clone(),
            path: item.local_path.clone(),
            size_bytes: item.size_bytes,
            mtime_unix_secs: item.mtime_unix_secs,
        })
        .map_err(|_| "validation_failed");
    }
    if item.category.starts_with("custom-path-") {
        return ValidatedItem::from_custom_path_root(
            item.item_id.clone(),
            item.local_path.clone(),
            item.size_bytes,
        )
        .map_err(|_| "validation_failed");
    }
    Err("not_within_target_root")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::super::decisions::{DecisionKind, ItemDecisionInput, TrustRule};
    use super::super::model::{StoredFileIdentity, StoredReportItem};
    use super::super::profile::profile_by_name;
    use super::super::store::JobStore;
    use super::{production_clean_runner_with_journal, CleanRunner, ExecutePlanParams};
    use crate::jobs::{
        config_fingerprint, CreateJobParams, FinishJobParams, JobOutcome, JobProgress,
    };
    use sweeper_core::remover::{CleanReport, ValidatedItem};
    use sweeper_core::settings::SweeperSettings;
    use sweeper_core::Risk;

    fn stored_identity(path: &std::path::Path) -> Option<StoredFileIdentity> {
        sweeper_core::remover::capture_file_identity(path).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        })
    }

    struct ItemOnDiskSpec<'a> {
        id: &'a str,
        category: &'a str,
        risk: Risk,
        path: &'a std::path::Path,
        root: &'a std::path::Path,
    }

    fn item_on_disk(spec: ItemOnDiskSpec<'_>) -> StoredReportItem {
        StoredReportItem {
            item_id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: "Label".to_string(),
            risk: spec.risk,
            size_bytes: 10,
            reason_codes: vec!["eligible".to_string()],
            eligible: true,
            local_path: spec.path.to_string_lossy().into_owned(),
            target_root: spec.root.to_string_lossy().into_owned(),
            mtime_unix_secs: None,
            file_identity: stored_identity(spec.path),
        }
    }

    fn completed_job(store: &JobStore, pairing_id: &str, items: Vec<StoredReportItem>) -> String {
        let (job, deduped) = store
            .create_or_existing(CreateJobParams {
                pairing_id: pairing_id.to_string(),
                principal_name: "Host".to_string(),
                profile: profile_by_name("full").expect("full profile"),
                fingerprint: config_fingerprint("full", &SweeperSettings::default()),
                now_unix_secs: 1000,
            })
            .expect("create job");
        assert!(!deduped);
        store.mark_running(&job.job_id, 1000).expect("mark running");
        store
            .finish(FinishJobParams {
                job_id: &job.job_id,
                outcome: JobOutcome::Completed {
                    categories: Vec::new(),
                    items,
                },
                progress: JobProgress::default(),
                now_unix_secs: 1001,
            })
            .expect("finish job");
        job.job_id
    }

    fn rule(category: &str, risk: &str) -> TrustRule {
        TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: category.to_string(),
            risk: risk.to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }
    }

    fn decide(store: &JobStore, job_id: &str, decisions: Vec<(&str, DecisionKind)>) {
        let version = store.plan_version(job_id).expect("version");
        store
            .submit_decisions(crate::jobs::SubmitDecisionsParams {
                job_id,
                pairing_id: "pairing-1",
                principal_name: "Host",
                expected_plan_version: version,
                idempotency_key: "decide-1",
                decisions: decisions
                    .into_iter()
                    .map(|(item_id, decision)| ItemDecisionInput {
                        item_id: item_id.to_string(),
                        decision,
                    })
                    .collect(),
                now_unix_secs: 2000,
                lock_deadline: None,
            })
            .expect("submit decisions");
    }

    fn fake_runner(calls: Arc<AtomicUsize>) -> CleanRunner {
        Arc::new(move |items: Vec<ValidatedItem>, _opts| {
            calls.fetch_add(items.len(), Ordering::SeqCst);
            Ok(CleanReport {
                items: items
                    .into_iter()
                    .map(|item| sweeper_core::remover::ItemCleanResult {
                        id: item.id().to_string(),
                        path: item.path().to_string(),
                        status: "deleted".to_string(),
                        reason: String::new(),
                        bytes_deleted: item.size_bytes(),
                    })
                    .collect(),
                bytes_freed: 0,
                skipped_count: 0,
                aborted: false,
                abort_reason: None,
                journal_errors: Vec::new(),
            })
        })
    }

    struct ExecuteSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        key: &'a str,
        runner: &'a CleanRunner,
        min_age_hours: u32,
    }

    struct ExecuteAtSpec<'a> {
        store: &'a JobStore,
        job_id: &'a str,
        version: u64,
        key: &'a str,
        runner: &'a CleanRunner,
        min_age_hours: u32,
        now_unix_secs: u64,
    }

    fn execute(
        spec: ExecuteSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        execute_at(ExecuteAtSpec {
            store: spec.store,
            job_id: spec.job_id,
            version: spec.version,
            key: spec.key,
            runner: spec.runner,
            min_age_hours: spec.min_age_hours,
            now_unix_secs: 1_800_000_000,
        })
    }

    fn execute_at(
        spec: ExecuteAtSpec<'_>,
    ) -> Result<crate::jobs::PlanExecution, crate::jobs::DecisionError> {
        super::execute_plan(
            spec.store,
            ExecutePlanParams {
                job_id: spec.job_id,
                pairing_id: Some("pairing-1"),
                expected_plan_version: spec.version,
                idempotency_key: spec.key,
                now_unix_secs: spec.now_unix_secs,
                lock_deadline: None,
                settings: SweeperSettings {
                    min_age_hours: spec.min_age_hours,
                    ..Default::default()
                },
                runner: spec.runner,
                journal_base_dir: None,
            },
        )
    }

    fn outcome<'a>(
        result: &'a crate::jobs::PlanExecution,
        item_id: &str,
    ) -> &'a crate::jobs::ItemExecutionResult {
        result
            .results
            .iter()
            .find(|r| r.item_id == item_id)
            .expect("outcome present")
    }

    struct SandboxFixture {
        _dir: tempfile::TempDir,
        root: std::path::PathBuf,
        file: std::path::PathBuf,
        canary: std::path::PathBuf,
    }

    fn sandbox_fixture() -> SandboxFixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("cache-root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&outside).expect("outside");
        let file = root.join("junk.tmp");
        std::fs::write(&file, b"junk-bytes").expect("write junk");
        let canary = outside.join("canary.txt");
        std::fs::write(&canary, b"must-survive").expect("write canary");
        SandboxFixture {
            _dir: dir,
            root,
            file,
            canary,
        }
    }

    #[test]
    fn execution_deletes_only_approved_sufficient_items() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let on_disk = |id: &str, category: &str, risk: Risk| {
            item_on_disk(ItemOnDiskSpec {
                id,
                category,
                risk,
                path: &fixture.file,
                root: &fixture.root,
            })
        };
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![
                on_disk("item-safe", "user-temp", Risk::Safe),
                on_disk("item-caution", "gradle-caches", Risk::Caution),
                on_disk("item-rejected", "user-temp", Risk::Safe),
            ],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(
            &store,
            &job_id,
            vec![
                ("item-safe", DecisionKind::Approve),
                ("item-caution", DecisionKind::Approve),
                ("item-rejected", DecisionKind::Reject),
            ],
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "only the sufficient item runs"
        );
        assert_eq!(outcome(&result, "item-safe").status.label(), "deleted");
        let caution = outcome(&result, "item-caution");
        assert_eq!(caution.status.label(), "skipped");
        assert_eq!(
            caution.reason.as_deref(),
            Some("pending_local_confirmation")
        );
        let rejected = outcome(&result, "item-rejected");
        assert_eq!(rejected.status.label(), "skipped");
        assert_eq!(rejected.reason.as_deref(), Some("rejected"));
        assert_eq!(
            store.list_pending_notifications().expect("pending").len(),
            1
        );
    }

    #[test]
    fn execution_replay_returns_recorded_results_without_rerunning() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");

        let first = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert!(!first.replayed);
        let replay = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("replay");
        assert!(replay.replayed);
        assert_eq!(replay.results, first.results);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "replay must not re-run removal"
        );
    }

    #[test]
    fn stale_plan_execution_deletes_nothing() {
        let fixture = sandbox_fixture();
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));

        let err = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version: 1,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .unwrap_err();
        assert_eq!(
            err,
            crate::jobs::DecisionError::StalePlan { current_version: 2 }
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(fixture.file.exists(), "stale plan must delete nothing");
    }

    #[test]
    fn missing_identity_skips_without_running_removal() {
        let fixture = sandbox_fixture();
        let mut stored = item_on_disk(ItemOnDiskSpec {
            id: "item-1",
            category: "user-temp",
            risk: Risk::Safe,
            path: &fixture.file,
            root: &fixture.root,
        });
        stored.file_identity = None;
        let store = JobStore::new_in_memory();
        let job_id = completed_job(&store, "pairing-1", vec![stored]);
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let calls = Arc::new(AtomicUsize::new(0));
        let runner = fake_runner(Arc::clone(&calls));
        let version = store.plan_version(&job_id).expect("version");

        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("identity_unavailable")
        );
        assert!(fixture.file.exists());
    }

    #[test]
    fn production_execution_deletes_sandbox_file_and_canary_survives() {
        let fixture = sandbox_fixture();
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let runner = production_clean_runner_with_journal(Some(journal_dir));
        let version = store.plan_version(&job_id).expect("version");

        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(outcome(&result, "item-1").status.label(), "deleted");
        assert!(!fixture.file.exists(), "approved sandbox file removed");
        assert!(fixture.canary.exists(), "canary outside scope survives");
        assert!(fixture.root.exists(), "target root kept (contents-only)");
    }

    #[test]
    fn production_execution_skips_replaced_file_by_identity() {
        let fixture = sandbox_fixture();
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        // Replace the file at the same path (different filesystem object).
        let moved = fixture.root.join("moved-away.tmp");
        std::fs::rename(&fixture.file, &moved).expect("move original away");
        std::fs::write(&fixture.file, b"replacement").expect("write replacement");

        let runner = production_clean_runner_with_journal(Some(journal_dir));
        let version = store.plan_version(&job_id).expect("version");
        let result = execute(ExecuteSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 0,
        })
        .expect("execute");
        assert_eq!(outcome(&result, "item-1").status.label(), "skipped");
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("identity_changed")
        );
        assert!(fixture.file.exists(), "replacement file must survive");
    }

    #[test]
    fn production_execution_skips_too_recent_by_minimum_age() {
        let fixture = sandbox_fixture();
        let journal_dir = fixture.root.parent().expect("parent").join("journal");
        let store = JobStore::new_in_memory();
        let job_id = completed_job(
            &store,
            "pairing-1",
            vec![item_on_disk(ItemOnDiskSpec {
                id: "item-1",
                category: "user-temp",
                risk: Risk::Safe,
                path: &fixture.file,
                root: &fixture.root,
            })],
        );
        let _ = store.replace_trust_rules(vec![rule("user-temp", "Safe")], 1500);
        decide(&store, &job_id, vec![("item-1", DecisionKind::Approve)]);
        let runner = production_clean_runner_with_journal(Some(journal_dir));
        let version = store.plan_version(&job_id).expect("version");
        // Execute "now" at the file's own wall-clock moment: a just-written
        // file is far inside a 24h Minimum Age, so moment-of-deletion
        // revalidation must skip it.
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_secs();
        let result = execute_at(ExecuteAtSpec {
            store: &store,
            job_id: &job_id,
            version,
            key: "exec-1",
            runner: &runner,
            min_age_hours: 24,
            now_unix_secs: now_secs,
        })
        .expect("execute");
        assert_eq!(outcome(&result, "item-1").status.label(), "skipped");
        assert_eq!(
            outcome(&result, "item-1").reason.as_deref(),
            Some("minimum_age")
        );
        assert!(fixture.file.exists(), "too-recent file must survive");
    }
}
