//! Worktrees Only profile end-to-end (#197): a paired host starts the
//! profile, approves the Safe Merged item under a trust rule, and
//! Sweeper removes the checked-out tree plus its scoped Git
//! registration while preserving the branch. Changed state (dirty,
//! locked) between scan and execution skips without removing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sweeper_core::settings::SweeperSettings;
use sweeper_core::Risk;

use crate::clock::FixedClock;
use crate::daemon::service::{
    DaemonService, ExecutePlanRequest, JobComponents, ScanReportPageRequest, SubmitDecisionsRequest,
};
use crate::daemon::settings_provider::clean_sanitized;
use crate::jobs::{
    build_worktree_candidate, production_clean_runner_with_journal, run_worktree_candidates,
    ExecutePlanParams, ItemDecisionInput, ItemOutcomeStatus, JobStatus, JobStore,
    ResolvePendingParams, StoredFileIdentity, StoredReportItem, TrustRule, GIT_WORKTREE_CATEGORY,
    GIT_WORKTREE_SENSITIVE_CATEGORY,
};
use crate::pairing::{AuthenticatedPrincipal, PairingStore};
use crate::test_support::{canonical_stripped, sanitized_git_command};

fn fixture_git(dir: &Path, args: &[&str]) {
    let mut cmd = sanitized_git_command(dir);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.args(["-c", "core.autocrlf=false"]).args(args);
    let out = cmd.output().expect("spawn git in fixture setup");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Current HEAD oid of a fixture worktree (sanitized setup git).
fn fixture_head_oid(dir: &Path) -> String {
    let out = sanitized_git_command(dir)
        .args(["-c", "core.autocrlf=false", "rev-parse", "HEAD"])
        .output()
        .expect("spawn rev-parse in fixture setup");
    assert!(
        out.status.success(),
        "rev-parse failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn fixture_git_identity(dir: &Path, args: &[&str]) {
    let mut full: Vec<&str> = vec![
        "-c",
        "user.email=tests@example.invalid",
        "-c",
        "user.name=Sweeper Tests",
        "-c",
        "commit.gpgsign=false",
    ];
    full.extend_from_slice(args);
    fixture_git(dir, &full);
}

/// Merge state of a fixture's `feat` linked worktree.
#[derive(Clone, Copy)]
enum FixtureMode {
    /// Directly merged into main (Safe Merged evidence; no upstream
    /// is configured, so sensitive `upstream_unverified`, #214).
    SafeMerged,
    /// Cherry-picked onto main: patch-equivalent, Likely Merged.
    LikelyMerged,
    /// Unique commit never merged: Uncertain (`unmerged_commits`).
    Unmerged,
}

/// Repo with a clean `feat` linked worktree in `mode`'s state.
/// Returns (fixture root, repo, linked).
fn repo_fixture(tmp: &Path, mode: FixtureMode) -> (PathBuf, PathBuf, PathBuf) {
    let root = canonical_stripped(tmp).join("roots");
    std::fs::create_dir_all(&root).expect("roots");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    fixture_git(&repo, &["init", "-q", "-b", "main", "."]);
    std::fs::write(repo.join("tracked.txt"), "base\n").expect("tracked");
    fixture_git(&repo, &["add", "."]);
    fixture_git_identity(&repo, &["commit", "-q", "-m", "base"]);
    let linked = root.join("linked-feat");
    fixture_git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            linked.to_str().expect("utf8 linked path"),
        ],
    );
    std::fs::write(linked.join("feat.txt"), "feat\n").expect("feat file");
    fixture_git(&linked, &["add", "."]);
    fixture_git_identity(&linked, &["commit", "-q", "-m", "feat work"]);
    match mode {
        FixtureMode::SafeMerged => fixture_git_identity(
            &repo,
            &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
        ),
        FixtureMode::LikelyMerged => {
            fixture_git_identity(&repo, &["cherry-pick", "feat"]);
            fixture_git_identity(
                &repo,
                &["commit", "-q", "--amend", "-m", "feat work (picked)"],
            );
        }
        FixtureMode::Unmerged => {}
    }
    (root, repo, linked)
}

fn worktree_principal() -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        principal_name: "Host".to_string(),
        pairing_id: "pairing-1".to_string(),
        scopes: vec![
            "scan:worktrees".to_string(),
            "decisions".to_string(),
            "execute".to_string(),
        ],
        granted_roots: Vec::new(),
        granted_projects: Vec::new(),
        grants_revision: 0,
    }
}

/// Service with an injected clock instant (#215 activity tests pin
/// "now" so no assertion depends on the wall clock).
fn worktree_service_at(
    jobs: Arc<JobStore>,
    roots: Vec<String>,
    journal_dir: PathBuf,
    now_unix_secs: u64,
) -> DaemonService<FixedClock> {
    let provider_roots = roots.clone();
    DaemonService::with_job_components(
        Arc::new(PairingStore::new_in_memory()),
        FixedClock::new(now_unix_secs),
        JobComponents {
            jobs,
            runner: crate::daemon::production_scan_runner(),
            settings_provider: Arc::new(move || {
                clean_sanitized(SweeperSettings {
                    git_worktree_roots: provider_roots.clone(),
                    ..Default::default()
                })
            }),
            spawner: crate::daemon::production_thread_spawner(),
            system_anchor_provider: Arc::new(|| None),
        },
    )
    .with_clean_runner(production_clean_runner_with_journal(Some(journal_dir)))
}

fn wait_completed(jobs: &JobStore, job_id: &str) -> crate::jobs::StoredJob {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let job = jobs.get(job_id, Some("pairing-1")).expect("job read");
        if job.status == JobStatus::Completed {
            return job;
        }
        assert!(Instant::now() < deadline, "worktree scan never completed");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Install one agent-sufficient trust rule for `category`/`risk`.
fn allow_trust(jobs: &JobStore, category: &str, risk: &str) {
    jobs.replace_trust_rules(
        vec![TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: category.to_string(),
            risk: risk.to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }],
        2000,
    )
    .expect("trust rules");
}

fn allow_worktree_trust(jobs: &JobStore) {
    allow_trust(jobs, GIT_WORKTREE_CATEGORY, "Safe");
}

fn allow_sensitive_trust(jobs: &JobStore) {
    allow_trust(jobs, GIT_WORKTREE_SENSITIVE_CATEGORY, "Caution");
}

/// Start the profile scan and return (service, job id, sole item id,
/// next plan version) after polling to completion. The caller
/// asserts on the item's category/risk for its scenario.
fn scanned_single_item_plan(
    jobs: Arc<JobStore>,
    root: &Path,
    journal_dir: PathBuf,
) -> (DaemonService<FixedClock>, String, String, u64) {
    scanned_single_item_plan_at(jobs, root, journal_dir, 2000)
}

/// [`scanned_single_item_plan`] under an injected clock instant.
fn scanned_single_item_plan_at(
    jobs: Arc<JobStore>,
    root: &Path,
    journal_dir: PathBuf,
    now_unix_secs: u64,
) -> (DaemonService<FixedClock>, String, String, u64) {
    let service = worktree_service_at(
        Arc::clone(&jobs),
        vec![root.to_string_lossy().into_owned()],
        journal_dir,
        now_unix_secs,
    );
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    let started = service
        .start_profile_scan(&principal, "worktrees-only", deadline)
        .expect("start worktrees-only scan");
    let job_id = started.job.job_id.clone();
    let _finished = wait_completed(&jobs, &job_id);
    let page = service
        .scan_report_page(ScanReportPageRequest {
            principal: &principal,
            job_id: &job_id,
            limit: 50,
            offset: 0,
            lock_deadline: deadline,
        })
        .expect("report page");
    let items = page["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1, "one projected item expected: {page}");
    let item_id = items[0]["item_id"].as_str().expect("item id").to_string();
    let version = page["plan_version"].as_u64().expect("plan version");
    (service, job_id, item_id, version)
}

/// Approve the sole item and execute; returns the execution JSON.
fn approve_and_execute(
    service: &DaemonService<FixedClock>,
    job_id: &str,
    item_id: &str,
    version: u64,
) -> serde_json::Value {
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    // Every projected worktree item is sensitive since #214 (the
    // automatic category is suspended), so agent approval needs the
    // explicit sensitive-category allowance to suffice.
    allow_sensitive_trust(service.job_store());
    let decided = service
        .submit_decisions(
            &principal,
            SubmitDecisionsRequest {
                job_id,
                expected_plan_version: version,
                idempotency_key: "wt-decide-1",
                decisions: vec![ItemDecisionInput {
                    item_id: item_id.to_string(),
                    decision: crate::jobs::DecisionKind::Approve,
                }],
                lock_deadline: deadline,
            },
        )
        .expect("submit approval");
    let decided_version = decided["plan_version"].as_u64().expect("decided version");
    service
        .execute_plan(
            &principal,
            ExecutePlanRequest {
                job_id,
                expected_plan_version: decided_version,
                idempotency_key: "wt-exec-1",
                lock_deadline: deadline,
            },
        )
        .expect("execute plan")
}

fn result_status(execution: &serde_json::Value) -> (&str, Option<&str>) {
    let first = &execution["results"][0];
    (
        first["status"].as_str().expect("status"),
        first["reason"].as_str(),
    )
}

/// Bounded assertion helper: sole execution outcome matches.
fn assert_executed(execution: &serde_json::Value, status: &str, reason: Option<&str>) {
    let (actual_status, actual_reason) = result_status(execution);
    assert_eq!(actual_status, status, "outcome: {execution}");
    assert_eq!(actual_reason, reason, "outcome: {execution}");
}

/// Bounded assertion helper: tracked file still present in the tree.
fn assert_tree_file_exists(linked: &Path, file_name: &str) {
    assert!(
        linked.join(file_name).exists(),
        "tree file {file_name} must remain"
    );
}

/// Bounded assertion helper: checked-out tree removed.
fn assert_tree_removed(linked: &Path) {
    assert!(!linked.exists(), "checked-out tree removed");
}

/// Bounded assertion helper: reason codes carry `code`.
fn assert_code_present(codes: &[String], code: &str) {
    assert!(
        codes.iter().any(|candidate| candidate == code),
        "expected code {code}: {codes:?}"
    );
}

/// Bounded assertion helper: no scoped admin registration remains.
fn assert_registration_gone(repo: &Path) {
    let registrations = repo.join(".git").join("worktrees");
    let remaining = std::fs::read_dir(&registrations)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(remaining, 0, "scoped admin registration removed");
}

/// Bounded assertion helper: a scoped admin registration remains.
fn assert_registration_present(repo: &Path) {
    let registrations = repo.join(".git").join("worktrees");
    let remaining = std::fs::read_dir(&registrations)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert!(remaining > 0, "scoped admin registration must remain");
}

/// Advance the linked `feat` HEAD by one commit and merge it into
/// main, preserving the upstream-unverified sensitive key while
/// the HEAD oid moves past the scan-time binding (#216).
fn advance_feat_head(repo: &Path, linked: &Path) {
    std::fs::write(linked.join("extra.txt"), "extra\n").expect("extra file");
    fixture_git(linked, &["add", "."]);
    fixture_git_identity(linked, &["commit", "-q", "-m", "extra work"]);
    fixture_git_identity(
        repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge extra"],
    );
}

/// Bounded assertion helper: no pending notification awaits.
fn assert_no_pending(jobs: &JobStore) {
    assert!(
        jobs.list_pending_notifications()
            .expect("pending list")
            .is_empty(),
        "no confirmation was needed"
    );
}

#[test]
fn approved_safe_merged_worktree_cleans_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::SafeMerged);
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    // #214 interim posture: the attached Safe Merged item (no
    // upstream in this fixture) is SENSITIVE, never automatic; the
    // sensitive trust allowance in approve_and_execute suffices.
    let (item, codes) = sole_report_item(&service, &job_id);
    assert_eq!(item["category"], GIT_WORKTREE_SENSITIVE_CATEGORY);
    assert_code_present(&codes, "upstream_unverified");
    assert_code_present(&codes, "sensitive_confirmation");
    let execution = approve_and_execute(&service, &job_id, &item_id, version);
    assert_executed(&execution, "deleted", None);
    assert_tree_removed(&linked);
    assert_registration_gone(&repo);
    assert!(repo.join("tracked.txt").exists(), "main worktree untouched");
    // Sanitized helper (asserts success internally): a bare Command
    // would inherit GIT_DIR-style overrides and could verify the
    // branch in some other repository than the fixture.
    fixture_git(&repo, &["rev-parse", "--verify", "refs/heads/feat"]);
}

/// Post-scan mutation applied between scan and execution to prove
/// drift is revalidated as a skip.
#[derive(Clone, Copy)]
enum PostScanMutation {
    Dirty,
    Locked,
}

fn post_scan_mutation_skips_without_removing(mutation: PostScanMutation) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::SafeMerged);
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let (item, _codes) = sole_report_item(&service, &job_id);
    assert_eq!(item["category"], GIT_WORKTREE_SENSITIVE_CATEGORY);
    let expected_reason = match mutation {
        PostScanMutation::Dirty => {
            std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty the worktree");
            "worktree_dirty"
        }
        PostScanMutation::Locked => {
            fixture_git(
                &repo,
                &[
                    "worktree",
                    "lock",
                    linked.to_str().expect("utf8 linked path"),
                ],
            );
            "worktree_locked"
        }
    };
    let execution = approve_and_execute(&service, &job_id, &item_id, version);
    assert_executed(&execution, "skipped", Some(expected_reason));
    assert_tree_file_exists(&linked, "feat.txt");
}

#[test]
fn dirty_after_scan_skips_without_removing() {
    post_scan_mutation_skips_without_removing(PostScanMutation::Dirty);
}

#[test]
fn locked_after_scan_skips_without_removing() {
    post_scan_mutation_skips_without_removing(PostScanMutation::Locked);
}

/// A candidate built while clean must still skip if the tree goes
/// dirty before its deletion boundary (ordinary candidates or
/// earlier items may run between candidate build and removal).
#[test]
fn dirty_after_candidate_build_skips_at_deletion_boundary() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::SafeMerged);
    let identity =
        sweeper_core::remover::capture_file_identity(&linked).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        });
    // Sensitive item exactly as #214 projection stores it for this
    // no-upstream fixture (legacy automatic shape fails closed).
    let item = StoredReportItem {
        item_id: "wt-boundary".to_string(),
        category: GIT_WORKTREE_SENSITIVE_CATEGORY.to_string(),
        label: "feat".to_string(),
        risk: Risk::Caution,
        size_bytes: 10,
        reason_codes: vec![
            "branch_merged_into_default".to_string(),
            "safe_merged".to_string(),
            "sensitive_confirmation".to_string(),
            "upstream_unverified".to_string(),
        ],
        eligible: true,
        local_path: linked.to_string_lossy().into_owned(),
        target_root: linked.to_string_lossy().into_owned(),
        mtime_unix_secs: None,
        file_identity: identity,
        worktree_repository_path: Some(repo.to_string_lossy().into_owned()),
        worktree_branch: Some("feat".to_string()),
        worktree_head_oid: Some(fixture_head_oid(&linked)),
    };
    let (candidate, admin) =
        build_worktree_candidate(&item, &SweeperSettings::default(), 2000).expect("clean at build");
    std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty after build");
    let runner = production_clean_runner_with_journal(Some(tmp.path().join("journal")));
    let params = ExecutePlanParams {
        job_id: "job-boundary",
        pairing_id: Some("pairing-1"),
        expected_plan_version: 1,
        idempotency_key: "wt-boundary-1",
        now_unix_secs: 2000,
        lock_deadline: None,
        settings: SweeperSettings::default(),
        settings_read_failed: false,
        runner: &runner,
        journal_base_dir: Some(tmp.path().join("journal")),
        before_run_hook: None,
    };
    let mut admins = std::collections::HashMap::new();
    admins.insert(item.item_id.clone(), admin);
    let outcomes =
        run_worktree_candidates(vec![candidate], &admins, &params).expect("boundary run");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].1.status, ItemOutcomeStatus::Skipped);
    assert_eq!(outcomes[0].1.reason.as_deref(), Some("worktree_dirty"));
    assert_tree_file_exists(&linked, "feat.txt");
}

/// #216 candidate-build pass: HEAD advances between scan and
/// execution (key preserved by merging the new tip) — the locally
/// approved sensitive item skips `head_changed`, the pending
/// snapshot shows the bound scan-time oid, and nothing is removed.
#[test]
fn head_advance_after_scan_skips_head_changed_without_removing() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::SafeMerged);
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let scan_oid = fixture_head_oid(&linked);
    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: "head-drift-decide-1",
    });
    let pending = jobs.list_pending_notifications().expect("pending list");
    assert_eq!(pending.len(), 1, "exactly one pending notification");
    assert_eq!(
        pending[0].worktree_head_oid.as_deref(),
        Some(scan_oid.as_str()),
        "pending snapshot must carry the bound scan-time HEAD oid"
    );
    advance_feat_head(&repo, &linked);
    approve_pending_locally(&jobs);
    let execution = execute_once(&service, &jobs, &job_id, "head-drift-exec-1");
    assert_executed(&execution, "skipped", Some("head_changed"));
    assert_tree_file_exists(&linked, "feat.txt");
    assert_registration_present(&repo);
    fixture_git(&repo, &["rev-parse", "--verify", "refs/heads/feat"]);
}

/// #216 deletion-boundary pass: a candidate built against the
/// bound HEAD must still skip `head_changed` (zero tree and admin
/// deletions) when HEAD advances before its deletion boundary.
#[test]
fn head_advance_after_candidate_build_skips_at_deletion_boundary() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::SafeMerged);
    let identity =
        sweeper_core::remover::capture_file_identity(&linked).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        });
    let item = StoredReportItem {
        item_id: "wt-head-boundary".to_string(),
        category: GIT_WORKTREE_SENSITIVE_CATEGORY.to_string(),
        label: "feat".to_string(),
        risk: Risk::Caution,
        size_bytes: 10,
        reason_codes: vec![
            "branch_merged_into_default".to_string(),
            "safe_merged".to_string(),
            "sensitive_confirmation".to_string(),
            "upstream_unverified".to_string(),
        ],
        eligible: true,
        local_path: linked.to_string_lossy().into_owned(),
        target_root: linked.to_string_lossy().into_owned(),
        mtime_unix_secs: None,
        file_identity: identity,
        worktree_repository_path: Some(repo.to_string_lossy().into_owned()),
        worktree_branch: Some("feat".to_string()),
        worktree_head_oid: Some(fixture_head_oid(&linked)),
    };
    let (candidate, admin) =
        build_worktree_candidate(&item, &SweeperSettings::default(), 2000).expect("bound at build");
    advance_feat_head(&repo, &linked);
    let runner = production_clean_runner_with_journal(Some(tmp.path().join("journal")));
    let params = ExecutePlanParams {
        job_id: "job-head-boundary",
        pairing_id: Some("pairing-1"),
        expected_plan_version: 1,
        idempotency_key: "wt-head-boundary-1",
        now_unix_secs: 2000,
        lock_deadline: None,
        settings: SweeperSettings::default(),
        settings_read_failed: false,
        runner: &runner,
        journal_base_dir: Some(tmp.path().join("journal")),
        before_run_hook: None,
    };
    let mut admins = std::collections::HashMap::new();
    admins.insert(item.item_id.clone(), admin);
    let outcomes =
        run_worktree_candidates(vec![candidate], &admins, &params).expect("boundary run");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].1.status, ItemOutcomeStatus::Skipped);
    assert_eq!(outcomes[0].1.reason.as_deref(), Some("head_changed"));
    assert_tree_file_exists(&linked, "feat.txt");
    assert_registration_present(&repo);
}

/// Bundled inputs for one agent approval submission.
struct ApproveOnly<'a> {
    service: &'a DaemonService<FixedClock>,
    job_id: &'a str,
    item_id: &'a str,
    version: u64,
    key: &'a str,
}

/// Submit one agent approval (no trust side effects) and return the
/// decided plan version.
fn approve_only(input: ApproveOnly<'_>) -> u64 {
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    let decided = input
        .service
        .submit_decisions(
            &principal,
            SubmitDecisionsRequest {
                job_id: input.job_id,
                expected_plan_version: input.version,
                idempotency_key: input.key,
                decisions: vec![ItemDecisionInput {
                    item_id: input.item_id.to_string(),
                    decision: crate::jobs::DecisionKind::Approve,
                }],
                lock_deadline: deadline,
            },
        )
        .expect("submit approval");
    decided["plan_version"].as_u64().expect("decided version")
}

/// Execute the plan once with a fresh key at the store's current
/// plan version; returns the execution JSON.
fn execute_once(
    service: &DaemonService<FixedClock>,
    jobs: &JobStore,
    job_id: &str,
    key: &str,
) -> serde_json::Value {
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    let version = jobs.plan_version(job_id).expect("plan version");
    service
        .execute_plan(
            &principal,
            ExecutePlanRequest {
                job_id,
                expected_plan_version: version,
                idempotency_key: key,
                lock_deadline: deadline,
            },
        )
        .expect("execute plan")
}

/// Approve the single pending notification locally.
fn approve_pending_locally(jobs: &JobStore) {
    let pending = jobs.list_pending_notifications().expect("pending list");
    assert_eq!(pending.len(), 1, "exactly one pending notification");
    assert_eq!(pending[0].status.label(), "pending");
    jobs.resolve_pending_notification(ResolvePendingParams {
        notification_id: &pending[0].notification_id,
        approve: true,
        now_unix_secs: 2100,
    })
    .expect("local approval");
}

/// The sole report-page item of a completed plan, plus its reason
/// codes as owned strings.
fn sole_report_item(
    service: &DaemonService<FixedClock>,
    job_id: &str,
) -> (serde_json::Value, Vec<String>) {
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    let page = service
        .scan_report_page(ScanReportPageRequest {
            principal: &principal,
            job_id,
            limit: 50,
            offset: 0,
            lock_deadline: deadline,
        })
        .expect("report page");
    let codes = page["items"][0]["reason_codes"]
        .as_array()
        .expect("reason codes")
        .iter()
        .filter_map(|code| code.as_str().map(str::to_string))
        .collect();
    (page["items"][0].clone(), codes)
}

/// Bounded assertion helper: the sole pending notification names
/// this repository and worktree (discovery stores display paths
/// with forward slashes, so compare separator-insensitively).
fn assert_pending_identity(jobs: &JobStore, repo: &Path, linked: &Path) {
    let pending = jobs.list_pending_notifications().expect("pending list");
    let normalize = |path: &str| path.replace('\\', "/");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0]
            .worktree_repository_path
            .as_deref()
            .map(normalize),
        Some(normalize(&repo.to_string_lossy()))
    );
    assert_eq!(
        pending[0].worktree_path.as_deref().map(normalize),
        Some(normalize(&linked.to_string_lossy()))
    );
}

/// Bounded assertion helper: the sole pending notification carries
/// the expected branch and determining reason code.
fn assert_pending_branch_and_code(jobs: &JobStore, expected_code: &str) {
    let pending = jobs.list_pending_notifications().expect("pending list");
    assert_eq!(pending[0].worktree_branch.as_deref(), Some("feat"));
    assert!(
        pending[0]
            .reason_codes
            .iter()
            .any(|code| code == expected_code),
        "expected {expected_code}: {:?}",
        pending[0].reason_codes
    );
}

/// #198: a Likely Merged (squash/rebase-shaped) worktree is a
/// sensitive item. Without a trust allowance for the sensitive
/// category, agent approval alone waits in the notification center
/// (tree intact, notification carries repository/worktree/branch/
/// reason codes); after local approval it cleans end to end.
#[test]
fn likely_merged_worktree_waits_for_local_confirmation_then_cleans() {
    pending_then_cleans(
        FixtureMode::LikelyMerged,
        "patch_equivalent_commits",
        "sens",
    );
}

/// #214: an attached Safe Merged worktree with unverifiable upstream
/// is likewise sensitive — agent approval waits for local
/// confirmation (automatic-category trust must not generalize),
/// then cleans end to end after local approval.
#[test]
fn safe_merged_worktree_waits_for_local_confirmation_then_cleans() {
    pending_then_cleans(
        FixtureMode::SafeMerged,
        "upstream_unverified",
        "safe-pending",
    );
}

/// Shared flow: sensitive item waits `pending_local_confirmation`
/// under automatic-only trust, then cleans after local approval.
fn pending_then_cleans(mode: FixtureMode, expected_code: &str, key_prefix: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = repo_fixture(tmp.path(), mode);
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    // The projected item is sensitive, with determining codes.
    let (item, codes) = sole_report_item(&service, &job_id);
    assert_eq!(item["category"], GIT_WORKTREE_SENSITIVE_CATEGORY);
    assert_eq!(item["risk"], "Caution");
    assert_code_present(&codes, expected_code);
    assert_code_present(&codes, "sensitive_confirmation");

    // Trust for the AUTOMATIC category only must not generalize.
    allow_worktree_trust(&jobs);
    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: &format!("{key_prefix}-decide-1"),
    });
    let execution = execute_once(&service, &jobs, &job_id, &format!("{key_prefix}-exec-1"));
    assert_executed(&execution, "skipped", Some("pending_local_confirmation"));
    assert_tree_file_exists(&linked, "feat.txt");
    assert_pending_identity(&jobs, &repo, &linked);
    assert_pending_branch_and_code(&jobs, expected_code);

    // Local approval releases it; execution revalidates and cleans.
    approve_pending_locally(&jobs);
    let execution = execute_once(&service, &jobs, &job_id, &format!("{key_prefix}-exec-2"));
    assert_executed(&execution, "deleted", None);
    assert_tree_removed(&linked);
    fixture_git(&repo, &["rev-parse", "--verify", "refs/heads/feat"]);
}

/// #198: an explicit trust allowance for the sensitive category
/// (that principal, that category) makes agent approval sufficient
/// with no local confirmation round-trip.
#[test]
fn likely_merged_worktree_trust_allowance_for_sensitive_category_suffices() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, _repo, linked) = repo_fixture(tmp.path(), FixtureMode::LikelyMerged);
    let jobs = Arc::new(JobStore::new_in_memory());
    allow_sensitive_trust(&jobs);
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: "sens-decide-allow",
    });
    let execution = execute_once(&service, &jobs, &job_id, "sens-exec-allow");
    assert_executed(&execution, "deleted", None);
    assert_tree_removed(&linked);
    assert_no_pending(&jobs);
}

/// #198: a locally approved sensitive decision whose Git state has
/// since changed classification (here: merged directly, becoming
/// an attached Safe Merged sensitive state) is stale —
/// reclassified before execution and skipped `worktree_changed`,
/// never executed on the old approval.
#[test]
fn stale_sensitive_approval_is_reclassified_and_skips() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = repo_fixture(tmp.path(), FixtureMode::Unmerged);
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_single_item_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let principal = worktree_principal();
    let deadline = Instant::now() + Duration::from_secs(60);
    let page = service
        .scan_report_page(ScanReportPageRequest {
            principal: &principal,
            job_id: &job_id,
            limit: 50,
            offset: 0,
            lock_deadline: deadline,
        })
        .expect("report page");
    let item = &page["items"][0];
    assert_eq!(item["category"], GIT_WORKTREE_SENSITIVE_CATEGORY);
    let codes: Vec<&str> = item["reason_codes"]
        .as_array()
        .expect("reason codes")
        .iter()
        .filter_map(|code| code.as_str())
        .collect();
    assert!(codes.contains(&"unmerged_commits"), "{codes:?}");

    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: "stale-decide-1",
    });
    approve_pending_locally(&jobs);

    // The worktree merges directly after approval: classification
    // changed underneath the (locally approved) sensitive decision.
    fixture_git_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
    let execution = execute_once(&service, &jobs, &job_id, "stale-exec-1");
    assert_executed(&execution, "skipped", Some("worktree_changed"));
    assert_tree_file_exists(&linked, "feat.txt");
}

/// Controlled activity instant for the #215 fixtures below.
const ACTIVITY_SECS: u64 = 1_600_000_000;
const DAY_SECS: u64 = 86_400;

/// One fixture Git command with both dates pinned to `secs`.
fn fixture_git_dated(dir: &Path, args: &[&str], secs: u64) {
    let mut cmd = sanitized_git_command(dir);
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_AUTHOR_DATE", format!("@{secs} +0000"));
    cmd.env("GIT_COMMITTER_DATE", format!("@{secs} +0000"));
    cmd.args(["-c", "core.autocrlf=false"])
        .args(["-c", "user.email=tests@example.invalid"])
        .args(["-c", "user.name=Sweeper Tests"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args);
    let out = cmd.output().expect("spawn dated git in fixture setup");
    assert!(
        out.status.success(),
        "dated git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The sole admin index file under `<repo>/.git/worktrees/`.
fn admin_index_path(repo: &Path) -> PathBuf {
    let registrations = repo.join(".git").join("worktrees");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&registrations).expect("registrations") {
        let index = entry.expect("registration entry").path().join("index");
        if index.exists() {
            found.push(index);
        }
    }
    assert_eq!(found.len(), 1, "exactly one admin index expected");
    found.pop().expect("one index")
}

/// Repo with a pushed, directly merged `feat` linked worktree whose
/// committer time and index mtime are both pinned to
/// `ACTIVITY_SECS`. Returns (root, repo, linked).
fn dated_pushed_fixture(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let root = canonical_stripped(tmp).join("roots");
    std::fs::create_dir_all(&root).expect("roots");
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).expect("repo");
    fixture_git(&repo, &["init", "-q", "-b", "main", "."]);
    std::fs::write(repo.join("tracked.txt"), "base\n").expect("tracked");
    fixture_git(&repo, &["add", "."]);
    fixture_git_identity(&repo, &["commit", "-q", "-m", "base"]);
    let linked = root.join("linked-feat");
    fixture_git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "feat",
            linked.to_str().expect("utf8 linked path"),
        ],
    );
    std::fs::write(linked.join("feat.txt"), "feat\n").expect("feat file");
    fixture_git(&linked, &["add", "."]);
    fixture_git_dated(&linked, &["commit", "-q", "-m", "feat work"], ACTIVITY_SECS);
    // Pushed-proven: tracking ref equals the merged branch tip.
    fixture_git(&repo, &["config", "branch.feat.remote", "origin"]);
    fixture_git(&repo, &["config", "branch.feat.merge", "refs/heads/feat"]);
    fixture_git(
        &repo,
        &[
            "config",
            "remote.origin.fetch",
            "+refs/heads/*:refs/remotes/origin/*",
        ],
    );
    let feat_tip = {
        let out = sanitized_git_command(&repo)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["rev-parse", "feat"])
            .output()
            .expect("rev-parse feat");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    fixture_git(
        &repo,
        &["update-ref", "refs/remotes/origin/feat", &feat_tip],
    );
    fixture_git_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
    sweeper_testkit::set_last_write_time(
        &admin_index_path(&repo),
        sweeper_testkit::filetime_from_unix_secs(ACTIVITY_SECS),
    )
    .expect("pin index mtime");
    (root, repo, linked)
}

/// Bounded assertion helper: no code equal to `code` is present.
fn assert_code_absent(codes: &[String], code: &str) {
    assert!(
        !codes.iter().any(|candidate| candidate == code),
        "unexpected code {code}: {codes:?}"
    );
}

/// #215: pushed + proven-inactive Safe Merged is AUTOMATIC — the
/// automatic-category trust allowance suffices, no pending local
/// confirmation, and the tree + registration clean end to end.
#[test]
fn pushed_inactive_safe_merged_is_automatic_and_cleans() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = dated_pushed_fixture(tmp.path());
    let now = ACTIVITY_SECS + 31 * DAY_SECS;
    let jobs = Arc::new(JobStore::new_in_memory());
    allow_worktree_trust(&jobs);
    let (service, job_id, item_id, version) =
        scanned_single_item_plan_at(Arc::clone(&jobs), &root, tmp.path().join("journal"), now);
    let (item, codes) = sole_report_item(&service, &job_id);
    assert_eq!(item["category"], GIT_WORKTREE_CATEGORY);
    assert_eq!(item["risk"], "Safe");
    assert_code_present(&codes, "inactivity_proven");
    assert_code_absent(&codes, "sensitive_confirmation");
    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: "inactive-decide-1",
    });
    let execution = execute_once(&service, &jobs, &job_id, "inactive-exec-1");
    assert_executed(&execution, "deleted", None);
    assert_tree_removed(&linked);
    assert_registration_gone(&repo);
    assert_no_pending(&jobs);
}

/// #215: pushed but recently active Safe Merged stays SENSITIVE —
/// automatic-category trust does not suffice; approval waits
/// `pending_local_confirmation` with the determining code visible.
#[test]
fn pushed_recent_safe_merged_waits_for_local_confirmation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_root, repo, linked) = dated_pushed_fixture(tmp.path());
    let now = ACTIVITY_SECS + DAY_SECS;
    let jobs = Arc::new(JobStore::new_in_memory());
    allow_worktree_trust(&jobs);
    let (service, job_id, item_id, version) =
        scanned_single_item_plan_at(Arc::clone(&jobs), &_root, tmp.path().join("journal"), now);
    let (item, codes) = sole_report_item(&service, &job_id);
    assert_eq!(item["category"], GIT_WORKTREE_SENSITIVE_CATEGORY);
    assert_code_present(&codes, "recently_active");
    assert_code_present(&codes, "sensitive_confirmation");
    let _decided = approve_only(ApproveOnly {
        service: &service,
        job_id: &job_id,
        item_id: &item_id,
        version,
        key: "recent-decide-1",
    });
    let execution = execute_once(&service, &jobs, &job_id, "recent-exec-1");
    assert_executed(&execution, "skipped", Some("pending_local_confirmation"));
    assert_tree_file_exists(&linked, "feat.txt");
    assert_pending_identity(&jobs, &repo, &linked);
    assert_pending_branch_and_code(&jobs, "recently_active");
}

/// #215 boundary: a candidate built while proven inactive must
/// still skip at its deletion boundary if activity evidence has
/// since become recent (index touched) — zero deletions.
#[test]
fn activity_drift_after_candidate_build_skips_at_deletion_boundary() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (_root, repo, linked) = dated_pushed_fixture(tmp.path());
    let now = ACTIVITY_SECS + 31 * DAY_SECS;
    let identity =
        sweeper_core::remover::capture_file_identity(&linked).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        });
    // Automatic item exactly as #215 projection stores a
    // pushed + proven-inactive record.
    let item = StoredReportItem {
        item_id: "wt-activity-boundary".to_string(),
        category: GIT_WORKTREE_CATEGORY.to_string(),
        label: "feat".to_string(),
        risk: Risk::Safe,
        size_bytes: 10,
        reason_codes: vec![
            "branch_merged_into_default".to_string(),
            "inactivity_proven".to_string(),
            "safe_merged".to_string(),
        ],
        eligible: true,
        local_path: linked.to_string_lossy().into_owned(),
        target_root: linked.to_string_lossy().into_owned(),
        mtime_unix_secs: None,
        file_identity: identity,
        worktree_repository_path: Some(repo.to_string_lossy().into_owned()),
        worktree_branch: Some("feat".to_string()),
        worktree_head_oid: Some(fixture_head_oid(&linked)),
    };
    let (candidate, admin) = build_worktree_candidate(&item, &SweeperSettings::default(), now)
        .expect("proven inactive at build");
    // Index touched after candidate build: activity is now recent.
    sweeper_testkit::set_last_write_time(
        &admin_index_path(&repo),
        sweeper_testkit::filetime_from_unix_secs(now - DAY_SECS),
    )
    .expect("touch index");
    let runner = production_clean_runner_with_journal(Some(tmp.path().join("journal")));
    let params = ExecutePlanParams {
        job_id: "job-activity-boundary",
        pairing_id: Some("pairing-1"),
        expected_plan_version: 1,
        idempotency_key: "wt-activity-boundary-1",
        now_unix_secs: now,
        lock_deadline: None,
        settings: SweeperSettings::default(),
        settings_read_failed: false,
        runner: &runner,
        journal_base_dir: Some(tmp.path().join("journal")),
        before_run_hook: None,
    };
    let mut admins = std::collections::HashMap::new();
    admins.insert(item.item_id.clone(), admin);
    let outcomes =
        run_worktree_candidates(vec![candidate], &admins, &params).expect("boundary run");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].1.status, ItemOutcomeStatus::Skipped);
    assert_eq!(outcomes[0].1.reason.as_deref(), Some("worktree_changed"));
    assert_tree_file_exists(&linked, "feat.txt");
}
