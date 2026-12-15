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
    StoredFileIdentity, StoredReportItem, TrustRule, GIT_WORKTREE_CATEGORY,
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

/// Repo with a clean, merged `feat` linked worktree. Returns
/// (fixture root, repo, linked, journal dir parent).
fn safe_merged_fixture(tmp: &Path) -> (PathBuf, PathBuf, PathBuf) {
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
    fixture_git_identity(
        &repo,
        &["merge", "-q", "--no-ff", "feat", "-m", "merge feat"],
    );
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

fn worktree_service(
    jobs: Arc<JobStore>,
    roots: Vec<String>,
    journal_dir: PathBuf,
) -> DaemonService<FixedClock> {
    let provider_roots = roots.clone();
    DaemonService::with_job_components(
        Arc::new(PairingStore::new_in_memory()),
        FixedClock::new(2000),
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

fn allow_worktree_trust(jobs: &JobStore) {
    jobs.replace_trust_rules(
        vec![TrustRule {
            pairing_id: "pairing-1".to_string(),
            category: "git-worktree".to_string(),
            risk: "Safe".to_string(),
            scope: "*".to_string(),
            agent_approval_sufficient: true,
        }],
        2000,
    )
    .expect("trust rules");
}

/// Start the profile scan and return (service, job id, item id,
/// next plan version) after polling to completion.
fn scanned_worktree_plan(
    jobs: Arc<JobStore>,
    root: &Path,
    journal_dir: PathBuf,
) -> (DaemonService<FixedClock>, String, String, u64) {
    let service = worktree_service(
        Arc::clone(&jobs),
        vec![root.to_string_lossy().into_owned()],
        journal_dir,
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
    assert_eq!(items.len(), 1, "one Safe Merged item expected: {page}");
    assert_eq!(items[0]["category"], "git-worktree");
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
    allow_worktree_trust(service.job_store());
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

#[test]
fn approved_safe_merged_worktree_cleans_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (root, repo, linked) = safe_merged_fixture(tmp.path());
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_worktree_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let execution = approve_and_execute(&service, &job_id, &item_id, version);
    let (status, reason) = result_status(&execution);
    let remaining_tree: Vec<String> = std::fs::read_dir(&linked)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        status, "deleted",
        "outcome: {execution}; reason {reason:?}; remaining in tree: {remaining_tree:?}"
    );
    assert!(!linked.exists(), "checked-out tree removed");
    let registrations = repo.join(".git").join("worktrees");
    let remaining = std::fs::read_dir(&registrations)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(remaining, 0, "scoped admin registration removed");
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
    let (root, repo, linked) = safe_merged_fixture(tmp.path());
    let jobs = Arc::new(JobStore::new_in_memory());
    let (service, job_id, item_id, version) =
        scanned_worktree_plan(Arc::clone(&jobs), &root, tmp.path().join("journal"));
    let (expected_reason, untouched_message) = match mutation {
        PostScanMutation::Dirty => {
            std::fs::write(linked.join("untracked.txt"), "new\n").expect("dirty the worktree");
            ("worktree_dirty", "dirty tree untouched")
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
            ("worktree_locked", "locked tree untouched")
        }
    };
    let execution = approve_and_execute(&service, &job_id, &item_id, version);
    let (status, reason) = result_status(&execution);
    assert_eq!(status, "skipped", "outcome: {execution}");
    assert_eq!(reason, Some(expected_reason));
    assert!(linked.join("feat.txt").exists(), "{untouched_message}");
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
    let (_root, repo, linked) = safe_merged_fixture(tmp.path());
    let identity =
        sweeper_core::remover::capture_file_identity(&linked).map(|identity| StoredFileIdentity {
            volume_serial: identity.volume_serial,
            file_index: identity.file_index,
        });
    let item = StoredReportItem {
        item_id: "wt-boundary".to_string(),
        category: GIT_WORKTREE_CATEGORY.to_string(),
        label: "feat".to_string(),
        risk: Risk::Safe,
        size_bytes: 10,
        reason_codes: vec!["safe_merged".to_string()],
        eligible: true,
        local_path: linked.to_string_lossy().into_owned(),
        target_root: linked.to_string_lossy().into_owned(),
        mtime_unix_secs: None,
        file_identity: identity,
        worktree_repository_path: Some(repo.to_string_lossy().into_owned()),
        worktree_branch: Some("feat".to_string()),
    };
    let (candidate, admin) = build_worktree_candidate(&item).expect("clean at build");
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
    assert!(
        linked.join("feat.txt").exists(),
        "tree untouched at boundary"
    );
}
