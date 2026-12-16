//! Repository inspection: candidate gating, `rev-parse` facts, and
//! porcelain enumeration into per-entry classification. Split from
//! `discover.rs` (#196 round 9); behavior unchanged.

use std::collections::HashSet;
use std::path::Path;

use super::super::parse::{output_lines, parse_worktree_porcelain};
use super::super::runner::{GitOutput, GitRunner};
use super::super::{WorktreeClassification, WorktreeRecord};
use super::admin::{
    push_orphan_admin_records_rechecked, scan_admin_dirs, AdminDir, OrphanRecheck,
    OrphanRecheckOutcome,
};
use super::classify::classify_entry;
use super::default_branch::{default_head, DefaultHeadQuery};
use super::metadata::broken_dotgit_record;
use super::size::{measure_size, SizeMeasure};
use super::{display, norm, InspectFailure, RepoInfo};

/// Inspection output collected across candidates: the classified
/// records plus path-free discovery warnings (e.g. an orphan recheck
/// whose fresh list failed while candidates were pending).
pub(super) struct InspectSink<'a> {
    pub(super) records: &'a mut Vec<WorktreeRecord>,
    pub(super) warnings: &'a mut Vec<String>,
}

pub(super) fn inspect_candidate(
    runner: &GitRunner,
    candidate: &Path,
    processed_commons: &mut HashSet<String>,
    sink: &mut InspectSink<'_>,
) {
    // A .git file pointing at a missing gitdir is positive Broken
    // evidence, decidable without Git at all.
    if let Some(record) = broken_dotgit_record(candidate) {
        sink.records.push(record);
        return;
    }
    let info = match rev_parse_info(runner, candidate) {
        Ok(info) => info,
        Err(failure) => {
            sink.records.push(failure_record(candidate, failure));
            return;
        }
    };
    if !processed_commons.insert(norm(&info.common_dir)) {
        return; // Already enumerated via this repository's porcelain list.
    }
    if info.is_bare {
        inspect_bare_repository(runner, candidate, &info, sink);
        return;
    }
    inspect_repository(runner, candidate, &info, sink);
}

/// A bare-only root must still enumerate the bare repository's linked
/// worktrees (they may live outside every configured root): keep going
/// through the porcelain enumeration, whose first entry is the bare
/// record itself. If enumeration fails (timeout, truncated output, …),
/// the failure record is kept — its classification and reason code
/// (e.g. `git_timeout`, `evidence_incomplete`) stay visible — and the
/// positively-known bare fact from `rev-parse` is appended as a reason
/// instead of collapsing the record to a plain `Bare`. A plain `Bare`
/// fallback record is produced only after a successful enumeration
/// that yielded no bare entry.
fn inspect_bare_repository(
    runner: &GitRunner,
    candidate: &Path,
    info: &RepoInfo,
    sink: &mut InspectSink<'_>,
) {
    let start = sink.records.len();
    let enumerated = inspect_repository(runner, candidate, info, sink);
    let added_bare = sink.records[start..]
        .iter()
        .any(|r| r.classification == WorktreeClassification::Bare);
    if !added_bare && sink.records.len() > start {
        if enumerated {
            sink.records[start] = bare_record(candidate);
        } else {
            sink.records[start]
                .reason_codes
                .push("bare_repository".to_string());
        }
    }
}

pub(super) fn broken_record(candidate: &Path) -> WorktreeRecord {
    candidate_record(
        candidate,
        WorktreeClassification::Broken,
        "broken_gitdir",
        measure_size(candidate),
    )
}

/// Single-source constructor for candidate-only records (broken,
/// bare, and inspected-failure candidates all describe the candidate
/// itself as its own repository/worktree, with no branch and no
/// prunable residue): every field is set here exactly once.
fn candidate_record(
    candidate: &Path,
    classification: WorktreeClassification,
    reason_code: &str,
    measured: SizeMeasure,
) -> WorktreeRecord {
    WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        head_oid: None,
        classification,
        reason_codes: vec![reason_code.to_string()],
        size_bytes: measured.bytes,
        prunable_residue_bytes: 0,
        size_complete: measured.complete,
        prunable_residue_complete: true,
    }
}

fn failure_record(candidate: &Path, failure: InspectFailure) -> WorktreeRecord {
    let (classification, code) = match failure {
        InspectFailure::GitUnavailable => (WorktreeClassification::Uncertain, "git_unavailable"),
        InspectFailure::GitTimeout => (WorktreeClassification::Uncertain, "git_timeout"),
        InspectFailure::DubiousOwnership => {
            (WorktreeClassification::Uncertain, "dubious_ownership")
        }
        InspectFailure::Rejected => (WorktreeClassification::Broken, "git_inspection_failed"),
        InspectFailure::Incomplete => (WorktreeClassification::Uncertain, "evidence_incomplete"),
    };
    // Broken candidates still report their checked-out content size
    // (excluding .git); Uncertain git-level failures report a zero
    // placeholder that was never measured, so it must read incomplete
    // (the UI marks it partial) rather than a finished zero. Positively
    // identified bare repositories keep their complete zero elsewhere
    // (`bare_record` / the porcelain bare path).
    let measured = if classification == WorktreeClassification::Broken {
        measure_size(candidate)
    } else {
        SizeMeasure {
            bytes: 0,
            complete: false,
        }
    };
    candidate_record(candidate, classification, code, measured)
}

fn bare_record(candidate: &Path) -> WorktreeRecord {
    candidate_record(
        candidate,
        WorktreeClassification::Bare,
        "bare_repository",
        SizeMeasure {
            bytes: 0,
            complete: true,
        },
    )
}

/// `rev-parse --path-format=absolute --git-common-dir --absolute-git-dir
/// --is-bare-repository` under the hardened runner. Ownership failures
/// stay distinct: explicit `safe.directory` is passed, so a remaining
/// dubious-ownership report means Git still refuses — fail closed.
fn rev_parse_info(runner: &GitRunner, candidate: &Path) -> Result<RepoInfo, InspectFailure> {
    let out = runner.run(
        candidate,
        &[candidate],
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
            "--absolute-git-dir",
            "--is-bare-repository",
        ],
    );
    if out.spawn_failed {
        return Err(InspectFailure::GitUnavailable);
    }
    if out.timed_out {
        return Err(InspectFailure::GitTimeout);
    }
    if out.truncated {
        return Err(InspectFailure::Incomplete);
    }
    if out.status != Some(0) {
        return Err(if out.is_dubious_ownership() {
            InspectFailure::DubiousOwnership
        } else {
            InspectFailure::Rejected
        });
    }
    let lines = output_lines(&out.stdout);
    if lines.len() < 3 || lines[0].is_empty() {
        return Err(InspectFailure::Incomplete);
    }
    Ok(RepoInfo {
        common_dir: lines[0].clone(),
        is_bare: lines[2] == "true",
    })
}

/// Fail-closed mapping for a Git run that did not succeed cleanly:
/// spawn/timeout stay distinct, any other non-success is incomplete
/// evidence. `None` means the run succeeded (status 0).
pub(super) fn output_failure(out: &GitOutput) -> Option<InspectFailure> {
    if out.spawn_failed {
        return Some(InspectFailure::GitUnavailable);
    }
    if out.timed_out {
        return Some(InspectFailure::GitTimeout);
    }
    if out.truncated || out.status != Some(0) {
        // Truncated capture is incomplete evidence: consumers (status,
        // cherry, worktree list) must never classify from a prefix.
        return Some(InspectFailure::Incomplete);
    }
    None
}

/// Enumerate one repository's worktrees and classify each entry.
/// Returns true only when the porcelain enumeration succeeded with at
/// least one entry; failure paths push exactly one failure record.
fn inspect_repository(
    runner: &GitRunner,
    candidate: &Path,
    info: &RepoInfo,
    sink: &mut InspectSink<'_>,
) -> bool {
    let safe: [&Path; 2] = [candidate, Path::new(&info.common_dir)];
    let out = runner.run(candidate, &safe, &["worktree", "list", "--porcelain", "-z"]);
    if let Some(failure) = output_failure(&out) {
        sink.records.push(failure_record(candidate, failure));
        return false;
    }
    let entries = parse_worktree_porcelain(&out.stdout);
    if entries.is_empty() {
        sink.records
            .push(failure_record(candidate, InspectFailure::Incomplete));
        return false;
    }
    let scan = scan_admin_dirs(&info.common_dir);
    // The repository is bare-headed when the candidate itself is bare
    // OR when enumeration came from a linked checkout of a bare
    // repository (porcelain main entry is the bare record): the bare
    // HEAD symref rule must apply either way, never the fallback.
    let repository_is_bare = info.is_bare || entries.first().is_some_and(|entry| entry.bare);
    let default_head = default_head(&DefaultHeadQuery {
        runner,
        candidate,
        safe: &safe,
        common_dir: &info.common_dir,
        repository_is_bare,
    });
    let repository_path = entries[0].path.clone();
    for (index, entry) in entries.iter().enumerate() {
        sink.records.push(classify_entry(
            runner,
            &RepoCtx {
                common_dir: &info.common_dir,
                safe: &safe,
                default_head: default_head.as_deref(),
                repository_path: &repository_path,
                admins: &scan.dirs,
                admin_scan_complete: scan.complete,
            },
            entry,
            index == 0,
        ));
    }
    // Re-verify unclaimed admin targets against a fresh worktree
    // list before reporting residue: a worktree added between the
    // snapshot above and the admin scan is live, not prunable, and a
    // failed recheck reports no orphan rather than guessing — but it
    // must not read as silent success either: surface it as a
    // path-free incomplete-discovery warning.
    let outcome = push_orphan_admin_records_rechecked(
        OrphanRecheck {
            entries: &entries,
            admins: &scan.dirs,
            repository_path: &repository_path,
            records: sink.records,
        },
        || fresh_claimed_worktrees(runner, candidate, &safe),
    );
    if outcome == OrphanRecheckOutcome::RecheckFailed {
        sink.warnings.push("discovery_incomplete".to_string());
    }
    true
}

/// Fresh claim set from a new `worktree list --porcelain -z` run, or
/// `None` when that run fails for any reason (incomplete evidence).
fn fresh_claimed_worktrees(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
) -> Option<HashSet<String>> {
    let out = runner.run(candidate, safe, &["worktree", "list", "--porcelain", "-z"]);
    if output_failure(&out).is_some() {
        return None;
    }
    let fresh = parse_worktree_porcelain(&out.stdout);
    if fresh.is_empty() {
        return None;
    }
    Some(fresh.iter().map(|e| norm(&e.path)).collect())
}

/// Shared per-repository context for entry classification.
pub(super) struct RepoCtx<'a> {
    pub(super) common_dir: &'a str,
    pub(super) safe: &'a [&'a Path],
    pub(super) default_head: Option<&'a str>,
    pub(super) repository_path: &'a str,
    pub(super) admins: &'a [AdminDir],
    /// False when the admin-directory listing failed or was partial:
    /// prunable residue with no matched admin is then an incomplete
    /// zero, never a proven complete one.
    pub(super) admin_scan_complete: bool,
}
