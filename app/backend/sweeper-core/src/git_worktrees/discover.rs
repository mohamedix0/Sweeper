//! Discovery walk + per-repository inspection (see the module docs in
//! `mod.rs` for the classification semantics this implements).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use super::parse::{
    cherry_all_equivalent, output_lines, parse_worktree_porcelain, valid_object_id,
    PorcelainWorktree,
};
use super::runner::{GitOutput, GitRunner};
use super::{validate_worktree_root, WorktreeClassification, WorktreeDiscovery, WorktreeRecord};

/// Maximum directory depth below a configured root when searching for
/// `.git` markers (bounded so a huge tree cannot stall discovery).
const MAX_SCAN_DEPTH: usize = 8;
/// Maximum directories visited per root (bounded walk).
const MAX_DIRS_PER_ROOT: usize = 50_000;
/// Maximum candidate repositories considered per discovery pass.
const MAX_CANDIDATES: usize = 1024;
/// Entry cap for one size walk (bounded inspection).
const MAX_SIZE_ENTRIES: usize = 1_000_000;
/// Directory names never descended into while hunting for `.git`
/// markers (build/vendor trees cannot be worktree roots of interest).
const SKIP_DESCEND: [&str; 2] = ["node_modules", "target"];
/// Maximum bytes read from a `.git` pointer file (or `HEAD`/`gitdir`
/// metadata file): such files hold a single path/reference line and
/// only the first line is parsed, but Git tolerates arbitrarily
/// LF-padded pointers (4130-byte `.git` and 4123-byte admin `gitdir`
/// files observed), so the bound is a generous 1 MiB aligned with the
/// runner's default output cap. Anything beyond it is unknown evidence,
/// never a reason to allocate the whole file (a multi-gigabyte regular
/// `.git` file must classify promptly without a giant allocation).
const MAX_METADATA_FILE_BYTES: u64 = 1024 * 1024;

/// Discover and classify every Git worktree reachable from `roots`.
///
/// Roots are validated with [`validate_worktree_root`]; invalid roots
/// are skipped with a path-free warning code. Repositories are deduped
/// by their common dir, and linked worktrees are enumerated from
/// repository metadata (`worktree list --porcelain`), so linked
/// worktrees outside the configured roots are still reported.
pub fn discover_worktrees_in_roots(
    roots: &[String],
    config: &super::GitInspectionConfig,
) -> WorktreeDiscovery {
    let mut warnings: Vec<String> = Vec::new();
    let candidates = collect_candidates(roots, &mut warnings);
    let runner = GitRunner::new(config);
    let mut records = Vec::new();
    let mut processed_commons: HashSet<String> = HashSet::new();
    for candidate in candidates {
        inspect_candidate(&runner, &candidate, &mut processed_commons, &mut records);
    }
    records.sort_by(|a, b| {
        norm(&a.repository_path)
            .cmp(&norm(&b.repository_path))
            .then(norm(&a.worktree_path).cmp(&norm(&b.worktree_path)))
    });
    warnings.sort();
    warnings.dedup();
    WorktreeDiscovery {
        worktrees: records,
        warnings,
    }
}

/// Validate roots and walk them (never following link points) collecting
/// directories that contain a `.git` file or directory marker.
fn collect_candidates(roots: &[String], warnings: &mut Vec<String>) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for root in roots {
        if !validate_worktree_root(root).allowed {
            warnings.push("invalid_worktree_root".to_string());
            continue;
        }
        let Ok(resolved) = crate::paths::CanonicalPath::from_existing_path(root) else {
            warnings.push("invalid_worktree_root".to_string());
            continue;
        };
        walk_root(Path::new(resolved.as_str()), &mut candidates, &mut seen);
        if candidates.len() >= MAX_CANDIDATES {
            break;
        }
    }
    candidates
}

/// Mutable walk state shared by the root walker and entry handling.
struct WalkState<'a> {
    candidates: &'a mut Vec<PathBuf>,
    seen: &'a mut HashSet<String>,
    stack: Vec<(PathBuf, usize)>,
}

fn walk_root(root: &Path, candidates: &mut Vec<PathBuf>, seen: &mut HashSet<String>) {
    let mut state = WalkState {
        candidates,
        seen,
        stack: vec![(root.to_path_buf(), 0)],
    };
    let mut visited = 0usize;
    while let Some((dir, depth)) = state.stack.pop() {
        visited += 1;
        if visited > MAX_DIRS_PER_ROOT {
            return;
        }
        if visit_dir(&dir, depth, &mut state) {
            return;
        }
    }
}

/// Visit one directory: nominate bare gitdirs, else scan its entries.
/// Returns true when the candidate cap was reached (walk must stop).
fn visit_dir(dir: &Path, depth: usize, state: &mut WalkState<'_>) -> bool {
    // A bare repository IS its own gitdir (no `.git` child marker):
    // recognise the layout so bare candidates are not missed.
    if looks_like_gitdir(dir) {
        push_candidate(Some(dir.to_path_buf()), state.candidates, state.seen);
        // Bare candidates count against the same cap as ordinary
        // `.git` markers: sibling bare repositories must stop the walk.
        return state.candidates.len() >= MAX_CANDIDATES;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    visit_entries(entries, depth, state)
}

/// Scan one directory's entries; returns true at the candidate cap.
fn visit_entries(entries: std::fs::ReadDir, depth: usize, state: &mut WalkState<'_>) -> bool {
    for entry in entries.flatten() {
        consider_entry(&entry, depth, state);
        if state.candidates.len() >= MAX_CANDIDATES {
            return true;
        }
    }
    false
}

fn consider_entry(entry: &std::fs::DirEntry, depth: usize, state: &mut WalkState<'_>) {
    let path = entry.path();
    let name = entry.file_name().to_string_lossy().to_string();
    if name.eq_ignore_ascii_case(".git") {
        push_candidate(
            entry.path().parent().map(Path::to_path_buf),
            state.candidates,
            state.seen,
        );
        return;
    }
    let Ok(file_type) = entry.file_type() else {
        return;
    };
    if file_type.is_symlink() || !file_type.is_dir() {
        return;
    }
    if should_descend(depth, &name) {
        state.stack.push((path, depth + 1));
    }
}

fn should_descend(depth: usize, name: &str) -> bool {
    if depth >= MAX_SCAN_DEPTH {
        return false;
    }
    !SKIP_DESCEND.iter().any(|s| name.eq_ignore_ascii_case(s))
}

/// Layout test for a bare gitdir: `HEAD` file plus `objects/` and
/// `refs/` directories. Only used to nominate a candidate; Git itself
/// (`rev-parse --is-bare-repository`) decides the classification.
fn looks_like_gitdir(dir: &Path) -> bool {
    let is_file = |name: &str| {
        std::fs::symlink_metadata(dir.join(name))
            .map(|m| m.is_file())
            .unwrap_or(false)
    };
    let is_dir = |name: &str| {
        std::fs::symlink_metadata(dir.join(name))
            .map(|m| m.is_dir())
            .unwrap_or(false)
    };
    is_file("HEAD") && is_dir("objects") && is_dir("refs")
}

fn push_candidate(
    candidate: Option<PathBuf>,
    candidates: &mut Vec<PathBuf>,
    seen: &mut HashSet<String>,
) {
    let Some(candidate) = candidate else { return };
    if seen.insert(norm(&candidate.to_string_lossy())) {
        candidates.push(candidate);
    }
}

/// Normalized comparison key: case-insensitive, slash-insensitive,
/// trailing separators ignored (Windows path semantics).
fn norm(text: &str) -> String {
    text.trim_end_matches(['\\', '/'])
        .replace('\\', "/")
        .to_ascii_lowercase()
}

/// Parsed `rev-parse` facts for one candidate repository.
struct RepoInfo {
    common_dir: String,
    is_bare: bool,
}

/// Why a candidate could not be inspected (fail-closed mapping lives in
/// `inspect_candidate`).
enum InspectFailure {
    GitUnavailable,
    GitTimeout,
    DubiousOwnership,
    Rejected,
    Incomplete,
}

fn inspect_candidate(
    runner: &GitRunner,
    candidate: &Path,
    processed_commons: &mut HashSet<String>,
    records: &mut Vec<WorktreeRecord>,
) {
    // A .git file pointing at a missing gitdir is positive Broken
    // evidence, decidable without Git at all.
    if let Some(record) = broken_dotgit_record(candidate) {
        records.push(record);
        return;
    }
    let info = match rev_parse_info(runner, candidate) {
        Ok(info) => info,
        Err(failure) => {
            records.push(failure_record(candidate, failure));
            return;
        }
    };
    if !processed_commons.insert(norm(&info.common_dir)) {
        return; // Already enumerated via this repository's porcelain list.
    }
    if info.is_bare {
        inspect_bare_repository(runner, candidate, &info, records);
        return;
    }
    inspect_repository(runner, candidate, &info, records);
}

/// A bare-only root must still enumerate the bare repository's linked
/// worktrees (they may live outside every configured root): keep going
/// through the porcelain enumeration, whose first entry is the bare
/// record itself. If enumeration fails, the positively-known bare fact
/// from `rev-parse` replaces the failure record.
fn inspect_bare_repository(
    runner: &GitRunner,
    candidate: &Path,
    info: &RepoInfo,
    records: &mut Vec<WorktreeRecord>,
) {
    let start = records.len();
    inspect_repository(runner, candidate, info, records);
    let added_bare = records[start..]
        .iter()
        .any(|r| r.classification == WorktreeClassification::Bare);
    if !added_bare && records.len() > start {
        records[start] = bare_record(candidate);
    }
}

/// If `candidate/.git` is a file whose `gitdir:` target does not exist,
/// the linkage is positively broken.
fn broken_dotgit_record(candidate: &Path) -> Option<WorktreeRecord> {
    let dot_git = candidate.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    // A `.git` file beyond the generous 1 MiB bound classifies Broken
    // from metadata alone so a multi-gigabyte file is never read into
    // memory; LF-padded pointers within the bound parse their first
    // line normally (Git tolerates them).
    if meta.len() > MAX_METADATA_FILE_BYTES {
        return Some(broken_record(candidate));
    }
    let target = dot_git_gitdir(&dot_git)?;
    if target.exists() {
        return None;
    }
    Some(broken_record(candidate))
}

fn broken_record(candidate: &Path) -> WorktreeRecord {
    let measured = measure_size(candidate);
    WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        classification: WorktreeClassification::Broken,
        reason_codes: vec!["broken_gitdir".to_string()],
        size_bytes: measured.bytes,
        prunable_residue_bytes: 0,
        size_complete: measured.complete,
    }
}

/// Read at most `max` bytes (+1 to detect overflow) as UTF-8 text.
/// `None` when the file is unreadable, non-UTF-8, or exceeds `max`:
/// metadata files are single-line records, so oversized input is
/// malformed evidence, never an allocation sized by the file.
fn read_bounded_text(path: &Path, max: u64) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.by_ref().take(max + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Read and resolve a `.git` file's `gitdir: <path>` line (relative
/// targets resolve against the directory containing the `.git` file).
fn dot_git_gitdir(dot_git: &Path) -> Option<PathBuf> {
    let text = read_bounded_text(dot_git, MAX_METADATA_FILE_BYTES)?;
    let line = text.lines().next()?;
    let target = line.strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    let path = PathBuf::from(target);
    let resolved = if path.is_absolute() {
        path
    } else {
        dot_git.parent()?.join(path)
    };
    Some(normalize_dots(&resolved))
}

/// Lexically collapse `.`/`..` segments (no filesystem access, no
/// symlink resolution) so crafted suffix tricks cannot hide a target.
fn normalize_dots(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                let _ = out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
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
    WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        classification,
        reason_codes: vec![code.to_string()],
        size_bytes: measured.bytes,
        prunable_residue_bytes: 0,
        size_complete: measured.complete,
    }
}

fn bare_record(candidate: &Path) -> WorktreeRecord {
    WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        classification: WorktreeClassification::Bare,
        reason_codes: vec!["bare_repository".to_string()],
        size_bytes: 0,
        prunable_residue_bytes: 0,
        size_complete: true,
    }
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
fn output_failure(out: &GitOutput) -> Option<InspectFailure> {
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
fn inspect_repository(
    runner: &GitRunner,
    candidate: &Path,
    info: &RepoInfo,
    records: &mut Vec<WorktreeRecord>,
) {
    let safe: [&Path; 2] = [candidate, Path::new(&info.common_dir)];
    let out = runner.run(candidate, &safe, &["worktree", "list", "--porcelain", "-z"]);
    if let Some(failure) = output_failure(&out) {
        records.push(failure_record(candidate, failure));
        return;
    }
    let entries = parse_worktree_porcelain(&out.stdout);
    if entries.is_empty() {
        records.push(failure_record(candidate, InspectFailure::Incomplete));
        return;
    }
    let admins = scan_admin_dirs(&info.common_dir);
    let default_head = default_head(runner, candidate, &safe, info);
    let repository_path = entries[0].path.clone();
    for (index, entry) in entries.iter().enumerate() {
        records.push(classify_entry(
            runner,
            &RepoCtx {
                common_dir: &info.common_dir,
                safe: &safe,
                default_head: default_head.as_deref(),
                repository_path: &repository_path,
                admins: &admins,
            },
            entry,
            index == 0,
        ));
    }
    push_orphan_admin_records(&entries, &admins, &repository_path, records);
}

/// Shared per-repository context for entry classification.
struct RepoCtx<'a> {
    common_dir: &'a str,
    safe: &'a [&'a Path],
    default_head: Option<&'a str>,
    repository_path: &'a str,
    admins: &'a [AdminDir],
}

/// Evidence about merge state of one linked worktree HEAD.
enum MergeEvidence {
    Ancestor,
    PatchEquivalent,
    Unmerged,
    Incomplete,
}

/// Classify one porcelain entry. Precedence (see module docs): Broken
/// (handled earlier) > Bare > Prunable > SubmoduleNested > Main >
/// Locked > Dirty > SafeMerged > LikelyMerged > Uncertain.
fn classify_entry(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    is_main: bool,
) -> WorktreeRecord {
    let base = WorktreeRecord {
        repository_path: ctx.repository_path.to_string(),
        worktree_path: entry.path.clone(),
        branch: entry.branch.clone(),
        classification: WorktreeClassification::Uncertain,
        reason_codes: Vec::new(),
        size_bytes: 0,
        prunable_residue_bytes: 0,
        size_complete: true,
    };
    if entry.bare {
        return WorktreeRecord {
            classification: WorktreeClassification::Bare,
            reason_codes: vec!["bare_repository".to_string()],
            ..base
        };
    }
    if entry.prunable.is_some() {
        return prunable_record(ctx, entry, base);
    }
    if is_submodule_entry(entry, is_main, ctx.common_dir) {
        return submodule_record(entry, base);
    }
    classify_live_entry(
        runner,
        ctx,
        LiveEntry {
            entry,
            is_main,
            base,
        },
    )
}

fn submodule_record(entry: &PorcelainWorktree, base: WorktreeRecord) -> WorktreeRecord {
    let measured = measure_size(Path::new(&entry.path));
    WorktreeRecord {
        classification: WorktreeClassification::SubmoduleNested,
        reason_codes: vec!["submodule_gitdir".to_string()],
        size_bytes: measured.bytes,
        size_complete: measured.complete,
        ..base
    }
}

fn prunable_record(
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    mut base: WorktreeRecord,
) -> WorktreeRecord {
    base.classification = WorktreeClassification::Prunable;
    base.reason_codes = vec!["worktree_missing".to_string()];
    base.size_bytes = 0;
    let admin = ctx
        .admins
        .iter()
        .find(|a| a.target_worktree.as_deref() == Some(norm(&entry.path).as_str()));
    base.prunable_residue_bytes = admin.map(|a| a.size_bytes).unwrap_or(0);
    base.size_complete = admin.map(|a| a.size_complete).unwrap_or(true);
    base
}

/// One checked-out porcelain entry awaiting live classification.
struct LiveEntry<'a> {
    entry: &'a PorcelainWorktree,
    is_main: bool,
    base: WorktreeRecord,
}

/// Classify a checked-out (non-prunable, non-submodule) entry: Main and
/// Locked outrank Dirty, which outranks merge evidence; any incomplete
/// evidence falls through to Uncertain.
fn classify_live_entry(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    mut live: LiveEntry<'_>,
) -> WorktreeRecord {
    let measured = measure_size(Path::new(&live.entry.path));
    live.base.size_bytes = measured.bytes;
    live.base.size_complete = measured.complete;
    if apply_main_or_locked(runner, ctx, &mut live) {
        return live.base;
    }
    let entry = live.entry;
    // HEAD is re-resolved immediately before status and again after it:
    // a commit landing between the porcelain capture and status would
    // otherwise pair a clean status of the NEW head with merge evidence
    // tested on the recorded OLD head (a false SafeMerged).
    let head_before = fresh_head(runner, Path::new(&entry.path), ctx.safe);
    match status_dirty(runner, Path::new(&entry.path), ctx.safe) {
        None => {
            live.base.classification = WorktreeClassification::Uncertain;
            live.base.reason_codes = vec!["status_evidence_incomplete".to_string()];
        }
        Some(true) => {
            live.base.classification = WorktreeClassification::Dirty;
            live.base.reason_codes = vec!["dirty_worktree".to_string()];
        }
        Some(false) => classify_clean(
            CleanCheck {
                runner,
                ctx,
                entry,
                head_before: head_before.as_deref(),
            },
            &mut live.base,
        ),
    }
    live.base
}

/// Main and Locked outrank the live-evidence flow: stamp `live.base`
/// in place and return true when either applies.
fn apply_main_or_locked(runner: &GitRunner, ctx: &RepoCtx<'_>, live: &mut LiveEntry<'_>) -> bool {
    if live.is_main {
        let dirty = status_dirty(runner, Path::new(&live.entry.path), ctx.safe);
        live.base.classification = WorktreeClassification::Main;
        live.base.reason_codes = vec!["main_worktree".to_string()];
        push_state_codes(&mut live.base, live.entry, dirty);
        return true;
    }
    if live.entry.locked.is_some() {
        let dirty = status_dirty(runner, Path::new(&live.entry.path), ctx.safe);
        live.base.classification = WorktreeClassification::Locked;
        live.base.reason_codes = vec!["locked".to_string()];
        if dirty == Some(true) {
            live.base.reason_codes.push("dirty_worktree".to_string());
        }
        return true;
    }
    false
}

/// Bundled inputs for classifying one clean linked entry.
struct CleanCheck<'a> {
    runner: &'a GitRunner,
    ctx: &'a RepoCtx<'a>,
    entry: &'a PorcelainWorktree,
    head_before: Option<&'a str>,
}

/// Clean linked entry: only combine status with merge evidence when the
/// porcelain HEAD, the pre-status HEAD, and the post-status HEAD all
/// agree — any drift is incomplete evidence (`Uncertain`).
fn classify_clean(check: CleanCheck<'_>, base: &mut WorktreeRecord) {
    let head_after = fresh_head(check.runner, Path::new(&check.entry.path), check.ctx.safe);
    let evidence = HeadEvidence {
        recorded: check.entry.head.as_deref(),
        before_status: check.head_before,
        after_status: head_after.as_deref(),
    };
    if !head_evidence_consistent(evidence) {
        base.classification = WorktreeClassification::Uncertain;
        base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        return;
    }
    apply_merge_evidence(check.runner, check.ctx, check.entry, base);
}

/// The three HEAD observations that must agree before merge evidence
/// may be combined with a clean status.
struct HeadEvidence<'a> {
    recorded: Option<&'a str>,
    before_status: Option<&'a str>,
    after_status: Option<&'a str>,
}

fn head_evidence_consistent(evidence: HeadEvidence<'_>) -> bool {
    let HeadEvidence {
        recorded,
        before_status,
        after_status,
    } = evidence;
    matches!(
        (recorded, before_status, after_status),
        (Some(a), Some(b), Some(c)) if a == b && b == c
    )
}

/// Freshly resolved HEAD of one worktree checkout, validated hex-only.
fn fresh_head(runner: &GitRunner, cwd: &Path, safe: &[&Path]) -> Option<String> {
    verified_reference_head(runner, cwd, safe, "HEAD")
}

fn push_state_codes(base: &mut WorktreeRecord, entry: &PorcelainWorktree, dirty: Option<bool>) {
    if entry.locked.is_some() {
        base.reason_codes.push("locked".to_string());
    }
    if dirty == Some(true) {
        base.reason_codes.push("dirty_worktree".to_string());
    }
}

/// Clean linked entry: decide SafeMerged / LikelyMerged / Uncertain
/// from ancestor + patch-equivalence evidence. Never guesses Safe.
fn apply_merge_evidence(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    base: &mut WorktreeRecord,
) {
    let (Some(head), Some(default_head)) = (entry.head.as_deref(), ctx.default_head) else {
        base.classification = WorktreeClassification::Uncertain;
        base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        return;
    };
    let query = MergeQuery {
        cwd: Path::new(&entry.path),
        safe: ctx.safe,
        head,
        default_head,
    };
    match merge_evidence(runner, &query) {
        MergeEvidence::Ancestor => {
            base.classification = WorktreeClassification::SafeMerged;
            base.reason_codes = vec!["branch_merged_into_default".to_string()];
            if entry.detached {
                base.reason_codes.push("detached_head".to_string());
            }
        }
        MergeEvidence::PatchEquivalent => {
            base.classification = WorktreeClassification::LikelyMerged;
            base.reason_codes = vec!["patch_equivalent_commits".to_string()];
        }
        MergeEvidence::Unmerged => {
            base.classification = WorktreeClassification::Uncertain;
            base.reason_codes = vec!["unmerged_commits".to_string()];
        }
        MergeEvidence::Incomplete => {
            base.classification = WorktreeClassification::Uncertain;
            base.reason_codes = vec!["merge_evidence_incomplete".to_string()];
        }
    }
}

/// Bundled inputs for the merge-evidence Git queries.
struct MergeQuery<'a> {
    cwd: &'a Path,
    safe: &'a [&'a Path],
    head: &'a str,
    default_head: &'a str,
}

/// `merge-base --is-ancestor` then, only on a definite "not ancestor",
/// `cherry` patch-equivalence. Both object ids were validated as
/// hex-only by the parser before reaching argv.
fn merge_evidence(runner: &GitRunner, query: &MergeQuery<'_>) -> MergeEvidence {
    let ancestor = runner.run(
        query.cwd,
        query.safe,
        &[
            "merge-base",
            "--is-ancestor",
            query.head,
            query.default_head,
        ],
    );
    if ancestor.spawn_failed {
        return MergeEvidence::Incomplete;
    }
    if ancestor.timed_out {
        return MergeEvidence::Incomplete;
    }
    match ancestor.status {
        Some(0) => MergeEvidence::Ancestor,
        Some(1) => cherry_evidence(runner, query),
        _ => MergeEvidence::Incomplete,
    }
}

fn cherry_evidence(runner: &GitRunner, query: &MergeQuery<'_>) -> MergeEvidence {
    let out = runner.run(
        query.cwd,
        query.safe,
        &["cherry", query.default_head, query.head],
    );
    if output_failure(&out).is_some() {
        return MergeEvidence::Incomplete;
    }
    if cherry_all_equivalent(&out.stdout) {
        MergeEvidence::PatchEquivalent
    } else {
        MergeEvidence::Unmerged
    }
}

/// Default-branch HEAD, resolved independently of any worktree's
/// checkout: the first porcelain entry is the main WORKTREE, not the
/// default branch — when it sits on an unmerged feature branch, using
/// its HEAD would bless that tip as merged. Resolution order:
/// `refs/remotes/origin/HEAD` symref (local branch, else the remote
/// ref), bare-repository `HEAD` symref, then verified local
/// `main`/`master`. The `main`/`master` fallback applies only when no
/// origin symref names a default at all: a default that `origin/HEAD`
/// names but Git cannot resolve (unusable name, missing ref) is known
/// evidence gone missing, never licence to guess an unrelated branch.
/// `None` (indeterminate) means incomplete evidence: merge
/// classifications stay `Uncertain`, never guessed safe.
fn default_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    info: &RepoInfo,
) -> Option<String> {
    match origin_default_head(runner, candidate, safe) {
        OriginDefault::Resolved(head) => return Some(head),
        OriginDefault::KnownUnresolvable => return None,
        OriginDefault::Absent => {}
    }
    if let Some(head) = bare_default_head(runner, candidate, safe, info) {
        return Some(head);
    }
    verified_main_or_master_head(runner, candidate, safe)
}

/// Outcome of resolving the default branch via `refs/remotes/origin/HEAD`.
enum OriginDefault {
    /// The symref named a branch that verified against Git.
    Resolved(String),
    /// A default may exist but cannot be established: the query timed
    /// out, was truncated, could not spawn, failed unexpectedly, or
    /// named a default this resolver cannot verify (unusable name, or
    /// neither the local nor the remote-tracking ref verifies). Fail
    /// closed to `Uncertain`; never a licence to fall back to `main`.
    KnownUnresolvable,
    /// `symbolic-ref -q` completed cleanly with exit 1: no origin
    /// symref names a default, so fallbacks still apply. This is the
    /// ONLY absence outcome.
    Absent,
}

/// Bare repositories only: the branch named by the bare gitdir's `HEAD`
/// symref, verified against Git. `None` for non-bare candidates (the
/// symref step is skipped entirely) or when no branch verifies.
fn bare_default_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    info: &RepoInfo,
) -> Option<String> {
    if !info.is_bare {
        return None;
    }
    let branch = head_symref_branch(&info.common_dir)?;
    verified_reference_head(runner, candidate, safe, &format!("refs/heads/{branch}"))
}

/// Verified local `main`, else verified local `master`, else `None`.
fn verified_main_or_master_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
) -> Option<String> {
    for reference in ["refs/heads/main", "refs/heads/master"] {
        if let Some(head) = verified_reference_head(runner, candidate, safe, reference) {
            return Some(head);
        }
    }
    None
}

/// Default HEAD via `refs/remotes/origin/HEAD` (no fetch): the symref
/// names the remote default branch; prefer the local branch of that
/// name, else resolve the remote-tracking ref itself. A symref that
/// names a default this resolver cannot verify is
/// `KnownUnresolvable`, never a cue to fall back to `main`/`master`.
fn origin_default_head(runner: &GitRunner, candidate: &Path, safe: &[&Path]) -> OriginDefault {
    let out = runner.run(
        candidate,
        safe,
        &["symbolic-ref", "-q", "refs/remotes/origin/HEAD"],
    );
    if out.spawn_failed || out.timed_out || out.truncated {
        return OriginDefault::KnownUnresolvable;
    }
    match out.status {
        Some(1) => return OriginDefault::Absent,
        Some(0) => {}
        _ => return OriginDefault::KnownUnresolvable,
    }
    let Some(target) = exact_first_line(&out.stdout).filter(|l| !l.is_empty()) else {
        return OriginDefault::KnownUnresolvable;
    };
    let Some(name) = target.strip_prefix("refs/remotes/origin/") else {
        return OriginDefault::KnownUnresolvable;
    };
    if !valid_default_branch_name(name) {
        return OriginDefault::KnownUnresolvable;
    }
    let resolved = verified_reference_head(runner, candidate, safe, &format!("refs/heads/{name}"))
        .or_else(|| verified_reference_head(runner, candidate, safe, &target));
    resolved.map_or(OriginDefault::KnownUnresolvable, OriginDefault::Resolved)
}

/// First line of `bytes` with only the CR/LF terminator removed: ref
/// names may end in characters a whitespace trim would eat (Git
/// permits a trailing U+00A0), so the exact ref must be preserved.
fn exact_first_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .next()
        .map(str::to_string)
}

/// Branch named by a bare gitdir's `HEAD` symref (`ref: refs/heads/x`),
/// read-only and size-capped; a detached or malformed HEAD is `None`.
fn head_symref_branch(common_dir: &str) -> Option<String> {
    let head = Path::new(common_dir).join("HEAD");
    let meta = std::fs::symlink_metadata(&head).ok()?;
    let is_link = meta.file_type().is_symlink();
    let is_regular_file = meta.is_file();
    let is_oversized = meta.len() > MAX_METADATA_FILE_BYTES;
    if is_link {
        return None;
    }
    if !is_regular_file {
        return None;
    }
    if is_oversized {
        return None;
    }
    let text = read_bounded_text(&head, MAX_METADATA_FILE_BYTES)?;
    // Strip only the line terminator and the separator space after
    // `ref:`: a trailing U+00A0 is part of the exact branch name.
    let line = text.lines().next()?;
    let target = line.strip_prefix("ref:")?.trim_start_matches(' ');
    let name = target.strip_prefix("refs/heads/")?;
    valid_default_branch_name(name).then(|| name.to_string())
}

/// Bytes `git-check-ref-format` forbids anywhere in a refname, besides
/// the controls/space/DEL excluded by the range test in
/// `valid_default_branch_name`.
const FORBIDDEN_REF_BYTES: &[u8] = b"~^:?*[\\";

/// Branch-name validity for names feeding ref construction, following
/// `git-check-ref-format`: slash-separated non-empty components, no
/// `..` or `@{` sequences, no ASCII control characters, space, or
/// `~ ^ : ? * [ \`, not the single character `@`, bounded length.
/// Everything else Git permits (including `+`) is accepted; anything
/// failing a rule is indeterminate, never resolved by guessing.
fn valid_default_branch_name(name: &str) -> bool {
    let nonempty = !name.is_empty();
    let bounded = name.len() <= 256;
    let not_single_at = name != "@";
    let no_double_dot = !name.contains("..");
    let no_at_brace = !name.contains("@{");
    let charset_ok = name
        .bytes()
        .all(|b| b > b' ' && b != 0x7f && !FORBIDDEN_REF_BYTES.contains(&b));
    let segments_ok = name.split('/').all(valid_branch_segment);
    [
        nonempty,
        bounded,
        not_single_at,
        no_double_dot,
        no_at_brace,
        charset_ok,
        segments_ok,
    ]
    .iter()
    .all(|check| *check)
}

fn valid_branch_segment(segment: &str) -> bool {
    let nonempty = !segment.is_empty();
    let no_leading_dot = !segment.starts_with('.');
    let no_leading_dash = !segment.starts_with('-');
    let no_trailing_dot = !segment.ends_with('.');
    let no_lock_suffix = !segment.ends_with(".lock");
    [
        nonempty,
        no_leading_dot,
        no_leading_dash,
        no_trailing_dot,
        no_lock_suffix,
    ]
    .iter()
    .all(|check| *check)
}

/// Verified HEAD object id for one ref, when Git resolves it cleanly.
fn verified_reference_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    reference: &str,
) -> Option<String> {
    let out = runner.run(candidate, safe, &["rev-parse", "--verify", "-q", reference]);
    if out.truncated || out.status != Some(0) {
        return None;
    }
    output_lines(&out.stdout)
        .first()
        .and_then(|l| valid_object_id(l))
}

/// `status --porcelain=v1 -z` dirtiness: `Some(true)` dirty,
/// `Some(false)` clean, `None` when the query itself failed.
/// `--ignore-submodules=none` overrides repository ignore-all config
/// (`submodule.<name>.ignore=all` / `diff.ignoreSubmodules=all`) that
/// would otherwise hide dirty submodule content behind a clean status.
fn status_dirty(runner: &GitRunner, cwd: &Path, safe: &[&Path]) -> Option<bool> {
    let out = runner.run(
        cwd,
        safe,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--ignore-submodules=none",
        ],
    );
    if output_failure(&out).is_some() {
        return None;
    }
    Some(!out.stdout.iter().all(|b| *b == 0))
}

/// Whether this entry's gitdir lives under `.git/modules/`. The main
/// entry's gitdir is the common dir itself; linked entries resolve
/// their `.git` file.
fn is_submodule_entry(entry: &PorcelainWorktree, is_main: bool, common_dir: &str) -> bool {
    let gitdir = if is_main {
        PathBuf::from(common_dir)
    } else {
        match dot_git_gitdir(&Path::new(&entry.path).join(".git")) {
            Some(p) => p,
            None => return false,
        }
    };
    gitdir_is_submodule(&gitdir)
}

/// True when a gitdir path contains a `.git` segment immediately
/// followed by `modules` (the submodule gitdir layout).
fn gitdir_is_submodule(gitdir: &Path) -> bool {
    let segments: Vec<String> = gitdir
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    segments
        .windows(2)
        .any(|w| w[0] == ".git" && w[1] == "modules")
}

/// One `<common-dir>/worktrees/<id>` administrative directory.
struct AdminDir {
    /// Normalized checked-out worktree path the admin entry points at,
    /// or `None` when the pointer is unreadable within the bound
    /// (unknown target: never proven prunable residue).
    target_worktree: Option<String>,
    /// Total bytes under the admin directory.
    size_bytes: u64,
    /// False when the admin size traversal was partial (capped/errors).
    size_complete: bool,
}

fn scan_admin_dirs(common_dir: &str) -> Vec<AdminDir> {
    let base = Path::new(common_dir).join("worktrees");
    let Ok(entries) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.metadata().map(|m| m.is_dir()).unwrap_or(false))
        .map(|e| admin_dir_of(e.path()))
        .collect()
}

fn admin_dir_of(dir: PathBuf) -> AdminDir {
    let target_worktree = admin_target_worktree(&dir);
    let measured = measure_size(&dir);
    AdminDir {
        size_bytes: measured.bytes,
        size_complete: measured.complete,
        target_worktree,
    }
}

/// Normalized checked-out worktree the admin `gitdir` file points at
/// (its parent), or `None` when the pointer cannot be read within the
/// bound — an unknown target, never proven residue. Relative pointers
/// (`worktree add --relative-paths`) resolve against the admin dir;
/// absolute pointers are unchanged.
fn admin_target_worktree(dir: &Path) -> Option<String> {
    let text = read_bounded_text(&dir.join("gitdir"), MAX_METADATA_FILE_BYTES)?;
    let gitfile = text.lines().next()?.trim();
    if gitfile.is_empty() {
        return None;
    }
    let target = Path::new(gitfile);
    let resolved = if target.is_absolute() {
        target.to_path_buf()
    } else {
        dir.join(target)
    };
    normalize_dots(&resolved)
        .parent()
        .map(|p| norm(&p.to_string_lossy()))
}

/// Orphaned admin directories (no porcelain worktree claims them) are
/// prunable residue reported as their own records.
fn push_orphan_admin_records(
    entries: &[PorcelainWorktree],
    admins: &[AdminDir],
    repository_path: &str,
    records: &mut Vec<WorktreeRecord>,
) {
    let claimed: HashSet<String> = entries.iter().map(|e| norm(&e.path)).collect();
    for admin in admins {
        // An admin entry whose target could not be read (oversized or
        // unreadable `gitdir`) is unknown evidence: its bytes are never
        // proven prunable residue. Only a successfully resolved target
        // that no listed worktree claims is orphaned residue.
        let Some(target) = admin.target_worktree.as_deref() else {
            continue;
        };
        if claimed.contains(target) {
            continue;
        }
        records.push(WorktreeRecord {
            repository_path: repository_path.to_string(),
            worktree_path: target.to_string(),
            branch: None,
            classification: WorktreeClassification::Prunable,
            reason_codes: vec!["orphaned_admin_metadata".to_string()],
            size_bytes: 0,
            prunable_residue_bytes: admin.size_bytes,
            size_complete: admin.size_complete,
        });
    }
}

/// One size measurement: byte total plus whether the traversal was
/// complete. Partial traversals (entry cap reached, unreadable
/// directory, entry/metadata errors) report `complete: false` so the
/// total is never presented as a finished measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SizeMeasure {
    bytes: u64,
    complete: bool,
}

/// Checked-out content size: iterative walk summing regular-file
/// lengths, excluding every `.git` entry at any depth (shared object
/// store / repository metadata), never following link points.
fn measure_size(root: &Path) -> SizeMeasure {
    let mut total: u64 = 0;
    let mut complete = true;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            complete = false;
            continue;
        };
        for entry in entries {
            match entry {
                Ok(entry) => {
                    complete &= add_entry_size(&entry, &mut stack, &mut total, &mut visited)
                }
                Err(_) => complete = false,
            }
            if !complete {
                return SizeMeasure {
                    bytes: total,
                    complete,
                };
            }
        }
    }
    SizeMeasure {
        bytes: total,
        complete,
    }
}

/// Add one entry's size; false when the entry cap is hit or the entry
/// cannot be sized (its bytes are then missing from the total).
fn add_entry_size(
    entry: &std::fs::DirEntry,
    stack: &mut Vec<PathBuf>,
    total: &mut u64,
    visited: &mut usize,
) -> bool {
    *visited += 1;
    if *visited > MAX_SIZE_ENTRIES {
        return false;
    }
    let (size, complete) = entry_size(entry, stack);
    *total += size;
    complete
}

fn entry_size(entry: &std::fs::DirEntry, stack: &mut Vec<PathBuf>) -> (u64, bool) {
    let name = entry.file_name();
    if name.eq_ignore_ascii_case(".git") {
        return (0, true);
    }
    let Ok(file_type) = entry.file_type() else {
        return (0, false);
    };
    if file_type.is_symlink() {
        return (0, true);
    }
    if file_type.is_dir() {
        stack.push(entry.path());
        (0, true)
    } else if file_type.is_file() {
        match entry.metadata() {
            Ok(meta) => (meta.len(), true),
            Err(_) => (0, false),
        }
    } else {
        (0, true)
    }
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_worktrees::GitInspectionConfig;

    fn head_evidence<'a>(
        recorded: Option<&'a str>,
        before_status: Option<&'a str>,
        after_status: Option<&'a str>,
    ) -> HeadEvidence<'a> {
        HeadEvidence {
            recorded,
            before_status,
            after_status,
        }
    }

    #[test]
    fn head_evidence_requires_all_three_heads_to_agree() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        assert!(head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&a),
            Some(&a)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&b),
            Some(&b)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            Some(&a),
            Some(&b)
        )));
        assert!(!head_evidence_consistent(head_evidence(
            Some(&a),
            None,
            Some(&a)
        )));
        assert!(!head_evidence_consistent(head_evidence(None, None, None)));
    }

    #[test]
    fn measure_size_flags_missing_root_incomplete() {
        let missing = std::env::temp_dir().join("sweeper-no-such-size-root-196");
        let measured = measure_size(&missing);
        assert_eq!(measured.bytes, 0);
        assert!(!measured.complete, "unreadable root must be partial");
    }

    #[test]
    fn valid_default_branch_name_follows_git_ref_format_rules() {
        // Legal per git-check-ref-format (including `+` and other
        // punctuation Git permits): must resolve, never fall back.
        for legal in [
            "main",
            "release+1",
            "feat/login-fix",
            "v1.2.3",
            "under_score",
            "with(paren)",
            "semi;colon",
            "eq=sign",
            "at@sign",
            "dollar$sign",
            "percent%sign",
            "bang!sign",
            "hash#sign",
            "apos'sign",
            "brace}sign",
            "comma,sign",
            "amp&sign",
        ] {
            assert!(valid_default_branch_name(legal), "legal name: {legal}");
        }
        // Forbidden by git-check-ref-format (and the conservative
        // leading-dash rule): rejected, keeping evidence Uncertain.
        for illegal in [
            "",
            "@",
            "bad..name",
            "has space",
            "tilde~x",
            "caret^x",
            "colon:x",
            "question?x",
            "star*x",
            "bracket[x",
            "back\\slash",
            ".leadingdot",
            "-leadingdash",
            "seg/-dash",
            "seg/.dot",
            "trailingdot.",
            "seg.",
            "x.lock",
            "seg/x.lock",
            "a@{b}",
            "a//b",
            "/leading",
            "trailing/",
            "ctrl\u{1}x",
            "del\u{7f}x",
        ] {
            assert!(
                !valid_default_branch_name(illegal),
                "illegal name: {illegal:?}"
            );
        }
        assert!(!valid_default_branch_name(&"x".repeat(257)));
    }

    #[test]
    fn lf_padded_dotgit_pointer_resolves_existing_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("real-gitdir");
        std::fs::create_dir_all(&target).expect("target");
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).expect("wt");
        let mut content = format!("gitdir: {}\n", target.display());
        content.push_str(&"\n".repeat(4096));
        std::fs::write(wt.join(".git"), content).expect("write .git");
        assert_eq!(
            dot_git_gitdir(&wt.join(".git")),
            Some(normalize_dots(&target))
        );
        assert!(
            broken_dotgit_record(&wt).is_none(),
            "4130-byte LF-padded pointer accepted by Git must not classify Broken"
        );
    }

    #[test]
    fn lf_padded_admin_gitdir_target_is_known() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).expect("wt");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        let mut content = format!("{}/.git\n", wt.display());
        content.push_str(&"\n".repeat(4096));
        std::fs::write(admin.join("gitdir"), content).expect("gitdir");
        let parsed = admin_dir_of(admin);
        assert_eq!(
            parsed.target_worktree.as_deref(),
            Some(norm(&wt.to_string_lossy()).as_str())
        );
    }

    #[test]
    fn relative_admin_gitdir_resolves_against_admin_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wt = dir.path().join("w");
        std::fs::create_dir_all(&wt).expect("wt");
        let admin = dir
            .path()
            .join("repo")
            .join(".git")
            .join("worktrees")
            .join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        std::fs::write(admin.join("gitdir"), "../../../../w/.git\n").expect("gitdir");
        let parsed = admin_dir_of(admin);
        assert_eq!(
            parsed.target_worktree.as_deref(),
            Some(norm(&wt.to_string_lossy()).as_str())
        );
    }

    #[test]
    fn oversized_admin_gitdir_is_not_counted_as_prunable_residue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let admin = dir.path().join("worktrees").join("id1");
        std::fs::create_dir_all(&admin).expect("admin");
        let gitdir = admin.join("gitdir");
        std::fs::write(&gitdir, format!("{}/.git\n", dir.path().display())).expect("gitdir");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&gitdir)
            .expect("open gitdir");
        file.set_len(1024 * 1024 + 1).expect("grow past cap");
        drop(file);
        let parsed = admin_dir_of(admin);
        let mut records = Vec::new();
        push_orphan_admin_records(&[], &[parsed], "repo", &mut records);
        assert!(
            records.is_empty(),
            "unknown admin target must not be reported as proven prunable residue: {records:?}"
        );
    }

    #[test]
    fn origin_default_head_spawn_failure_is_unresolvable_not_absent() {
        let config = GitInspectionConfig {
            git_executable: PathBuf::from("definitely-not-a-real-git-binary-xyz"),
            ..GitInspectionConfig::default()
        };
        let runner = GitRunner::new(&config);
        let dir = tempfile::tempdir().expect("tempdir");
        let result = origin_default_head(&runner, dir.path(), &[dir.path()]);
        assert!(
            matches!(result, OriginDefault::KnownUnresolvable),
            "spawn failure must be indeterminate, never Absent (fallback to main)"
        );
    }

    #[test]
    fn origin_head_nbsp_default_resolves_to_itself_not_main() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).expect("repo");
        let git_out = |args: &[&str]| {
            let out = setup_git_command(&repo, args)
                .output()
                .expect("spawn setup git");
            assert!(
                out.status.success(),
                "setup git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git_out(&["init", "-q", "-b", "main", "."]);
        git_out(&["config", "user.email", "tests@example.invalid"]);
        git_out(&["config", "user.name", "Sweeper Tests"]);
        std::fs::write(repo.join("a.txt"), "a\n").expect("a");
        git_out(&["add", "."]);
        git_out(&["commit", "-q", "-m", "base"]);
        let nbsp_branch = "main\u{a0}";
        git_out(&["branch", nbsp_branch]);
        std::fs::write(repo.join("b.txt"), "b\n").expect("b");
        git_out(&["add", "."]);
        git_out(&["commit", "-q", "-m", "advance main"]);
        let nbsp_head = git_out(&["rev-parse", nbsp_branch]);
        let main_head = git_out(&["rev-parse", "main"]);
        assert_ne!(nbsp_head, main_head);
        git_out(&[
            "update-ref",
            &format!("refs/remotes/origin/{nbsp_branch}"),
            nbsp_branch,
        ]);
        git_out(&[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            &format!("refs/remotes/origin/{nbsp_branch}"),
        ]);
        let runner = GitRunner::new(&GitInspectionConfig::default());
        let result = origin_default_head(&runner, &repo, &[&repo]);
        match result {
            OriginDefault::Resolved(head) => {
                assert_eq!(head, nbsp_head, "NBSP default must resolve to itself")
            }
            OriginDefault::Absent => panic!("known NBSP default must not be Absent"),
            OriginDefault::KnownUnresolvable => {
                panic!("known NBSP default must resolve, not KnownUnresolvable")
            }
        }
    }

    fn setup_git_command(dir: &Path, args: &[&str]) -> std::process::Command {
        let mut cmd = std::process::Command::new("git");
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_NAMESPACE",
            "GIT_PREFIX",
            "GIT_CEILING_DIRECTORIES",
        ] {
            cmd.env_remove(var);
        }
        cmd.current_dir(dir).args(args);
        cmd
    }

    #[test]
    fn bare_head_symref_preserves_trailing_nbsp_branch() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("HEAD"), "ref: refs/heads/main\u{a0}\n").expect("HEAD");
        assert_eq!(
            head_symref_branch(&dir.path().to_string_lossy()),
            Some("main\u{a0}".to_string())
        );
    }

    #[test]
    fn measure_size_counts_files_and_excludes_git() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("a.txt"), b"12345").expect("write a");
        std::fs::create_dir_all(dir.path().join(".git")).expect("git dir");
        std::fs::write(dir.path().join(".git").join("obj"), b"123456789").expect("write obj");
        let measured = measure_size(dir.path());
        assert_eq!(measured.bytes, 5);
        assert!(measured.complete);
    }
}
