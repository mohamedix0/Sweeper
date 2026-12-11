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
        return false;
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
    if info.is_bare {
        records.push(bare_record(candidate));
        return;
    }
    if !processed_commons.insert(norm(&info.common_dir)) {
        return; // Already enumerated via this repository's porcelain list.
    }
    inspect_repository(runner, candidate, &info, records);
}

/// If `candidate/.git` is a file whose `gitdir:` target does not exist,
/// the linkage is positively broken.
fn broken_dotgit_record(candidate: &Path) -> Option<WorktreeRecord> {
    let dot_git = candidate.join(".git");
    let meta = std::fs::symlink_metadata(&dot_git).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let target = dot_git_gitdir(&dot_git)?;
    if target.exists() {
        return None;
    }
    Some(WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        classification: WorktreeClassification::Broken,
        reason_codes: vec!["broken_gitdir".to_string()],
        size_bytes: checked_out_size(candidate),
        prunable_residue_bytes: 0,
    })
}

/// Read and resolve a `.git` file's `gitdir: <path>` line (relative
/// targets resolve against the directory containing the `.git` file).
fn dot_git_gitdir(dot_git: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(dot_git).ok()?;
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
    WorktreeRecord {
        repository_path: display(candidate),
        worktree_path: display(candidate),
        branch: None,
        classification,
        reason_codes: vec![code.to_string()],
        // Broken candidates still report their checked-out content size
        // (excluding .git); Uncertain git-level failures report zero
        // rather than a guessed size.
        size_bytes: if classification == WorktreeClassification::Broken {
            checked_out_size(candidate)
        } else {
            0
        },
        prunable_residue_bytes: 0,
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
    if out.status != Some(0) {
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
    let default_head = default_head(runner, candidate, &safe, &entries);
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
        return WorktreeRecord {
            classification: WorktreeClassification::SubmoduleNested,
            reason_codes: vec!["submodule_gitdir".to_string()],
            size_bytes: checked_out_size(Path::new(&entry.path)),
            ..base
        };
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

fn prunable_record(
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    mut base: WorktreeRecord,
) -> WorktreeRecord {
    base.classification = WorktreeClassification::Prunable;
    base.reason_codes = vec!["worktree_missing".to_string()];
    base.size_bytes = 0;
    base.prunable_residue_bytes = ctx
        .admins
        .iter()
        .find(|a| a.target_worktree.as_deref() == Some(norm(&entry.path).as_str()))
        .map(|a| a.size_bytes)
        .unwrap_or(0);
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
    live: LiveEntry<'_>,
) -> WorktreeRecord {
    let LiveEntry {
        entry,
        is_main,
        mut base,
    } = live;
    base.size_bytes = checked_out_size(Path::new(&entry.path));
    let dirty = status_dirty(runner, Path::new(&entry.path), ctx.safe);
    if is_main {
        base.classification = WorktreeClassification::Main;
        base.reason_codes = vec!["main_worktree".to_string()];
        push_state_codes(&mut base, entry, dirty);
        return base;
    }
    if entry.locked.is_some() {
        base.classification = WorktreeClassification::Locked;
        base.reason_codes = vec!["locked".to_string()];
        if dirty == Some(true) {
            base.reason_codes.push("dirty_worktree".to_string());
        }
        return base;
    }
    match dirty {
        None => {
            base.classification = WorktreeClassification::Uncertain;
            base.reason_codes = vec!["status_evidence_incomplete".to_string()];
        }
        Some(true) => {
            base.classification = WorktreeClassification::Dirty;
            base.reason_codes = vec!["dirty_worktree".to_string()];
        }
        Some(false) => apply_merge_evidence(runner, ctx, entry, &mut base),
    }
    base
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

/// Default-branch HEAD: the main worktree's HEAD from porcelain, else
/// `main`/`master` verified directly. `None` means incomplete evidence.
fn default_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    entries: &[PorcelainWorktree],
) -> Option<String> {
    if let Some(head) = entries.first().and_then(|e| e.head.clone()) {
        return valid_object_id(&head);
    }
    for reference in ["refs/heads/main", "refs/heads/master"] {
        if let Some(head) = verified_reference_head(runner, candidate, safe, reference) {
            return Some(head);
        }
    }
    None
}

/// Verified HEAD object id for one ref, when Git resolves it cleanly.
fn verified_reference_head(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    reference: &str,
) -> Option<String> {
    let out = runner.run(candidate, safe, &["rev-parse", "--verify", "-q", reference]);
    if out.status != Some(0) {
        return None;
    }
    output_lines(&out.stdout)
        .first()
        .and_then(|l| valid_object_id(l))
}

/// `status --porcelain=v1 -z` dirtiness: `Some(true)` dirty,
/// `Some(false)` clean, `None` when the query itself failed.
fn status_dirty(runner: &GitRunner, cwd: &Path, safe: &[&Path]) -> Option<bool> {
    let out = runner.run(
        cwd,
        safe,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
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
    /// Admin directory path (display fallback for orphan records).
    dir: PathBuf,
    /// Normalized checked-out worktree path the admin entry points at.
    target_worktree: Option<String>,
    /// Total bytes under the admin directory.
    size_bytes: u64,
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
    // The `gitdir` file inside names "<worktree>/.git"; its parent is
    // the checked-out worktree that admin entry belongs to.
    let target_worktree = std::fs::read_to_string(dir.join("gitdir"))
        .ok()
        .and_then(|text| text.lines().next().map(|l| l.trim().to_string()))
        .and_then(|gitfile| {
            Path::new(&gitfile)
                .parent()
                .map(|p| norm(&p.to_string_lossy()))
        });
    AdminDir {
        size_bytes: checked_out_size(&dir),
        target_worktree,
        dir,
    }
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
        let claimed_admin = admin
            .target_worktree
            .as_ref()
            .map(|t| claimed.contains(t))
            .unwrap_or(false);
        if claimed_admin {
            continue;
        }
        records.push(WorktreeRecord {
            repository_path: repository_path.to_string(),
            worktree_path: admin
                .target_worktree
                .clone()
                .unwrap_or_else(|| display(&admin.dir)),
            branch: None,
            classification: WorktreeClassification::Prunable,
            reason_codes: vec!["orphaned_admin_metadata".to_string()],
            size_bytes: 0,
            prunable_residue_bytes: admin.size_bytes,
        });
    }
}

/// Checked-out content size: iterative walk summing regular-file
/// lengths, excluding every `.git` entry at any depth (shared object
/// store / repository metadata), never following link points.
fn checked_out_size(root: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        if !add_entry_sizes(entries, &mut stack, &mut total, &mut visited) {
            return total;
        }
    }
    total
}

/// Add one directory's entry sizes; false when the entry cap is hit.
fn add_entry_sizes(
    entries: std::fs::ReadDir,
    stack: &mut Vec<PathBuf>,
    total: &mut u64,
    visited: &mut usize,
) -> bool {
    for entry in entries.flatten() {
        *visited += 1;
        if *visited > MAX_SIZE_ENTRIES {
            return false;
        }
        *total += entry_size(&entry, stack);
    }
    true
}

fn entry_size(entry: &std::fs::DirEntry, stack: &mut Vec<PathBuf>) -> u64 {
    let name = entry.file_name();
    if name.eq_ignore_ascii_case(".git") {
        return 0;
    }
    let Ok(file_type) = entry.file_type() else {
        return 0;
    };
    if file_type.is_symlink() {
        return 0;
    }
    if file_type.is_dir() {
        stack.push(entry.path());
        0
    } else if file_type.is_file() {
        let Ok(meta) = entry.metadata() else { return 0 };
        meta.len()
    } else {
        0
    }
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
