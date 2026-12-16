//! Per-entry classification: precedence application, live dirty/lock
//! evidence, and merge-evidence queries (ancestor / patch-equivalence).
//! Split from `discover.rs` (#196 round 9); behavior unchanged.

use std::path::{Path, PathBuf};

use super::super::parse::{
    cherry_all_equivalent, output_lines, valid_object_id, PorcelainWorktree,
};
use super::super::runner::GitRunner;
use super::super::{WorktreeClassification, WorktreeRecord};
use super::admin::residue_for_prunable;
use super::default_branch::{fresh_head, valid_default_branch_name};
use super::inspect::{output_failure, RepoCtx};
use super::metadata::{dot_git_gitdir, normalize_dots, read_bounded_text, MAX_METADATA_FILE_BYTES};
use super::size::measure_size;
use super::{display, norm};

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
pub(super) fn classify_entry(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    is_main: bool,
) -> WorktreeRecord {
    let base = WorktreeRecord {
        repository_path: ctx.repository_path.to_string(),
        worktree_path: entry.path.clone(),
        branch: entry.branch.clone(),
        head_oid: None,
        classification: WorktreeClassification::Uncertain,
        reason_codes: Vec::new(),
        size_bytes: 0,
        prunable_residue_bytes: 0,
        size_complete: true,
        prunable_residue_complete: true,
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
    if let Some(gitdir) = submodule_gitdir(entry, is_main, ctx.common_dir) {
        return submodule_record(entry, base, &gitdir);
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

/// Record for a submodule entry: `worktree_path` and size describe
/// the submodule CHECKOUT, never its gitdir. Porcelain reports the
/// gitdir itself as the main entry's path for a submodule
/// (`outer/.git/modules/sub`), whose `objects/`/`config` would
/// otherwise be measured as checkout content; such an entry is
/// resolved through the gitdir's recorded `core.worktree`. When the
/// checkout cannot be resolved to an existing non-link directory,
/// the size is an incomplete zero — gitdir bytes are never reported
/// as checkout size.
fn submodule_record(
    entry: &PorcelainWorktree,
    base: WorktreeRecord,
    gitdir: &Path,
) -> WorktreeRecord {
    match submodule_checkout(entry, gitdir) {
        Some(checkout) => {
            let measured = measure_size(&checkout);
            WorktreeRecord {
                worktree_path: display(&checkout),
                classification: WorktreeClassification::SubmoduleNested,
                reason_codes: vec!["submodule_gitdir".to_string()],
                size_bytes: measured.bytes,
                size_complete: measured.complete,
                ..base
            }
        }
        None => WorktreeRecord {
            classification: WorktreeClassification::SubmoduleNested,
            reason_codes: vec!["submodule_gitdir".to_string()],
            size_bytes: 0,
            size_complete: false,
            ..base
        },
    }
}

/// The submodule checkout directory for an entry. Linked submodule
/// worktrees report their real checkout in porcelain already; only
/// the main entry (whose porcelain path IS the gitdir) needs
/// resolution via the gitdir's `core.worktree` config, validated as
/// an existing non-link directory.
fn submodule_checkout(entry: &PorcelainWorktree, gitdir: &Path) -> Option<PathBuf> {
    if norm(&entry.path) != norm(&gitdir.to_string_lossy()) {
        return Some(PathBuf::from(&entry.path));
    }
    let worktree = core_worktree(gitdir)?;
    let joined = if worktree.is_absolute() {
        worktree
    } else {
        gitdir.join(worktree)
    };
    let resolved = normalize_dots(&joined);
    let meta = std::fs::symlink_metadata(&resolved).ok()?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        Some(resolved)
    } else {
        None
    }
}

/// `core.worktree` from a gitdir's `config` file (bounded read), the
/// last value winning; `None` when absent or unreadable.
fn core_worktree(gitdir: &Path) -> Option<PathBuf> {
    let text = read_bounded_text(&gitdir.join("config"), MAX_METADATA_FILE_BYTES)?;
    let scan = text.lines().fold(CoreScan::default(), CoreScan::step);
    scan.worktree
}

/// Line-by-line `[core]` scan state for `core_worktree`: section
/// tracking plus the last parsed `worktree` value seen in `[core]`.
#[derive(Default)]
struct CoreScan {
    in_core: bool,
    worktree: Option<PathBuf>,
}

impl CoreScan {
    /// Advance the scan by one config line: a section header resets
    /// the in-core flag, a `worktree` key inside `[core]` replaces
    /// the candidate value, and every other line is inert.
    fn step(mut self, raw: &str) -> Self {
        let line = raw.trim();
        if line.starts_with('[') {
            self.in_core = is_core_section_header(line);
            return self;
        }
        if let Some(parsed) = core_worktree_value(line, self.in_core) {
            self.worktree = Some(parsed);
        }
        self
    }
}

/// Parsed `worktree` value of one config line, when the line is a
/// `worktree` key inside `[core]` with a parseable value.
fn core_worktree_value(line: &str, in_core: bool) -> Option<PathBuf> {
    if !in_core {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    if !key.trim().eq_ignore_ascii_case("worktree") {
        return None;
    }
    config_value(value).map(PathBuf::from)
}

/// True for a `[core]` section header (no subsection).
fn is_core_section_header(line: &str) -> bool {
    let inner = line.trim_start_matches('[').trim();
    let name: String = inner
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.')
        .collect();
    let rest = inner[name.len()..].trim_start();
    name.eq_ignore_ascii_case("core") && (rest.is_empty() || rest.starts_with(']'))
}

/// Config value parsed per Git's value rules: quoted and unquoted
/// segments concatenate (`"../../../s"ub` is `../../../sub`),
/// unquoted leading/trailing whitespace is dropped, and a
/// whitespace-preceded `#`/`;` starts a comment. Escapes are honored
/// only inside quotes (`\n`, `\t`, `\b`, `\\`, `\"`); anything else —
/// unterminated quote, unknown escape, or a backslash outside quotes
/// — fails closed (`None`) rather than guessing a path from an
/// ambiguous value. The caller treats `None` as an unresolvable
/// submodule checkout (incomplete zero), never a guessed directory.
fn config_value(value: &str) -> Option<String> {
    let mut out = String::new();
    let mut pending_ws = String::new();
    let mut started = false;
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                let segment = quoted_segment(&mut chars)?;
                flush_pending_ws(&mut out, &mut pending_ws, started);
                out.push_str(&segment);
                started = true;
            }
            '\\' => return None,
            '#' | ';' if pending_ws.is_empty() && !started => return Some(out),
            '#' | ';' if !pending_ws.is_empty() => return Some(out),
            ' ' | '\t' => pending_ws.push(c),
            other => {
                flush_pending_ws(&mut out, &mut pending_ws, started);
                out.push(other);
                started = true;
            }
        }
    }
    Some(out)
}

/// Flush buffered unquoted whitespace that turned out to be internal
/// (a value character or quoted segment followed it); leading
/// whitespace before the first segment is dropped. Trailing buffered
/// whitespace is never flushed, which trims the value.
fn flush_pending_ws(out: &mut String, pending_ws: &mut String, started: bool) {
    if started {
        out.push_str(pending_ws);
    }
    pending_ws.clear();
}

/// One double-quoted segment (opening quote already consumed), with
/// Git escapes undone; `None` when unterminated or escaping unknown.
fn quoted_segment(chars: &mut std::str::Chars<'_>) -> Option<String> {
    let mut segment = String::new();
    loop {
        match chars.next()? {
            '"' => return Some(segment),
            '\\' => segment.push(escaped_char(chars.next()?)?),
            other => segment.push(other),
        }
    }
}

/// Git's quoted-config escapes; any other escaped char is unresolvable.
fn escaped_char(c: char) -> Option<char> {
    match c {
        'n' => Some('\n'),
        't' => Some('\t'),
        'b' => Some('\u{8}'),
        '\\' => Some('\\'),
        '"' => Some('"'),
        _ => None,
    }
}

fn prunable_record(
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    mut base: WorktreeRecord,
) -> WorktreeRecord {
    base.classification = WorktreeClassification::Prunable;
    // `prunable` alone does not mean the checkout is missing: Git
    // also reports it when only the checkout's `.git` file was
    // removed (the admin gitdir then points at a non-existent
    // location) while the directory and its files remain. A present
    // checkout is measured like any other content (a link-point
    // root measures incomplete, never through the link); only a
    // genuinely absent checkout reports `worktree_missing` with a
    // complete zero. Residue accounting is unchanged either way.
    match checkout_presence(&entry.path) {
        CheckoutPresence::Present => {
            let measured = measure_size(Path::new(&entry.path));
            base.reason_codes = vec!["prunable_checkout_present".to_string()];
            base.size_bytes = measured.bytes;
            base.size_complete = measured.complete;
        }
        CheckoutPresence::Missing => {
            base.reason_codes = vec!["worktree_missing".to_string()];
            base.size_bytes = 0;
            // Checked-out zero is complete (the directory is gone);
            // residue completeness is reported separately via the
            // admin interface, so an unknown-target admin marks only
            // the residue incomplete.
            base.size_complete = true;
        }
        CheckoutPresence::Unknown => {
            // Metadata was inaccessible (e.g. EACCES on the parent):
            // absence is unproven, so this is an incomplete zero and
            // never a complete `worktree_missing`.
            base.reason_codes = vec!["checkout_evidence_incomplete".to_string()];
            base.size_bytes = 0;
            base.size_complete = false;
        }
    }
    let residue = residue_for_prunable(&entry.path, ctx.admins, ctx.admin_scan_complete);
    base.prunable_residue_bytes = residue.bytes;
    base.prunable_residue_complete = residue.complete;
    base
}

/// What lexical metadata proves about a prunable checkout path.
/// Only `Missing` is proven absence (a complete zero); an access
/// error such as `EACCES` on an existing parent stays `Unknown` —
/// Git may still list the entry as prunable, but the checkout's
/// existence is unproven and its size must read incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckoutPresence {
    /// Directory (or link point, whose own measurement refuses
    /// traversal) still exists.
    Present,
    /// Proven absent: `NotFound`, or metadata for a non-directory.
    Missing,
    /// Metadata inaccessible for any other reason: unproven.
    Unknown,
}

fn checkout_presence(path: &str) -> CheckoutPresence {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() || meta.file_type().is_symlink() => CheckoutPresence::Present,
        Ok(_) => CheckoutPresence::Missing,
        Err(error) => presence_for_error(error.kind()),
    }
}

/// Error-kind seam: `NotFound` is the only absence proof; every other
/// access failure (permission denied included) is unknown presence.
fn presence_for_error(kind: std::io::ErrorKind) -> CheckoutPresence {
    if kind == std::io::ErrorKind::NotFound {
        CheckoutPresence::Missing
    } else {
        CheckoutPresence::Unknown
    }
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
/// agree â€” any drift is incomplete evidence (`Uncertain`).
fn classify_clean(check: CleanCheck<'_>, base: &mut WorktreeRecord) {
    let head_after = fresh_head(check.runner, Path::new(&check.entry.path), check.ctx.safe);
    let evidence = HeadEvidence {
        recorded: check.entry.head.as_deref(),
        before_status: check.head_before,
        after_status: head_after.as_deref(),
    };
    if !head_evidence_consistent(evidence) {
        // HEAD moved during inspection: the clean status cannot be
        // paired with any single HEAD, so cleanliness itself is
        // unproven. This is BLOCKED (no sensitive key), distinct
        // from stable-clean merge_evidence_incomplete below —
        // conflating them would let a drift detected at execution
        // revalidate an approval taken on stable evidence.
        base.classification = WorktreeClassification::Uncertain;
        base.reason_codes = vec!["head_evidence_inconsistent".to_string()];
        return;
    }
    // #216: the three observations agree on one validated HEAD oid
    // (lowercase 40/64-hex from the existing plumbing); capture it as
    // the scan-time binding every clean classification (attached or
    // detached) carries into its stored item / pending snapshot.
    base.head_oid = check.entry.head.as_deref().and_then(valid_object_id);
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
            if entry.detached || entry.branch.is_none() {
                // Detached mappings are unchanged (#214): no upstream
                // query exists without a branch.
                base.reason_codes.push("detached_head".to_string());
            } else {
                // #215: pushed-proven records carry activity
                // evidence instead; unpushed/unverified stay
                // sensitive on pushed evidence alone (both
                // evidences are required for Automatic).
                let code = match pushed_evidence(runner, ctx, entry, head) {
                    PushedEvidence::Pushed => {
                        super::activity::attached_activity_code(runner, ctx, entry, head)
                    }
                    PushedEvidence::Unpushed => "unpushed_commits",
                    PushedEvidence::Unverified => "upstream_unverified",
                };
                base.reason_codes.push(code.to_string());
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

/// Pushed evidence for one attached Safe Merged HEAD (#214, ADR
/// 0006): whether HEAD is proven reachable from the branch's
/// configured upstream. Every incompleteness (no upstream configured,
/// upstream gone, invalid branch name, spawn/timeout/truncated/
/// non-zero query, unparsable object id) is `Unverified` — never
/// rounded up to pushed.
enum PushedEvidence {
    /// Upstream resolved and HEAD is ancestor-of-or-equal to it.
    Pushed,
    /// Upstream resolved and HEAD has commits not in upstream.
    Unpushed,
    /// Upstream state could not be proven either way.
    Unverified,
}

/// Resolve `<branch>@{upstream}` (validated branch name only, argv
/// array, hardened runner, never a fetch) and test HEAD ancestry
/// against the resolved upstream object id. Object ids are validated
/// hex-only before reaching any argv, exactly like merge evidence.
fn pushed_evidence(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
    head: &str,
) -> PushedEvidence {
    let Some(upstream_head) = resolved_upstream_head(runner, ctx, entry) else {
        return PushedEvidence::Unverified;
    };
    let ancestor = runner.run(
        Path::new(&entry.path),
        ctx.safe,
        &["merge-base", "--is-ancestor", head, &upstream_head],
    );
    match ancestor_outcome(&ancestor) {
        Some(true) => PushedEvidence::Pushed,
        Some(false) => PushedEvidence::Unpushed,
        None => PushedEvidence::Unverified,
    }
}

/// Resolved upstream object id for an attached entry, when the
/// branch name validates and `rev-parse --verify` completes; `None`
/// (no/gone upstream or any incompleteness) is `Unverified` upstream.
fn resolved_upstream_head(
    runner: &GitRunner,
    ctx: &RepoCtx<'_>,
    entry: &PorcelainWorktree,
) -> Option<String> {
    let branch = entry.branch.as_deref()?;
    if !valid_default_branch_name(branch) {
        return None;
    }
    let upstream_ref = format!("{branch}@{{upstream}}");
    let resolved = runner.run(
        Path::new(&entry.path),
        ctx.safe,
        &["rev-parse", "--verify", "-q", &upstream_ref],
    );
    if output_failure(&resolved).is_some() {
        return None;
    }
    output_lines(&resolved.stdout)
        .first()
        .and_then(|line| valid_object_id(line))
}

/// Ancestry verdict of one `merge-base --is-ancestor` run:
/// `Some(true)` ancestor, `Some(false)` definitely not ancestor
/// (exit 1), `None` for spawn/timeout/truncated/other statuses.
fn ancestor_outcome(out: &super::super::runner::GitOutput) -> Option<bool> {
    if out.spawn_failed {
        return None;
    }
    if out.timed_out {
        return None;
    }
    if out.truncated {
        return None;
    }
    match out.status {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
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

/// This entry's gitdir when it lives under `.git/modules/`. The main
/// entry's gitdir is the common dir itself; linked entries resolve
/// their `.git` file.
fn submodule_gitdir(entry: &PorcelainWorktree, is_main: bool, common_dir: &str) -> Option<PathBuf> {
    let gitdir = if is_main {
        PathBuf::from(common_dir)
    } else {
        dot_git_gitdir(&Path::new(&entry.path).join(".git"))?
    };
    gitdir_is_submodule(&gitdir).then_some(gitdir)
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

#[cfg(test)]
mod tests {
    use super::*;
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
    fn presence_for_error_only_not_found_proves_absence() {
        use std::io::ErrorKind;
        assert_eq!(
            presence_for_error(ErrorKind::NotFound),
            CheckoutPresence::Missing
        );
        assert_eq!(
            presence_for_error(ErrorKind::PermissionDenied),
            CheckoutPresence::Unknown,
            "EACCES on an existing parent must not read as a missing checkout"
        );
        assert_eq!(
            presence_for_error(ErrorKind::InvalidInput),
            CheckoutPresence::Unknown
        );
    }

    #[test]
    fn checkout_presence_distinguishes_existing_missing_and_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            checkout_presence(&dir.path().to_string_lossy()),
            CheckoutPresence::Present
        );
        assert_eq!(
            checkout_presence(&dir.path().join("gone").to_string_lossy()),
            CheckoutPresence::Missing
        );
        let file = dir.path().join("plain-file");
        std::fs::write(&file, b"x").expect("file");
        assert_eq!(
            checkout_presence(&file.to_string_lossy()),
            CheckoutPresence::Missing,
            "a non-directory at the checkout path is a proven absent checkout"
        );
    }

    #[test]
    fn core_worktree_reads_last_core_value_and_ignores_other_sections() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("config"),
            "[core]\n\tbare = false\n\tworktree = ../../../sub\n\
             [remote \"origin\"]\n\turl = x\n[core]\n\tWorkTree = \"../last\"\n",
        )
        .expect("config");
        assert_eq!(
            core_worktree(dir.path()),
            Some(PathBuf::from("../last")),
            "quoted, case-insensitive key; last core value wins"
        );
    }

    #[test]
    fn core_worktree_concatenated_quoted_value_resolves_whole_path() {
        // Git concatenates quoted and unquoted segments:
        // `"../../../s"ub` is `../../../sub`, never `../../../s`.
        let dir = tempfile::tempdir().expect("tempdir");
        let outer = dir.path().join("outer");
        let gitdir = outer.join(".git").join("modules").join("sub");
        std::fs::create_dir_all(&gitdir).expect("gitdir");
        // Decoy: the wrong-directory acceptance reported by review.
        std::fs::create_dir_all(outer.join("s")).expect("decoy s");
        std::fs::create_dir_all(outer.join("sub")).expect("real sub");
        std::fs::write(
            gitdir.join("config"),
            "[core]\n\tworktree = \"../../../s\"ub\n",
        )
        .expect("config");
        assert_eq!(
            core_worktree(&gitdir),
            Some(PathBuf::from("../../../sub")),
            "quoted segment followed by unquoted suffix concatenates"
        );
        let entry = PorcelainWorktree {
            path: gitdir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert_eq!(
            submodule_checkout(&entry, &gitdir),
            Some(normalize_dots(&outer.join("sub"))),
            "checkout must resolve to the real submodule dir, never the s decoy"
        );
    }

    #[test]
    fn config_value_fails_closed_on_unresolvable_escapes() {
        assert_eq!(config_value("\"unterminated"), None);
        assert_eq!(config_value("\"bad\\qescape\""), None);
        assert_eq!(config_value("..\\unquoted\\backslash"), None);
        assert_eq!(config_value("\"a\\tb\""), Some("a\tb".to_string()));
        assert_eq!(
            config_value("../sub ; trailing comment"),
            Some("../sub".to_string())
        );
        assert_eq!(
            config_value(" \"../x\" tail "),
            Some("../x tail".to_string())
        );
    }

    #[test]
    fn core_worktree_absent_when_config_missing_or_no_core_worktree() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(core_worktree(dir.path()), None);
        std::fs::write(dir.path().join("config"), "[core]\n\tbare = true\n").expect("config");
        assert_eq!(core_worktree(dir.path()), None);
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
}
