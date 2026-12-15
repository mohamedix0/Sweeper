//! Default-branch resolution: `origin/HEAD` symref, bare `HEAD`
//! symref, verified local `main`/`master`, and ref-name validation.
//! Split from `discover.rs` (#196 round 9); behavior unchanged.

use std::path::Path;

use super::super::parse::{output_lines, valid_object_id};
use super::super::runner::{GitOutput, GitRunner};
use super::metadata::{read_bounded_text, MAX_METADATA_FILE_BYTES};

/// Freshly resolved HEAD of one worktree checkout, validated hex-only.
pub(super) fn fresh_head(runner: &GitRunner, cwd: &Path, safe: &[&Path]) -> Option<String> {
    verified_reference_head(runner, cwd, safe, "HEAD")
}

/// Default-branch HEAD, resolved independently of any worktree's
/// checkout: the first porcelain entry is the main WORKTREE, not the
/// default branch â€” when it sits on an unmerged feature branch, using
/// its HEAD would bless that tip as merged. Resolution order:
/// `refs/remotes/origin/HEAD` symref (local branch, else the remote
/// ref), bare-repository `HEAD` symref, then verified local
/// `main`/`master`. The `main`/`master` fallback applies only when no
/// origin symref names a default at all: a default that `origin/HEAD`
/// names but Git cannot resolve (unusable name, missing ref) is known
/// evidence gone missing, never licence to guess an unrelated branch.
/// The same rule governs the bare step: a bare `HEAD` symref naming a
/// missing branch is `KnownUnresolvable`; the fallback is reached only
/// when no bare symref evidence exists at all.
/// `None` (indeterminate) means incomplete evidence: merge
/// classifications stay `Uncertain`, never guessed safe.
/// Bundled inputs for default-branch resolution: the runner, the
/// candidate and safe directories queries run in, the common dir
/// whose bare `HEAD` symref may name the default, and whether the
/// repository is bare (only then does the bare step apply).
pub(super) struct DefaultHeadQuery<'a> {
    pub(super) runner: &'a GitRunner,
    pub(super) candidate: &'a Path,
    pub(super) safe: &'a [&'a Path],
    pub(super) common_dir: &'a str,
    pub(super) repository_is_bare: bool,
}

pub(super) fn default_head(query: &DefaultHeadQuery<'_>) -> Option<String> {
    match origin_default_head(query.runner, query.candidate, query.safe) {
        OriginDefault::Resolved(head) => return Some(head),
        OriginDefault::KnownUnresolvable => return None,
        OriginDefault::Absent => {}
    }
    match bare_default_head(query) {
        OriginDefault::Resolved(head) => return Some(head),
        OriginDefault::KnownUnresolvable => return None,
        OriginDefault::Absent => {}
    }
    verified_main_or_master_head(query.runner, query.candidate, query.safe)
}

/// Outcome of resolving the default branch via `refs/remotes/origin/HEAD`.
pub(super) enum OriginDefault {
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
/// symref, verified against Git. A symref that names a branch Git
/// cannot resolve (e.g. `HEAD` -> missing `release`) is
/// `KnownUnresolvable`: evidence of a default exists, so the
/// `main`/`master` fallback must not substitute an unrelated branch.
/// Only the absence of any bare symref evidence (`Absent`: non-bare
/// candidate, missing HEAD, or a detached HEAD) reaches the fallback.
fn bare_default_head(query: &DefaultHeadQuery<'_>) -> OriginDefault {
    if !query.repository_is_bare {
        return OriginDefault::Absent;
    }
    match bare_head_evidence(query.common_dir) {
        BareHeadEvidence::Branch(name) => {
            let reference = format!("refs/heads/{name}");
            verified_reference_head(query.runner, query.candidate, query.safe, &reference)
                .map_or(OriginDefault::KnownUnresolvable, OriginDefault::Resolved)
        }
        BareHeadEvidence::SymrefUnresolvable => OriginDefault::KnownUnresolvable,
        BareHeadEvidence::NoSymref => OriginDefault::Absent,
    }
}

/// What a bare gitdir's `HEAD` file evidences about the default branch.
enum BareHeadEvidence {
    /// `HEAD` symref names this (valid) local branch.
    Branch(String),
    /// A symref (or unusable HEAD file) exists but names no verifiable
    /// branch: known evidence gone missing, never a fallback licence.
    SymrefUnresolvable,
    /// No symref evidence at all (missing HEAD or a detached HEAD).
    NoSymref,
}

/// Classify a bare gitdir's `HEAD` file by the evidence it carries.
fn bare_head_evidence(common_dir: &str) -> BareHeadEvidence {
    let head = Path::new(common_dir).join("HEAD");
    let Ok(meta) = std::fs::symlink_metadata(&head) else {
        return BareHeadEvidence::NoSymref;
    };
    if head_file_unusable(&meta) {
        return BareHeadEvidence::SymrefUnresolvable;
    }
    let Some(text) = read_bounded_text(&head, MAX_METADATA_FILE_BYTES) else {
        return BareHeadEvidence::SymrefUnresolvable;
    };
    interpret_head_text(&text)
}

/// A HEAD file that is a link point, not a regular file, or past the
/// metadata bound carries evidence we cannot honour as a symref.
fn head_file_unusable(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_METADATA_FILE_BYTES
}

/// Interpret a readable HEAD file's first line: a `ref:` symref naming
/// a valid local branch is `Branch`, any other symref is
/// `SymrefUnresolvable`, and a detached (non-`ref:`) HEAD is `NoSymref`.
fn interpret_head_text(text: &str) -> BareHeadEvidence {
    let line = text.lines().next().unwrap_or("");
    let Some(target) = line.strip_prefix("ref:") else {
        return BareHeadEvidence::NoSymref;
    };
    symref_target_evidence(target)
}

/// Evidence carried by a HEAD symref target (`refs/heads/<name>`).
fn symref_target_evidence(target: &str) -> BareHeadEvidence {
    // Strip only the separator spaces after `ref:`: a trailing
    // U+00A0 is part of the exact branch name.
    let target = target.trim_start_matches(' ');
    match target.strip_prefix("refs/heads/") {
        Some(name) if valid_default_branch_name(name) => BareHeadEvidence::Branch(name.to_string()),
        _ => BareHeadEvidence::SymrefUnresolvable,
    }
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
    match symref_completion(&out) {
        SymrefCompletion::Absent => OriginDefault::Absent,
        SymrefCompletion::Incomplete => OriginDefault::KnownUnresolvable,
        SymrefCompletion::Completed(target) => {
            interpret_origin_symref(runner, candidate, safe, &target)
        }
    }
}

/// Query completion for the origin symref, checked separately from
/// interpreting the name it returns: spawn failure, timeout, or
/// truncated output is incomplete evidence (never the clean exit-1
/// absence), a clean exit 1 is `Absent`, and only a clean exit 0
/// with a non-empty first line completes. The first line is exact
/// (only its CR/LF terminator removed), preserving e.g. a trailing
/// U+00A0 in the ref name.
enum SymrefCompletion {
    Absent,
    Incomplete,
    Completed(String),
}

fn symref_completion(out: &GitOutput) -> SymrefCompletion {
    if out.spawn_failed {
        return SymrefCompletion::Incomplete;
    }
    if out.timed_out {
        return SymrefCompletion::Incomplete;
    }
    if out.truncated {
        return SymrefCompletion::Incomplete;
    }
    match out.status {
        Some(1) => SymrefCompletion::Absent,
        Some(0) => match exact_first_line(&out.stdout).filter(|l| !l.is_empty()) {
            Some(target) => SymrefCompletion::Completed(target),
            None => SymrefCompletion::Incomplete,
        },
        _ => SymrefCompletion::Incomplete,
    }
}

/// Symref interpretation for a completed origin/HEAD query: the
/// target must name a `refs/remotes/origin/<name>` default whose
/// name is valid and which verifies locally or remotely; anything
/// else is known-but-unresolvable, never licence to fall back.
fn interpret_origin_symref(
    runner: &GitRunner,
    candidate: &Path,
    safe: &[&Path],
    target: &str,
) -> OriginDefault {
    let Some(name) = target.strip_prefix("refs/remotes/origin/") else {
        return OriginDefault::KnownUnresolvable;
    };
    if !valid_default_branch_name(name) {
        return OriginDefault::KnownUnresolvable;
    }
    let resolved = verified_reference_head(runner, candidate, safe, &format!("refs/heads/{name}"))
        .or_else(|| verified_reference_head(runner, candidate, safe, target));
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
pub(super) fn valid_default_branch_name(name: &str) -> bool {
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
pub(super) fn verified_reference_head(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use crate::git_worktrees::GitInspectionConfig;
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
        assert!(matches!(
            bare_head_evidence(&dir.path().to_string_lossy()),
            BareHeadEvidence::Branch(ref name) if name == "main\u{a0}"
        ));
    }
}
