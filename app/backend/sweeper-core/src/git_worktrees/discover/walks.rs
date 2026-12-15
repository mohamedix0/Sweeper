//! Candidate collection: bounded, link-avoiding walk of configured
//! roots collecting directories that carry `.git` markers (or bare
//! gitdir layouts). Split from `discover.rs` (#196 round 9); behavior
//! unchanged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::validate_worktree_root;
use super::norm;

/// Maximum directory depth below a configured root when searching for
/// `.git` markers (bounded so a huge tree cannot stall discovery).
const MAX_SCAN_DEPTH: usize = 8;

/// Maximum directories visited per root (bounded walk).
const MAX_DIRS_PER_ROOT: usize = 50_000;

/// Maximum candidate repositories considered per discovery pass.
const MAX_CANDIDATES: usize = 1024;

/// Directory names never descended into while hunting for `.git`
/// markers (build/vendor trees cannot be worktree roots of interest).
const SKIP_DESCEND: [&str; 2] = ["node_modules", "target"];

/// Validate roots and walk them (never following link points) collecting
/// directories that contain a `.git` file or directory marker.
pub(super) fn collect_candidates(
    roots: &[String],
    warnings: &mut Vec<String>,
    cancel: &AtomicBool,
) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            warnings.push("discovery_cancelled".to_string());
            break;
        }
        if !validate_worktree_root(root).allowed {
            warnings.push("invalid_worktree_root".to_string());
            continue;
        }
        let Ok(resolved) = crate::paths::CanonicalPath::from_existing_path(root) else {
            warnings.push("invalid_worktree_root".to_string());
            continue;
        };
        let mut state = WalkState {
            candidates: &mut candidates,
            seen: &mut seen,
            stack: vec![(Path::new(resolved.as_str()).to_path_buf(), 0)],
            warnings,
            cancel,
        };
        let capped = walk_root(&mut state);
        if cancel.load(Ordering::Relaxed) {
            warnings.push("discovery_cancelled".to_string());
            break;
        }
        if capped {
            // Path-free signal that later roots may have been skipped.
            warnings.push("discovery_truncated".to_string());
        }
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
    /// Path-free discovery warnings (access failures, limits).
    warnings: &'a mut Vec<String>,
    /// Cancellation flag checked during the walk.
    cancel: &'a AtomicBool,
}

/// Record a path-free incomplete-discovery warning: some directory
/// could not be read or classified, so candidates there may be
/// missing even though the readable remainder still succeeds.
fn warn_incomplete(warnings: &mut Vec<String>) {
    warnings.push("discovery_incomplete".to_string());
}

/// Walk one root; returns true when the candidate cap stopped the
/// walk (later roots are then skipped by the caller). The directory
/// cap also stops the walk and pushes its own truncation warning.
fn walk_root(state: &mut WalkState<'_>) -> bool {
    let mut visited = 0usize;
    while let Some((dir, depth)) = state.stack.pop() {
        if state.cancel.load(Ordering::Relaxed) {
            return true;
        }
        visited += 1;
        if visited > MAX_DIRS_PER_ROOT {
            state.warnings.push("discovery_truncated".to_string());
            return false;
        }
        if visit_dir(&dir, depth, state) {
            return true;
        }
    }
    false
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
        warn_incomplete(state.warnings);
        return false;
    };
    visit_entries(entries, depth, state)
}

/// Scan one directory's entries; returns true at the candidate cap.
fn visit_entries(entries: std::fs::ReadDir, depth: usize, state: &mut WalkState<'_>) -> bool {
    for entry in entries {
        match entry {
            Ok(entry) => consider_entry(&entry, depth, state),
            Err(_) => warn_incomplete(state.warnings),
        }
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
        warn_incomplete(state.warnings);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical_stripped(path: &Path) -> PathBuf {
        let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
        let text = canon.to_string_lossy();
        match text.strip_prefix(r"\\?\") {
            Some(rest) => PathBuf::from(rest.to_string()),
            None => canon,
        }
    }

    #[test]
    fn candidate_cap_reports_discovery_truncated_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = canonical_stripped(dir.path()).join("roots");
        std::fs::create_dir_all(&root).expect("roots");
        for i in 0..(MAX_CANDIDATES + 1) {
            let repo = root.join(format!("repo-{i:04}"));
            std::fs::create_dir_all(&repo).expect("repo dir");
            std::fs::write(repo.join(".git"), "gitdir: .\n").expect(".git marker");
        }
        let mut warnings = Vec::new();
        let root_text = vec![root.to_string_lossy().into_owned()];
        let candidates = collect_candidates(&root_text, &mut warnings, &AtomicBool::new(false));
        assert_eq!(candidates.len(), MAX_CANDIDATES);
        assert!(
            warnings.iter().any(|w| w == "discovery_truncated"),
            "candidate cap must surface a truncation warning, got {warnings:?}"
        );
    }

    #[test]
    fn preset_cancel_stops_collection_with_cancelled_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = canonical_stripped(dir.path()).join("roots");
        std::fs::create_dir_all(&root).expect("roots");
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).expect("repo dir");
        std::fs::write(repo.join(".git"), "gitdir: .\n").expect(".git marker");
        let mut warnings = Vec::new();
        let root_text = vec![root.to_string_lossy().into_owned()];
        let candidates = collect_candidates(&root_text, &mut warnings, &AtomicBool::new(true));
        assert!(candidates.is_empty(), "cancelled walk collects nothing");
        assert!(
            warnings.iter().any(|w| w == "discovery_cancelled"),
            "preset cancel must surface discovery_cancelled, got {warnings:?}"
        );
    }

    #[test]
    fn unreadable_directory_reports_discovery_incomplete_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A regular file where a directory is expected makes
        // `read_dir` fail: the failure must surface as a path-free
        // incomplete-discovery warning, not an empty-directory pass.
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").expect("write file");
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut warnings: Vec<String> = Vec::new();
        let cancel = AtomicBool::new(false);
        let mut state = WalkState {
            candidates: &mut candidates,
            seen: &mut seen,
            stack: Vec::new(),
            warnings: &mut warnings,
            cancel: &cancel,
        };
        let capped = visit_dir(&file, 0, &mut state);
        assert!(!capped);
        assert!(
            warnings.iter().any(|w| w == "discovery_incomplete"),
            "directory-access failure must warn, got {warnings:?}"
        );
    }
}
