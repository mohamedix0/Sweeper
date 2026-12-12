//! Candidate collection: bounded, link-avoiding walk of configured
//! roots collecting directories that carry `.git` markers (or bare
//! gitdir layouts). Split from `discover.rs` (#196 round 9); behavior
//! unchanged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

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
pub(super) fn collect_candidates(roots: &[String], warnings: &mut Vec<String>) -> Vec<PathBuf> {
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
