//! `.git` pointer metadata: bounded single-line reads and lexical
//! path resolution. Split from `discover.rs` (#196 round 9); behavior
//! unchanged.

use std::path::{Path, PathBuf};

use super::super::WorktreeRecord;
use super::inspect::broken_record;

/// Maximum bytes read from a `.git` pointer file (or `HEAD`/`gitdir`
/// metadata file): such files hold a single path/reference line and
/// only the first line is parsed. Git tolerates LF-padded pointers
/// (4130-byte `.git` and 4123-byte admin `gitdir` files observed) only
/// up to its own 1 MiB gitfile limit — Git 2.56.1 accepts padding at
/// 1 MiB and rejects a valid first line padded beyond it — so the
/// bound is a generous 1 MiB aligned with the runner's default output
/// cap and that Git limit. Anything beyond it is unknown evidence,
/// never a reason to allocate the whole file (a multi-gigabyte regular
/// `.git` file must classify promptly without a giant allocation).
pub(super) const MAX_METADATA_FILE_BYTES: u64 = 1024 * 1024;

/// If `candidate/.git` is a file whose `gitdir:` target does not exist,
/// the linkage is positively broken.
pub(super) fn broken_dotgit_record(candidate: &Path) -> Option<WorktreeRecord> {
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

/// Read at most `max` bytes (+1 to detect overflow) as UTF-8 text.
/// `None` when the file is unreadable, non-UTF-8, or exceeds `max`:
/// metadata files are single-line records, so oversized input is
/// malformed evidence, never an allocation sized by the file.
pub(super) fn read_bounded_text(path: &Path, max: u64) -> Option<String> {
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
pub(super) fn dot_git_gitdir(dot_git: &Path) -> Option<PathBuf> {
    let text = read_bounded_text(dot_git, MAX_METADATA_FILE_BYTES)?;
    let line = text.lines().next()?;
    // Strip only the `gitdir:` syntax prefix and its single separator
    // space: `lines()` already removed the CR/LF terminator, and any
    // other trailing characters (including a U+00A0) belong to the
    // exact target path `trim()` would corrupt.
    let target = line.strip_prefix("gitdir:")?;
    let target = target.strip_prefix(' ').unwrap_or(target);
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
pub(super) fn normalize_dots(path: &Path) -> PathBuf {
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

#[cfg(test)]
mod tests {
    use super::*;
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
    fn dotgit_target_with_trailing_nbsp_resolves_to_exact_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("real-gitdir\u{a0}");
        std::fs::create_dir_all(&target).expect("target");
        let wt = dir.path().join("wt");
        std::fs::create_dir_all(&wt).expect("wt");
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", target.display()))
            .expect("write .git");
        assert_eq!(
            dot_git_gitdir(&wt.join(".git")),
            Some(normalize_dots(&target)),
            "trailing U+00A0 belongs to the target path and must survive parsing"
        );
        assert!(
            broken_dotgit_record(&wt).is_none(),
            "NBSP-suffixed existing target must not classify Broken"
        );
    }
}
