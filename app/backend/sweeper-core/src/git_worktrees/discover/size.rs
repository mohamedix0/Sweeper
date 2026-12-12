//! Size measurement: checked-out content byte totals excluding every
//! `.git` entry. Split from `discover.rs` (#196 round 9); behavior
//! unchanged.

use std::path::{Path, PathBuf};

/// Entry cap for one size walk (bounded inspection).
const MAX_SIZE_ENTRIES: usize = 1_000_000;

/// One size measurement: byte total plus whether the traversal was
/// complete. Partial traversals (entry cap reached, unreadable
/// directory, entry/metadata errors) report `complete: false` so the
/// total is never presented as a finished measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SizeMeasure {
    pub(super) bytes: u64,
    pub(super) complete: bool,
}

/// Checked-out content size: iterative walk summing regular-file
/// lengths, excluding every `.git` entry at any depth (shared object
/// store / repository metadata), never following link points.
pub(super) fn measure_size(root: &Path) -> SizeMeasure {
    // A link-point root is never measured through: the traversal
    // below only link-checks children, so reject the root itself as
    // an incomplete measurement before queueing it.
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            return SizeMeasure {
                bytes: 0,
                complete: false,
            };
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measure_size_flags_missing_root_incomplete() {
        let missing = std::env::temp_dir().join("sweeper-no-such-size-root-196");
        let measured = measure_size(&missing);
        assert_eq!(measured.bytes, 0);
        assert!(!measured.complete, "unreadable root must be partial");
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

    #[cfg(windows)]
    #[test]
    fn measure_size_rejects_link_point_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).expect("target");
        std::fs::write(target.join("a.txt"), b"12345").expect("write a");
        let link = dir.path().join("link");
        sweeper_testkit::create_junction(&link, &target).expect("junction link point");
        let measured = measure_size(&link);
        assert_eq!(
            measured.bytes, 0,
            "link-point root must not be measured through"
        );
        assert!(
            !measured.complete,
            "link-point root must report an incomplete measurement"
        );
    }
}
