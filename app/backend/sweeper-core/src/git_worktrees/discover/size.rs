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
    if is_link_point_root(root) {
        return SizeMeasure {
            bytes: 0,
            complete: false,
        };
    }
    SizeWalk::new(root).run()
}

/// Whether `root` itself is a link point (lexical metadata only).
fn is_link_point_root(root: &Path) -> bool {
    matches!(
        std::fs::symlink_metadata(root),
        Ok(meta) if meta.file_type().is_symlink()
    )
}

/// Iterative size-walk state: pending directories, the byte total
/// so far, the visited-entry count against the cap, and whether
/// the traversal is still complete. Once incomplete, no further
/// entry is counted — exactly the early exit the old inline loop
/// took — so the reported total is the same partial sum.
struct SizeWalk {
    stack: Vec<PathBuf>,
    total: u64,
    visited: usize,
    complete: bool,
}

impl SizeWalk {
    fn new(root: &Path) -> Self {
        SizeWalk {
            stack: vec![root.to_path_buf()],
            total: 0,
            visited: 0,
            complete: true,
        }
    }

    fn run(mut self) -> SizeMeasure {
        while let Some(dir) = self.next_dir() {
            self.visit_dir(dir);
        }
        SizeMeasure {
            bytes: self.total,
            complete: self.complete,
        }
    }

    /// Next directory to visit, or `None` once the walk is
    /// incomplete (or the stack is drained).
    fn next_dir(&mut self) -> Option<PathBuf> {
        if self.complete {
            self.stack.pop()
        } else {
            None
        }
    }

    fn visit_dir(&mut self, dir: PathBuf) {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            self.complete = false;
            return;
        };
        for entry in entries {
            self.visit_entry(entry);
            if !self.complete {
                break;
            }
        }
    }

    fn visit_entry(&mut self, entry: std::io::Result<std::fs::DirEntry>) {
        if !self.complete {
            return;
        }
        match entry {
            Ok(entry) => self.add_entry_size(&entry),
            Err(_) => self.complete = false,
        }
    }

    /// Add one entry's size, marking the walk incomplete when the
    /// entry cap is hit or the entry cannot be sized (its bytes
    /// are then missing from the total).
    fn add_entry_size(&mut self, entry: &std::fs::DirEntry) {
        self.visited += 1;
        if self.visited > MAX_SIZE_ENTRIES {
            self.complete = false;
            return;
        }
        let (size, complete) = entry_size(entry, &mut self.stack);
        self.total += size;
        self.complete &= complete;
    }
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
