//! Shared test-only Git fixture setup: sanitized fixture commands and
//! canonical fixture paths, used by the Git worktree test modules so
//! the setup (and its environment stripping) exists exactly once.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Inherited Git repository-location overrides stripped from every
/// fixture command: `current_dir` alone does not stop a stray
/// `GIT_DIR` / `GIT_INDEX_FILE` from redirecting init/add/commit
/// into another repository.
const GIT_LOCATION_ENV_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CEILING_DIRECTORIES",
];

/// A `git` command in `dir` with every repository-location override
/// removed from the inherited environment. Callers add their own
/// `-c` configuration and arguments, then assert on the outcome.
pub(crate) fn sanitized_git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for var in GIT_LOCATION_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir);
    cmd
}

/// Canonical (long-form, extended-prefix-stripped) spelling of an
/// existing fixture path: `%TEMP%` may be an 8.3 short-name alias.
pub(crate) fn canonical_stripped(path: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
    let text = canon.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest.to_string()),
        None => canon,
    }
}
