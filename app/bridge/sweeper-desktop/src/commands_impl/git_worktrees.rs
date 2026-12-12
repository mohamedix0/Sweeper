//! GUI commands for read-only Git worktree discovery (#196). Roots come
//! from validated settings only; no command accepts a discovery path.

use sweeper_contract::{
    ContractError, U64String, ValidateWorktreeRootResponse, WorktreeClassificationDto,
    WorktreeDiscoveryDto, WorktreeDto,
};
use sweeper_core::git_worktrees::{discover_worktrees_in_roots, GitInspectionConfig};

use crate::clock::Clock;
use crate::AppState;

/// `discover_git_worktrees` implementation: read-only discovery over the
/// validated `git_worktree_roots` settings. Git-level failures classify
/// per-worktree as `Uncertain` in the core instead of failing the call.
pub fn discover_git_worktrees<C: Clock>(
    state: &AppState<C>,
) -> Result<WorktreeDiscoveryDto, ContractError> {
    let roots = {
        let store = state.settings.lock().map_err(|_| ContractError::Internal {
            reason: "settings unavailable".into(),
        })?;
        store.core().git_worktree_roots
    };
    let discovery = discover_worktrees_in_roots(&roots, &GitInspectionConfig::default());
    Ok(WorktreeDiscoveryDto {
        worktrees: discovery.worktrees.iter().map(worktree_dto).collect(),
        warnings: discovery.warnings,
    })
}

/// `validate_worktree_root` implementation (side-effect free verdict for
/// the GUI roots editor; the settings layer re-validates on save).
pub fn validate_worktree_root<C: Clock>(
    _state: &AppState<C>,
    path: String,
) -> Result<ValidateWorktreeRootResponse, ContractError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ContractError::InvalidInput {
            reason: "path is required".into(),
        });
    }
    let verdict = sweeper_core::git_worktrees::validate_worktree_root(trimmed);
    let normalized = sweeper_core::paths::CanonicalPath::parse_lexical(trimmed)
        .map(|p| p.to_string())
        .unwrap_or_else(|_| trimmed.to_string());
    Ok(ValidateWorktreeRootResponse {
        path: normalized,
        allowed: verdict.allowed,
        reason: verdict.reason,
    })
}

fn worktree_dto(record: &sweeper_core::git_worktrees::WorktreeRecord) -> WorktreeDto {
    WorktreeDto {
        repository_path: record.repository_path.clone(),
        worktree_path: record.worktree_path.clone(),
        branch: record.branch.clone(),
        classification: classification_dto(record.classification),
        reason_codes: record.reason_codes.clone(),
        size_bytes: U64String(record.size_bytes),
        prunable_residue_bytes: U64String(record.prunable_residue_bytes),
        size_complete: record.size_complete,
        prunable_residue_complete: record.prunable_residue_complete,
    }
}

fn classification_dto(
    classification: sweeper_core::git_worktrees::WorktreeClassification,
) -> WorktreeClassificationDto {
    use sweeper_core::git_worktrees::WorktreeClassification as Core;
    match classification {
        Core::Main => WorktreeClassificationDto::Main,
        Core::SafeMerged => WorktreeClassificationDto::SafeMerged,
        Core::LikelyMerged => WorktreeClassificationDto::LikelyMerged,
        Core::Dirty => WorktreeClassificationDto::Dirty,
        Core::Locked => WorktreeClassificationDto::Locked,
        Core::Prunable => WorktreeClassificationDto::Prunable,
        Core::Bare => WorktreeClassificationDto::Bare,
        Core::SubmoduleNested => WorktreeClassificationDto::SubmoduleNested,
        Core::Broken => WorktreeClassificationDto::Broken,
        Core::Uncertain => WorktreeClassificationDto::Uncertain,
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use sweeper_contract::ContractError;

    use super::{discover_git_worktrees, validate_worktree_root};
    use crate::clock::FixedClock;
    use crate::AppState;

    /// Canonical (long-form) fixture root: `%TEMP%` may be 8.3 on CI.
    fn canonical_stripped(path: &Path) -> PathBuf {
        let canon = std::fs::canonicalize(path).expect("canonicalize fixture path");
        let text = canon.to_string_lossy();
        match text.strip_prefix(r"\\?\") {
            Some(rest) => PathBuf::from(rest.to_string()),
            None => canon,
        }
    }

    /// Inherited Git repository-location overrides removed from every
    /// fixture command: `current_dir` alone lets a stray `GIT_DIR` /
    /// `GIT_INDEX_FILE` redirect init/add/commit into another repo.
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

    fn test_git(dir: &Path, args: &[&str]) {
        let mut full: Vec<&str> = vec!["-c", "core.autocrlf=false"];
        full.extend_from_slice(args);
        let mut cmd = Command::new("git");
        for var in GIT_LOCATION_ENV_VARS {
            cmd.env_remove(var);
        }
        let out = cmd
            .args(&full)
            .current_dir(dir)
            .output()
            .expect("spawn git in test setup");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_repo(root: &Path) -> PathBuf {
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        test_git(&repo, &["init", "-q", "-b", "main", "."]);
        assert!(
            repo.join(".git").exists(),
            "fixture init must select the fixture repository"
        );
        std::fs::write(repo.join("a.txt"), "a\n").expect("write");
        test_git(&repo, &["add", "."]);
        test_git(
            &repo,
            &[
                "-c",
                "user.email=tests@example.invalid",
                "-c",
                "user.name=Sweeper Tests",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
        repo
    }

    #[test]
    fn discover_uses_configured_roots_from_settings() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = canonical_stripped(tmp.path()).join("roots");
        std::fs::create_dir_all(&root).expect("root");
        let _repo = init_repo(&root);

        let state = AppState::with_clock(FixedClock::new(1000));
        {
            let mut store = state.settings.lock().expect("settings lock");
            let mut dto = store.get();
            dto.git_worktree_roots = vec![root.to_string_lossy().into_owned()];
            store.update(dto).expect("update settings");
        }
        let discovery = discover_git_worktrees(&state).expect("discover");
        assert_eq!(discovery.worktrees.len(), 1);
        assert_eq!(
            discovery.worktrees[0].classification,
            sweeper_contract::WorktreeClassificationDto::Main
        );
        assert_eq!(discovery.worktrees[0].branch.as_deref(), Some("main"));
    }

    #[test]
    fn discover_with_no_roots_returns_empty() {
        let state = AppState::with_clock(FixedClock::new(1000));
        let discovery = discover_git_worktrees(&state).expect("discover empty");
        assert!(discovery.worktrees.is_empty());
    }

    #[test]
    fn validate_root_rejects_empty_and_protected() {
        let state = AppState::with_clock(FixedClock::new(1000));
        let err = validate_worktree_root(&state, String::new()).expect_err("empty rejected");
        assert!(matches!(err, ContractError::InvalidInput { .. }));
        let verdict = validate_worktree_root(&state, r"C:\Windows".to_string()).expect("verdict");
        assert!(!verdict.allowed);
    }
}
