//! Integration tests for read-only Git worktree discovery (#196).
//!
//! Every repository here is a REAL temporary Git repository built in a
//! sandbox temp dir; test setup may invoke git freely, but the product
//! discovery code under test is read-only and must never delete, fetch,
//! or execute repository-controlled configuration.
//!
//! Test cases live in topical submodules (round 9): merge/default-branch
//! classification, per-entry states, discovery reach, hostile-config
//! safety, and root validation, plus the earlier submodule and
//! partial-clone splits. Shared fixtures live in `support`.

#![allow(clippy::disallowed_methods)] // Test-only fixture setup (arranging a prunable worktree deletes its checkout); production removal stays enforced in core::remover.

#[path = "git_worktrees/activity_evidence.rs"]
mod activity_evidence;
#[path = "git_worktrees/cleanup.rs"]
mod cleanup;
#[path = "git_worktrees/discovery_roots.rs"]
mod discovery_roots;
#[path = "git_worktrees/hostile.rs"]
mod hostile;
#[path = "git_worktrees/merge_classification.rs"]
mod merge_classification;
#[path = "git_worktrees/partial_clone.rs"]
mod partial_clone;
#[path = "git_worktrees/states.rs"]
mod states;
#[path = "git_worktrees/submodule.rs"]
mod submodule;
#[path = "git_worktrees/support.rs"]
mod support;
#[path = "git_worktrees/validation.rs"]
mod validation;
