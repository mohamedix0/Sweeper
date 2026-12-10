---
status: accepted
---

# Hardened Git inspection (spec #191; implementation in later tickets)

Worktree discovery and classification (#196/#197) need facts from Git repositories: linked
worktrees, branch merge state, dirty/locked state, and unpushed commits. Repositories are
untrusted input — a hostile checkout or configuration must not turn a read-only inspection into
code execution. This ADR records the inspection hardening rules before dependent tickets build
on them; no Git inspection code ships in #192.

## Decision

Git reads are performed only by trusted backend code under all of the following rules:

- **Argument arrays, no shell.** The Git executable is invoked with an explicit argv (no shell
  string interpolation), discovered as a trusted executable rather than taken from
  repository-controlled configuration.
- **Sanitized environment and configuration.** The child environment is built by Sweeper (no
  inherited `GIT_*` overrides, pager, editor, or credential helpers), and repository-controlled
  config influence is neutralized for the inspection commands (for example `core.fsmonitor`,
  external diff/textconv drivers, hooks, and pagers stay disabled).
- **Bounded and offline.** Every invocation has an output-size limit and a timeout, and
  inspection never fetches from the network and never requires repository hooks to run.
- **Read-only.** Inspection records state; it never mutates the repository. Later worktree
  removal deletes checked-out content only through Sweeper's handle-based remover (ADR 0003)
  and then performs scoped Git administrative metadata cleanup; branch references are
  preserved. Git is never delegated file deletion (ADR 0004's whole-cache reasoning applies).

## Consequences

- Classification features must be implementable under these constraints; any inspection that
  needs a capability excluded here (for example a credential helper or a network fetch) is out
  of scope rather than an exception to the rules.
- Inspection failures (unknown Git, malformed repository, timeout) classify as uncertain and
  fail closed: uncertain worktrees are sensitive, never automatically safe.
