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
  external diff/textconv drivers, hooks, and pagers stay disabled). Repository-defined
  `filter.<name>.clean`/`smudge`/`process` drivers (selectable by a tracked `.gitattributes`)
  are additionally neutralized before `status`: the runner enumerates defined drivers
  read-only (`git config --get-regexp`, which executes nothing) in the superproject and in
  every initialized submodule reachable through index gitlinks (nested ones included, so a
  driver defined only in a submodule's own config cannot execute during recursive status)
  and overrides the union to the empty identity driver; if enumeration cannot be proven
  complete, `status` does not run. Status also passes `--ignore-submodules=none` so
  repository ignore-all configuration cannot hide dirty submodule content.
- **Bounded and offline.** Every invocation has an output-size limit and a timeout, and
  inspection never fetches from the network and never requires repository hooks to run.
  Promisor lazy fetching is disabled (`GIT_NO_LAZY_FETCH=1`) for every inspection command,
  so a partial clone's missing objects fail closed as incomplete evidence instead of
  fetching. The timeout bounds stream collection as well as the child: readers are
  collected by deadline over channels (detached on expiry), so a descendant inheriting a
  pipe cannot hold the caller past the deadline.
  Output discarded past the cap is flagged truncated and treated as incomplete evidence —
  no classification is ever made from a truncated prefix.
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
