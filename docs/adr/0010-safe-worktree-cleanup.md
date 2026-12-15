---
status: accepted
---

# Safe worktree cleanup (issue #197, spec #191)

A paired host can now approve a Safe Merged linked worktree and
Sweeper cleans it end to end: the checked-out tree is removed only
by the existing handle-based remover, the scoped Git administrative
registration is cleaned up afterwards through the same remover, and
the per-worktree outcome is recorded in the plan's audit trail and
shown in the GUI and the agent execution report. This extends
ADR 0003 (handle-based removal), ADR 0006 (hardened Git inspection),
ADR 0007 (decisions/trust/execution), and ADR 0008 (coordination);
their safety rules are unchanged.

## Decision

- **Worktrees enter plans through a named profile.** The
  `worktrees-only` profile (scope `scan:worktrees`, granted to
  pairings created since #197) runs read-only discovery over the
  user-configured `git_worktree_roots` in the scan worker and
  projects each `SafeMerged` record into a stored report item of
  category `git-worktree`: root-style (the worktree is its own
  target root), filesystem identity captured at scan time, plus the
  repository path and branch stored locally for execution-time
  revalidation. Only Safe Merged records are emitted in this slice;
  every other classification stays in the GUI discovery view until
  the sensitive-confirmation slice (#198). The stored size estimate
  includes the `.git` pointer file's length so the remover's 120%
  circuit breaker measures the same bytes deletion will account.
  Agent-visible reports keep the minimized shape (opaque item id,
  category, branch/directory label, `Safe` risk, size, reason
  codes); paths never cross the MCP boundary.
- **Approval is the existing machinery, unchanged.** Decisions,
  trust sufficiency (category `git-worktree`, keyed like every
  other category), pending local confirmation, plan versions,
  idempotency keys, single-writer claims/leases, and per-item
  `deleted`/`skipped`/`failed` recording are exactly the #194/#195
  semantics. Worktree items execute inside the same claimed plan
  execution as ordinary items; there is no parallel cleanup path.
- **Revalidation is fresh discovery, immediately before removal.**
  At candidate build, core re-discovers from the stored repository
  path through the hardened runner and requires the same worktree
  (path and branch) to still classify `SafeMerged` — linked, clean,
  unlocked, directly merged. Dirty reports `worktree_dirty`,
  locked reports `worktree_locked`, and every other drift (new
  commits, replaced checkout, broken linkage, changed branch)
  reports `worktree_changed`. Any failure is a recorded `Skipped`
  with zero deletions. The scan-time filesystem identity binding
  and the remover's moment-of-deletion handle revalidation apply
  exactly as for ordinary items.
- **Two new remover sources, no new deletion primitive.** The
  checked-out tree is a `GitWorktree` validated item: construction
  requires a depth-≥3, unprotected, non-Link-Point directory
  carrying a `.git` pointer *file* (a main worktree's `.git`
  directory is rejected), and the remover cleans its contents —
  including that pointer file, the one protected-shaped entry this
  source may remove — then removes the root itself. Minimum Age
  does not apply (fresh Git classification is the eligibility
  evidence), and leftover entries after the sweep (locked or
  access-denied children) report `Skipped`, never a false
  `Deleted`. The admin registration is a `GitWorktreeAdmin`
  validated item whose construction accepts ONLY the exact
  `.../.git/worktrees/<id>` shape (lexically and after resolution),
  judged with every Protected Path rule except the `.git` segment
  pattern itself; its `.git`-segment waiver is scoped to entries
  under that validated registration root.
- **Metadata scope is derived and triple-verified.** The
  registration path is never caller input: it is derived from the
  worktree's `.git` pointer file during revalidation (before
  removal deletes that file), then accepted only when it sits
  directly under the repository common dir's `worktrees/`
  directory (common dir read back via `rev-parse
  --git-common-dir`), its `gitdir` back-pointer names this
  worktree's `.git` file, and its `commondir` pointer resolves to
  the same common dir. Removal of the registration happens only
  after the tree was actually deleted; a tree that was not deleted
  keeps its valid registration, and a deleted tree whose
  registration cleanup does not complete reports
  `Failed`/`metadata_cleanup_failed`. Git is never delegated file
  deletion, and no `git worktree prune` (which would touch other
  registrations) is used.
- **Branch references are preserved.** Nothing in the flow deletes,
  renames, or rewrites a branch ref; the shared repository,
  including the main worktree, is untouched except for the one
  registration directory.
- **Locked and access-denied entries skip without elevation.** A
  locked worktree classification skips at revalidation; locked
  files inside the tree skip in the remover (recorded `locked`);
  an access-denied delete attempt on a worktree tree maps to
  `Skipped`/`access_denied` instead of the generic plan-level
  `failed` mapping. The daemon never self-elevates and never
  prompts; items the current user cannot remove are reported, not
  forced (ADR 0007's generic mapping for ordinary items is
  unchanged).

## Consequences

- Pairings created before #197 do not gain `scan:worktrees` and
  cannot start the profile until re-paired (the established
  stored-scopes rule).
- A worktree whose main repository has itself disappeared cannot
  revalidate (fresh discovery finds nothing) and skips as changed;
  its tree is never removed on stale evidence.
- The GUI shows final per-item outcomes (label, status, fixed
  reason code) for every execution, worktrees included, beside the
  existing counts summary; the agent execution report carries the
  same per-item `status`/`reason` pairs. Audit detail (journal +
  job-store outcomes) stays local-only, as before.
- Likely Merged, unmerged, unpushed, recent, dirty, locked, broken,
  and prunable worktrees get no agent-plan items in this slice;
  their sensitive/blocked handling is #198's scope, building on
  this slice's profile, item, and execution seams.
