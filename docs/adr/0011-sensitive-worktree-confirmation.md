---
status: accepted
---

# Sensitive worktree confirmation paths (issue #198, spec #191)

Likely merged, unmerged, unpushed, detached, and otherwise
merge-uncertain clean worktrees now follow a sensitive confirmation
path instead of automatic cleanup, while clearly unsafe states stay
blocked with reasons. This extends ADR 0003 (handle-based removal),
ADR 0006 (hardened Git inspection), ADR 0007
(decisions/trust/execution), ADR 0010 (safe worktree cleanup), and
ADR 0008/0009; their safety rules are unchanged. There is still one
decision/claim/outcome/audit machinery and one remover — sensitive
items are ordinary plan items with their own trust category, never a
parallel cleanup path.

## Decision

- **Disposition is a pure core mapping, single-sourced.** Every
  #196 record maps to exactly one disposition in
  `sweeper-core` (`worktree_disposition`), alongside its exact
  revalidation key (`worktree_classification_key`):
  `Automatic` only for an attached `SafeMerged` linked worktree;
  `SensitiveConfirmation` for clean, unlocked linked worktrees that
  are `LikelyMerged` (patch-equivalent / likely squash or rebase),
  detached `SafeMerged`, or `Uncertain` with `unmerged_commits`
  (unique commits absent from the default branch — unmerged or
  unpushed) or `merge_evidence_incomplete` (the status pass proved
  clean, merge evidence could not be established); `Blocked` for
  everything else.
- **Blocked is never projected and never forced.** Dirty, locked,
  broken, prunable, main, bare, submodule-nested, and `Uncertain`
  records whose cleanliness was never proven
  (`status_evidence_incomplete`, Git unavailable/timeout, dubious
  ownership, candidate-only failures) produce no plan item: they
  stay visible in the read-only GUI discovery view and are counted
  as skipped on the worktrees report with their determining reason
  codes. No elevation prompt, no override, no forced removal —
  execution revalidation would skip them in any case.
- **Sensitive items carry their own trust category.**
  `git-worktree-sensitive` (risk `Caution`) is distinct from the
  automatic `git-worktree` category (risk `Safe`), so a trust
  allowance for one class never generalizes to the other. Agent
  approval is sufficient for a sensitive item only when the
  user-only trust matrix explicitly allows that category for that
  principal (the #194 per-principal/category/risk/scope matching,
  wildcard semantics included exactly as before). Without such a
  rule, approval becomes a pending notification and the item
  reports `skipped`/`pending_local_confirmation` at execution while
  remaining pending — the same outcome vocabulary and audit trail
  as every other item. ADR 0007 stickiness is unchanged: once
  pending, only resolving the notification releases the item, even
  if a trust rule is added later; items that never entered
  confirmation follow current trust policy.
- **Stale decisions are reclassified before execution, exactly.**
  Revalidation (core `revalidate_worktree_cleanup`, used at
  candidate build and again at the deletion boundary) requires the
  fresh record — same path, same branch — to carry the item's
  scan-time classification key. The key is derived from the stored
  reason codes via the shared core mapping
  (`sensitive_key_from_codes` plus the `sensitive_confirmation`
  marker); legacy #197 records derive the automatic key. Any drift
  — including a change between sensitive states, or sensitive
  becoming safe — skips fail-closed (`worktree_changed`, or
  `worktree_dirty`/`worktree_locked` for those states) with zero
  deletions. Approvals never execute on stale evidence.
- **Pending decisions present their evidence and never expire into
  deletion.** A pending notification snapshots the worktree's
  repository path, worktree path, branch, and determining reason
  codes at creation; the GUI notification center presents all four
  for each pending decision (local GUI surface only — paths never
  cross to agent hosts, whose minimized report keeps showing the
  label, category, risk, size, and reason codes). Audit of the
  store confirms no timer/expiry path touches pending items: the
  pending list is only ever appended to, and `created_at` is
  display data. Expiry can therefore never become implicit
  consent; only an explicit local approve/reject resolves an item.
- **Removal is unchanged.** Approved sensitive worktrees remove
  through the same handle-based tree-then-registration pipeline as
  #197, with the same identity binding, moment-of-deletion
  revalidation, and branch-ref preservation.

## Consequences

- Pairings need a new explicit trust rule naming
  `git-worktree-sensitive` before agent approval alone suffices for
  sensitive worktrees; the GUI matrix documents both worktree
  categories. Existing rules for `git-worktree` are unaffected.
- "Unpushed" is covered only as far as #196 evidence reaches:
  unique commits absent from the default branch surface as
  `unmerged_commits` (sensitive). There is no upstream-ahead query,
  so a branch ahead of its upstream but already an ancestor of the
  local default branch still classifies `SafeMerged` under the
  unchanged #196 semantics. Likewise, no recency evidence exists in
  #196 (no activity timestamp, no policy threshold in #194–#197),
  so "recently active" is **not** claimed in this slice rather than
  inventing a threshold that would silently reclassify the
  automatic path; it remains a recorded gap against spec #191
  story 28.
- Blocked records appear in the sensitive category summary's
  skipped count and reason codes (they have no category of their
  own) and remain fully detailed in the discovery view.
