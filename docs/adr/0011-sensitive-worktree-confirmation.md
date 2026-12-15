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
  `SensitiveConfirmation` for clean, unlocked linked worktrees that
  are `LikelyMerged` (patch-equivalent / likely squash or rebase),
  detached `SafeMerged`, attached `SafeMerged` (by pushed-evidence
  state, below), or `Uncertain` with `unmerged_commits`
  (unique commits absent from the default branch — unmerged or
  unpushed) or `merge_evidence_incomplete` (the status pass proved
  clean, merge evidence could not be established); `Blocked` for
  everything else. `Automatic` is currently unreachable (interim
  posture, below) but its variant and machinery are retained.
- **Attached Safe Merged carries fail-closed pushed evidence
  (#214).** Discovery resolves `<branch>@{upstream}` for attached
  `SafeMerged` records only (validated branch name, hardened
  runner, argv arrays, no fetch, timeout/output bounded) and tests
  HEAD ancestry against the resolved upstream object id:
  ancestor-of-or-equal is pushed-proven; unique commits ahead of
  upstream are `unpushed_commits` (sensitive — a branch can be
  locally merged yet never pushed); no upstream configured, a gone
  upstream, or any resolution/query incompleteness is
  `upstream_unverified` (sensitive — never automatic on unknown
  upstream state). Each state is its own exact revalidation key
  (`safe_merged_unpushed`, `safe_merged_upstream_unverified`,
  `safe_merged_inactivity_unproven`), so pushed<->unpushed drift
  reclassifies and skips at execution. Detached `SafeMerged`
  mappings are unchanged (no upstream query without a branch).
- **Interim posture: automatic cleanup for attached Safe Merged is
  suspended (#214, owner decision 2026-12-15).** Spec #191 makes
  Safe Merged automatic only after sufficient inactivity under
  policy, but #196 emits no recency/activity signal and #194–#197
  define no inactivity threshold, so inactivity cannot currently
  be proven for any record. Attached `SafeMerged` therefore maps
  to `SensitiveConfirmation` with `inactivity_unproven` (when
  pushed-proven) until a follow-up issue lands recency evidence
  and a policy threshold; that follow-up is tracked in a follow-up
  issue. When it lands, `Automatic` will require BOTH proven
  pushed evidence AND proven inactivity — neither alone suffices.
  The automatic category, risk pairing, candidate/removal
  machinery, and legacy `safe_merged` key handling stay intact
  for that re-enable; in the interim they are unreachable from
  fresh discovery and stale legacy approvals fail closed.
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
  marker); legacy #197 records derive the automatic key. In that
  mapping, `head_evidence_inconsistent` denies any sensitive key
  (blocked-only) ahead of every other code. Any drift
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
- "Unpushed" is now covered directly (#214): an attached Safe
  Merged branch ahead of its upstream surfaces as
  `unpushed_commits` (sensitive) even when it is already an
  ancestor of the local default branch, and unknown upstream
  state surfaces as `upstream_unverified` (sensitive). Pushed
  evidence is only as fresh as the local remote-tracking refs —
  inspection never fetches (ADR 0006), so a stale tracking ref can
  prove only what local refs prove, never remote state.
- Recency remains unproven: no recency evidence exists in #196
  (no activity timestamp, no policy threshold in #194–#197), so
  "recently active" is **not** claimed in this slice rather than
  inventing a threshold; instead every attached Safe Merged
  worktree stays sensitive (`inactivity_unproven` when
  pushed-proven) until the follow-up recency issue lands. This
  remains a recorded gap against spec #191 story 28.
- Blocked records appear in the sensitive category summary's
  skipped count and reason codes (they have no category of their
  own) and remain fully detailed in the discovery view.
