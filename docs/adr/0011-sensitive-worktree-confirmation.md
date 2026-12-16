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
  everything else. `Automatic` requires BOTH proven pushed
  evidence AND proven inactivity (below, #215).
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
- **Interim posture SUPERSEDED by #215: automatic cleanup for
  attached Safe Merged is re-enabled for the proven subset
  (#214 suspension lifted).** The #214 posture (every attached
  `SafeMerged` sensitive as `inactivity_unproven` because
  inactivity could not be proven) held until this follow-up
  landed activity evidence and a policy threshold:
  - **Signal.** Last activity is the later of (a) the HEAD
    committer timestamp (`log -1 --format=%ct` on the validated
    HEAD object id, hardened runner, never a fetch) and (b) the
    worktree index file's mtime under its validated admin
    registration (`<common-dir>/worktrees/<id>` with matching
    `gitdir` back-pointer; the index must be a regular non-link
    file). The maximum is conservative: committer time alone
    misses checkout/index churn after the commit; index mtime
    alone misses committed-but-untouched recency. No reflog
    parsing (avoided: extra surface for no conservative gain).
  - **Threshold/knob.** `worktree_inactivity_days` (days),
    following the `stale_project_days`/`report_retention_days`
    pattern exactly: core constants (default 30, bounded
    1..=3650), sanitized on load with reset-to-default on
    out-of-bounds, contract field with the same default, GUI row
    in General settings. 30 days aligns with the existing
    30-day stale/retention windows and is conservative for an
    automation re-enable. Unlike tier toggles there is NO
    disabling value: 0/below-minimum sanitizes to the default
    (and the core evaluation treats 0 as unproven) — inactivity
    is a safety proof, never "always proven".
  - **Disposition/re-enable rule.** Attached `SafeMerged` is
    `Automatic` IFF pushed evidence is proven (#214 taxonomy:
    none of `unpushed_commits`/`upstream_unverified`) AND
    activity evidence is COMPLETE and at least the threshold in
    the past (`inactivity_proven`). Complete-but-recent —
    including future-dated evidence (clock skew reads as
    recent, never inactive) — is `SensitiveConfirmation` with
    `recently_active`. Missing/incomplete evidence (either
    signal unobservable, runner failure, unparsable timestamp,
    index/admin identity failure) is `SensitiveConfirmation`
    with `inactivity_unproven`. Overflow-safe checked math
    fails closed. Detached/likely/unmerged/blocked mappings are
    unchanged.
  - **Keys.** Activity state is part of the exact revalidation
    key via reason codes, exactly like pushed evidence
    (`safe_merged_recently_active` / `safe_merged_inactivity_unproven`
    sensitive keys; `inactivity_proven` yields the automatic
    `safe_merged` key). No schema change: stored items derive
    keys from codes alone. Fresh discovery at candidate build
    and again at the deletion boundary recomputes the codes
    against the execution-time settings threshold and injected
    clock, so any activity drift (recent<->inactive) reclassifies
    and skips with zero deletions.
  - **Clock seam.** Discovery, disposition-key derivation, and
    revalidation take "now" from injection (`GitInspectionConfig`
    in core; the worker/scan clock and execution `now` in the
    bridge) — core disposition logic never calls the wall clock,
    and tests pin every timestamp (no sleeps).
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
- **Approvals bind to the scan-time HEAD oid (#216).** Discovery
  captures the validated HEAD oid (40/64-hex, lowercased once by
  the existing `valid_object_id` plumbing) for every clean linked
  record — attached and detached alike — once the three HEAD
  observations agree. It is carried on the stored report item
  (`worktree_head_oid`, local store only) and snapshotted into the
  pending notification and its contract DTO (`headOid`, GUI-local
  only; the minimized agent report projection does not include
  pending items and is unchanged). Revalidation at candidate build
  AND again at the deletion boundary compares the fresh validated
  oid against the stored one by exact equality, AFTER branch,
  dirty/locked, and classification-key checks, so those codes keep
  their precedence exactly. Drift with all prior bindings intact
  skips `head_changed` with zero deletions in tree and admin
  metadata; classification drift still skips `worktree_changed`
  (or the dirty/locked code) as before. Mismatch disposition is
  skip-and-rescan, the existing drift pattern: the approval is
  never silently rebound to the new HEAD mid-execution, stored
  pending snapshots are never mutated, and a fresh scan produces
  a fresh item/pending snapshot bound to the new oid for a fresh
  decision. Legacy sensitive items persisted before the binding
  (no stored oid) fail closed `head_changed`; legacy automatic
  (`safe_merged`) items keep their prior path, while new automatic
  items carry and enforce the oid too. Activity/pushed evidence
  (#214/#215) is unchanged: binding guarantees the executed HEAD
  is the HEAD that evidence described.
- **Pending decisions present their evidence and never expire into
  deletion.** A pending notification snapshots the worktree's
  repository path, worktree path, branch, bound HEAD oid, and
  determining reason codes at creation; the GUI notification
  center presents all five for each pending decision (local GUI
  surface only — paths never cross to agent hosts, whose
  minimized report keeps showing the label, category, risk, size,
  and reason codes). Audit of the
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
- Recency is now proven-or-sensitive (#215 supersedes the #214
  interim posture above): a clean attached Safe Merged worktree
  with proven inactivity past `worktree_inactivity_days` and
  pushed evidence OK returns to `Automatic` (the #197 machinery,
  unchanged); recently active worktrees are sensitive with
  `recently_active`, and missing/incomplete activity evidence is
  sensitive with `inactivity_unproven` — never automatic. This
  closes the recorded gap against spec #191 story 28 for the
  attached Safe Merged subset; detached Safe Merged remains
  sensitive (no branch, no upstream query) by design.
- Blocked records appear in the sensitive category summary's
  skipped count and reason codes (they have no category of their
  own) and remain fully detailed in the discovery view.
