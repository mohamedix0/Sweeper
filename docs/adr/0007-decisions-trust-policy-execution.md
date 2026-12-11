---
status: accepted
---

# Decisions, user-only trust policy, and safe execution (issue #194, spec #191)

A paired host can submit per-item `approve` / `reject` / `defer` decisions for a
completed #193 scan job (the plan) and execute the approved items. Sweeper —
never the agent — decides whether an approval is sufficient, and removal
still goes exclusively through the existing handle-based remover in
`sweeper-core`. This extends the ADR 0005 tracer, whose "adds no deletion
capability" scope applied only to the #192 tracer; the loopback, bearer,
pairing, and fail-closed store rules of ADR 0005 are unchanged.

## Decision

- **Plans and versions.** A completed scan job is the plan. Its plan version
  starts at 1 and bumps on every recorded decision submission, local
  pending-resolution, and completed execution. Decision submission and
  execution both require the current plan version and a client idempotency
  key. A stale version is an actionable error naming the current version and
  deletes nothing. An idempotency replay is checked before staleness and
  returns the recorded result without duplicating effects; reusing a key
  with a different payload is a conflict. Execution claims are single-writer
  per plan (a second live claim fails closed), recorded in the same durable
  job store (`daemon-jobs.json`) under the same interprocess lock.
  Replays return the RECORDED result: a decision replay returns the
  version the submission itself produced (stored on the submission
  record), and a completed execution replays by key+job regardless of the
  presented plan version — key+job is the replay identity; conflicts arise
  only from a different payload or a still-in-progress claim.
- **Execution reads RAW settings; profile forcing is a scan contract.**
  Execution classification (tier toggles, Minimum Age) and Custom Path
  membership are checked against the user's current raw settings on both
  entry paths (daemon service and GUI command). Profile-effective forcing
  (e.g. `full` forcing every tier on) applies to scans only and must never
  resurrect a tier the user disabled at execution time. A Custom Path item
  executes only if its target root is still a member (canonical
  comparison) of the current settings' Custom Paths. If the settings
  read cannot be trusted — the loader reported a read failure or an
  invalid-field fallback (any sanitization warning) — fresh execution
  REFUSES with a fixed error before the remover runs, on both entry
  paths: fallback defaults must never silently govern tier, Minimum
  Age, or Custom Path membership. Scan starts keep the loader's
  safe-defaults behavior, and recorded-result replay is exempt (it
  re-runs no removal). A CONFIRMED-ABSENT settings file on a GENUINE
  first run (never initialized) loads the same defaults WITHOUT a
  warning, so fresh execution is not bricked before the first save;
  any other read or parse failure still refuses. "Never initialized"
  is proven by an initialization marker (`settings.initialized`)
  stamped beside `settings.json` on every successful save. When a
  settings file ALREADY exists, it is established BEFORE the
  settings replacement commits, so a marker failure aborts the
  save with the old settings file (and the caller's in-memory
  settings) untouched and never lets disk diverge from memory (and
  is best-effort created on the first load of a pre-marker file,
  where a creation FAILURE — e.g. the marker path is a directory —
  makes that load warn and thus unfaithful, refusing fresh execution
  until a successful save establishes the marker): if settings were
  previously saved and the file is later LOST, the marker survives,
  the load warns, and fresh execution refuses fail-closed exactly
  like a corrupt file — fallback defaults must never silently govern
  (a saved 168h Minimum Age falling back to 24h would delete a 48h
  item). Saving settings again is the explicit reset that restores
  execution; scans keep the loader's safe-defaults behavior. The
  marker is justified over in-file state (a lost file carries none)
  and over directory heuristics (fragile): it is content-free, its
  mere existence as a file distinguishes first run from loss, and
  establishing it before the settings write means a failed save
  preserves the old file. On the FIRST save (round-20) there is no
  old file to protect, so the marker is established only AFTER the
  temp+rename commit: a failed first save (e.g. the temp write blocked)
  leaves neither a settings file nor a marker, and the next load stays
  a warning-free genuine first run instead of being poisoned into the
  lost-settings path until a later save happens to succeed. The narrow
  first-save crash window (rename committed, marker not yet written) is
  safe: the next load takes the present-file path, which establishes
  the marker then and warns if it cannot. The settings write itself is
  ATOMIC (round-16): the new JSON goes to a sibling temp file
  (`settings.json.tmp`), renamed over
  `settings.json`, so a mid-write failure leaves the previous file
  byte-identical (or absent only if it never existed) instead of a
  truncated partial file, and the save error still propagates. Both entry paths sample the loader
  fresh at execution time — the GUI does not judge faithfulness from
  its startup-cached snapshot, so a file corrupted after startup
  refuses on the GUI exactly as on the daemon (the cached snapshot
  still governs scans started from it). The faithfulness refusal
  happens inside the claim transaction BEFORE any fresh claim record
  is written; only recorded replays pass that gate. For a FRESH
  (unused-key) claim the ORDER inside the transaction is replay,
  then version, then settings: a stale caller learns the current
  version (and can re-read/resubmit) even while settings are
  unfaithful, and both refusals still precede any claim write.
- **No mid-run mutation.** While any execution is in progress, fresh
  decision submissions, trust-policy replacement, and pending resolutions
  are blocked (replays and repeat resolutions mutate nothing and are not
  blocked). As defense in depth, execution re-checks the current plan
  version and the effective decision context (decisions + trust rules)
  immediately before invoking the remover; any drift abandons the claim
  with zero deletions.
- **Claim recovery.** A claim whose completion cannot be recorded after
  bounded retries, whose runner panics (contained — the release profile
  unwinds), or that is left `InProgress` by a crashed process (reclaimed
  by the startup sweep, which deletes nothing) moves to the terminal
  `Abandoned` state and the caller gets a fixed actionable error naming
  the recovery: **retry with the ORIGINAL idempotency key**. Outcomes
  may already be recorded on the claim (removal ran, completion or
  finalization failed); a fresh key would miss that record and re-run
  removal instead of replaying the preserved result — the original
  key replays and finalizes it, and the same key also reactivates an
  abandoned attempt that recorded no outcomes — except a
  removal-started attempt with no recorded outcome CHECKPOINT, which
  is terminally unreplayable under that key (round-16: the distinct
  non-retryable `OutcomesUnrecorded` error — removal may have
  occurred, outcomes cannot be replayed, rescan before a new
  decision; no original-key retry hint on MCP or GUI; round-17: when
  checkpoint and completion both fail and abandonment succeeds, that
  terminal error surfaces on the FIRST attempt itself, not only on a
  same-key retry — if abandonment also fails, the first attempt
  instead returns `AbandonFailed`, not `OutcomesUnrecorded`) and
  never reactivates into a second removal. Finalizing preserved
  outcomes REFUSES while another key holds a live claim on the plan
  (no bookkeeping mutation; already-finalized replays stay read-only),
  and every finalization attempt waits on the caller's original lock
  deadline, never a fresh window — an expired deadline fails closed
  with the outcomes still preserved. SETTLEMENT after removal is the
  one exception: once the remover has run, recording outcomes,
  completing, and the abandon fallback EACH get their own bounded
  lock-wait window starting at that step (the store's bounded-lock
  window), never the caller's request deadline — which may have
  expired during removal and would otherwise strand the claim after
  deletions — and never unbounded; one step's lock wait therefore
  cannot exhaust the budget for later steps. The deadline bounds LOCK
  ACQUISITION only; subsequent reads/writes inside the transaction
  may exceed it. Before the remover runs, the claim is durably marked
  removal-started: a failed marker write refuses execution before any
  deletion (safely re-runnable), and once marked, a claim that settles
  without a recorded outcome checkpoint (checkpoint and completion
  both failed) abandons into a NON-re-runnable TERMINAL state — when
  abandonment succeeds, the first attempt already fails closed with
  `OutcomesUnrecorded` (round-17; round-16 surfaced it on same-key
  retry; if abandonment also fails the first attempt returns
  `AbandonFailed` instead), and a same-key retry fails closed
  likewise, instead of re-running removal or pretending a retry
  could recover it. (A recorded checkpoint with failed completion
  still abandons retryably: the first attempt returns
  `ExecutionFailed` and the original-key retry replays the preserved
  outcomes. Round-18: a plan that never started removal — empty or
  all-skipped, so no removal-started marker — likewise abandons
  retryably with `ExecutionFailed` when checkpoint and completion
  both fail; `OutcomesUnrecorded` is reserved for removal-started
  claims without a recorded checkpoint.) The marker write obeys the
  CALLER's original request lock deadline (e.g. the MCP connection deadline;
  round-16): removal has
  not run yet, so no fresh lock window may carry execution past that
  deadline into deletion. Only post-removal settlement gets the
  per-step budgets above. The GUI
  derives its execution key deterministically per (job, plan version)
  AND persists the outstanding (version, key) pair in `localStorage`
  BEFORE dispatch, reusing it on reopen until the result arrives
  (cleared on receipt, on a definitive stale-plan answer, or on the
  TERMINAL outcomes-unrecorded answer (round-20: that key can never
  replay, so keeping the entry would loop on it forever even after
  version bumps) — in all cases ONLY when the stored identity exactly
  matches the completing request, so a late older response never clears
  a newer identity; kept on other (retryable) errors). The GUI
  recognises the terminal answer by the anchored `outcomes_unrecorded:`
  reason prefix: `ContractError` has no dedicated variant for this job
  error (retryable `ExecutionFailed` shares `Internal`), so the anchored
  prefix is the same machine-signal convention as `stale plan:`, matched
  by prefix only, never by free-text substring. A completed execution
  that bumped the version
  before the GUI received its result therefore still replays under the
  original key instead of minting a fresh one. If persisting the
  identity FAILS, dispatch does not happen (fail closed, error
  surfaced): a lost response could otherwise never replay; the
  deterministic key re-derives identically on retry. The
  abandon write
  itself is retried boundedly in-process (3 attempts) before the fixed
  `AbandonFailed` error, so a transient write failure recovers without a
  restart. `Abandoned` records reactivate on a same-key retry at the
  current version. An `Abandoned` record that preserved its outcomes
  (removal ran, completion failed) replays them on same-key retry WITHOUT
  re-running removal, and finalizes its bookkeeping (plan-version bump +
  audit) atomically BEFORE success is returned; if finalization fails the
  caller gets the fixed failure error instead of a presented success, and
  the outcomes stay preserved for the next retry. Checkpoint PRESENCE is
  tracked separately from removal-started (round-16): a recorded EMPTY
  checkpoint (a zero-item plan) replays and finalizes as a
  completed-empty result on same-key retry, while only a
  removal-started record with NO checkpoint takes the terminal path
  above; legacy records with non-empty preserved results and no flag
  still replay. Owner identity is the
  process INSTANCE: claims record pid + creation-time token, and the
  sweep reclaims only a confirmed-dead owner or a confirmed pid reuse
  (live pid, different creation time). Liveness is tri-state — a probe
  that cannot prove death (access denied, unexpected wait/open failure)
  is indeterminate and NEVER reclaims; termination is a zero-time wait
  on a synchronized handle, independent of the exit code (`259` is both
  a live code and a possible terminated code). Legacy token-less claims
  keep the pre-instance crash-recovery semantics (dead pid reclaims,
  live pid is left). The GUI runs the claim-only dead-owner sweep
  (never the scan-interruption sweep) at STARTUP with a SHORT bounded
  lock attempt (a daemon-held lock defers it instead of stalling
  window creation; round-16: a deferred startup sweep is retried by a
  BOUNDED background loop — five attempts at 250ms doubling to 4s —
  so confirmed-dead claims still reclaim without any GUI action once
  the lock frees, and the execute/policy paths also sweep again).
  That loop is FINITE (round-17): if the lock stays held through all
  five attempts the background thread ends and the claim stays
  `InProgress`; the daemon (MCP) execute path does not run the
  GUI-only pre-claim sweep, so an MCP original-key retry then
  returns `ExecutionInProgress` until a GUI startup / execute /
  policy sweep or a restart of the claiming application runs
  another sweep. The GUI sweep also runs before claiming on its
  execute path and before its local mutations (trust-policy saves,
  pending resolutions), so reopening the GUI
  recovers a dead GUI-owned claim without restarting the daemon —
  including for a later MCP retry with the original key; live and
  indeterminate owners are still never reclaimed. If abandoning still
  fails,
  recovery is owner-aware and ordered: restart the CLAIMING
  application (daemon restart does not release a GUI claim;
  close/reopen the GUI for a GUI claim), whose startup sweep reclaims
  the dead owner, THEN retry with the ORIGINAL idempotency key so
  preserved outcomes replay. A LIVE held claim tells callers FIRST to
  wait for the running execution to finish and retry, with a
  stuck-claim fallback: if the claim remains stuck (its owning
  application died and no sweep has run), restart the application
  that owns it — GUI claims name the GUI, daemon claims the daemon —
  whose sweep reclaims the dead owner. Execution retries additionally
  reuse the ORIGINAL idempotency key; keyless operations (e.g. pending
  resolution) get no key instruction. The unconditional owner-aware
  restart + original-key recovery remains reserved for
  `AbandonFailed`, where stranding is known.
- **Trust policy is user-only.** The GUI trust-policy matrix is keyed by
  principal (pairing), category, risk, and scope (job profile or scope
  label). The matrix does not offer the bare `C:` scope label: in matching
  it names the system-drive anchor label, so it applies to every `full`
  job regardless of the actual system drive — the offered labels are the
  honest ones (`full`, `developer-caches`, `configured-locations`, `*`);
  matching semantics for previously stored rules are unchanged. Default
  is deny: with no matching allow rule an agent approval is
  not sufficient. The most specific matching rule wins; ties deny —
  including a tie between DISTINCT allow rules at the highest
  specificity (duplicates of one rule key already collapse with
  logical AND and are not a tie).
  `Protected` items are never sufficient (agent or local); `Unknown`
  items are sufficient only when the current settings allow deleting
  unknown items — mirroring the GUI preview gate — for agent and local
  approval alike. MCP exposes
  only a read of the caller's effective permissions
  (`sweeper_get_effective_permissions`) — there is no MCP write operation
  for this setting, and principals can never widen their stored scopes
  (`decisions`/`execute` scopes are granted at pairing time like the #193
  scopes; pre-existing pairings keep their stored scopes until re-paired).
- **Sensitive items wait locally, forever.** An approval the policy does not
  deem sufficient becomes a pending notification in the GUI notification
  center. Pending items are never deleted by timeout; only an explicit local
  approve/reject changes them. Pending is STICKY: an item with an unresolved
  notification stays skipped at execution even if a trust rule added later
  would allow a fresh approval — only resolving the notification itself
  (approve → executable, reject → held) releases it. Items that never
  entered confirmation keep following current trust policy. A local reject
  is a hold that wins over any agent approval; agent reject/defer likewise
  win over agent approval.
- **Execution revalidates everything.** Before removal, execution rechecks
  principal scope and plan ownership, current classification (embedded
  target risk/tier against fresh settings, or Custom Path validation), the
  scan-time filesystem identity bound on the opened handle, Protected Paths,
  Link Points, cloud placeholders, and Minimum Age sampled fresh from
  settings — the last five inside the existing remover's
  moment-of-deletion revalidation. A missing scan-time identity or target
  root skips the item fail-closed. Results are per item: `deleted`,
  `skipped` with a fixed reason code, or `failed` with a reason code;
  a remover result whose delete SYSCALL failed after the item was
  opened carries the structured kind `attempted_delete_failed`
  (ACCESS_DENIED at the delete attempt included) and maps to `failed`
  with the fixed code `delete_failed` at the plan bridge — an attempted
  deletion that failed is never reported as a deliberate skip. For a
  directory whose contents were PARTIALLY cleaned (round-20), a recorded
  attempted-delete failure likewise reports the root as `skipped` with
  kind `attempted_delete_failed` and the partial deleted bytes accounted,
  regardless of sibling order or of siblings already deleted — never as a
  full `deleted` success — and whole-cache leftover handling preserves
  that kind instead of collapsing it to a generic skip, so the bridge
  still maps it to `failed`/`delete_failed`. An all-deleted root stays
  `deleted`, and an ordinary skip (e.g. `locked`) beside a deleted
  sibling keeps its prior semantics. Pre-removal policy revalidation and
  lock conflicts that prevented
  any attempt (`locked`, kind `locked`) stay `skipped`. The bridge
  maps by structured kind ONLY, never by substring-matching free-text
  reasons (a skipped child's path may literally contain the words
  "delete failed"). Notification-ID generation failures during execution
  propagate as the distinct `RandomUnavailable` error end-to-end
  (never collapsed to invalid-input); every
  outcome is audit-logged in the job store's audit trail (and the remover's
  journal). Pending items report as `skipped` with reason
  `pending_local_confirmation` in execution results while remaining pending
  in the notification center.

## Consequences

- Report items now persist, in the local store only, the resolved target
  root, scan-time mtime, and scan-time filesystem identity needed for that
  revalidation. Legacy records without them execute as `skipped`, never as
  deletions. Custom Path categories are STABLE root-derived ids
  (`custom-path-<16 hex of the normalized root>`), never positional
  indexes: removing or reordering other roots cannot rebind a grant
  to a different root. Migration: stored LEGACY positional
  `custom-path-N` categories fail closed (`category_changed`) and
  their grants do not transfer — the user re-creates the grant
  against the stable id; the derived-vs-stored category check remains
  as defense in depth for every id.
- The daemon never self-elevates: a removal the current user cannot perform
  is reported per item by the remover, not prompted through UAC.
- A crashed in-progress execution claim blocks further executions of that
  plan (fail closed) only until its claiming process abandons it on a
  handled error path (including runner panics and exhausted completion
  retries), it is reclaimed by the next startup sweep, by the GUI's
  claim-only dead-owner sweep at startup / before execution / before
  local mutations, or the plan is
  re-executed after abandonment; recorded results are never re-run. A
  repeated pending resolution with the opposite decision is an
  idempotency conflict (the first resolution stands); the same decision
  is idempotent.
