---
status: accepted
---

# Agent settings operations and schedule setup (issue #199, spec #191)

A paired host can now read its effective permissions (scopes, grant
revision, agent-active roots, schedule consent, and its trust rules)
and — when authorized — update its scan/worktree roots through a
typed operation, while setup captures the user's scheduling consent.
This extends ADR 0005 (daemon trust boundary), ADR 0007
(decisions/trust/execution), and ADR 0008 (multi-agent coordination);
their pairing, grant, and trust-policy rules are unchanged.

## Decision

- **Effective scopes and trust permissions are agent-readable,
  agent-read-only.** `sweeper_get_effective_permissions` returns the
  caller's stored scopes, monotonic grants revision (#195), agent-
  active roots and their revision, schedule consent, and the trust
  rules applying to the caller, plus the explicit
  `trust_policy_writable: false`. The trust policy itself stays
  user-only: no MCP tool writes it (the write-attempt name is
  intercepted before tool dispatch, denied deterministically with a
  fixed message, and audited as `trust_policy_write_denied` in the
  pairing audit trail). Every agent-side attempt funnels through
  the one service seam (`deny_agent_trust_write`); the local GUI
  command remains the only writer, exactly as since #194.
- **Root updates are authority-bounded by a user-consented envelope.**
  The local user (GUI/setup path, never MCP) consents a per-pairing
  envelope of real scan/worktree roots (`set_consented_agent_roots`,
  audited `agent_root_envelope_updated`). An agent holding the
  `settings` scope (granted to pairings created since #199; older
  pairings keep their stored scopes) may replace its OWN active
  roots of one kind with roots at-or-under the envelope —
  narrower-or-equal — via `sweeper_update_agent_roots` /
  `DaemonService::update_agent_roots`. The pairing id always comes
  from authentication, never from request arguments. The store
  re-checks envelope coverage inside the locked transaction, so no
  caller can widen roots by bypassing service validation;
  broadening (including any root when no envelope was consented) is
  denied fail-closed. Removal (an empty replacement) never broadens
  and is always allowed for a scoped caller. Applied updates are
  persisted in the pairing record with a bumped roots revision and
  audited (`agent_roots_updated`); every denial category is audited
  under its own fixed event name.
- **Validation reuses the core policy pipeline, in order.** Each
  proposed root is trimmed and lexically parsed; Protected Paths
  are denied with kind semantics (full selection rule for scan
  roots; the read-only search-root rule for worktree roots — both
  composed from `sweeper-core`'s public policy predicates, with a
  bare drive root classified protected before parsing). The path
  must then exist as a real directory with NO Link Point component:
  the final component and every ancestor prefix are inspected with
  `symlink_metadata` (never following the link), so a junction
  ancestor denies instead of being traversed. Finally the kind's
  full core validator runs (`validate_custom_path` /
  `validate_worktree_root`, including descendant scans and
  handle-based resolution) as the enforcement backstop, and the
  canonical resolved spelling is what persists. Denial categories
  are fixed (`invalid` / `protected` / `link_point` / `broadening`
  / `scope`) and never echo proposed paths.
- **Scheduling consent is the user's, captured at setup.** The
  setup bundle (`build_setup_bundle`) asks three questions —
  scheduling enabled?, interval-based or trigger-based?, and what
  interval/trigger? — with a proposed weekly interval default.
  Answers resolve through one pure operation
  (`ScheduleConsent::resolve`): declining always resolves to the
  explicit none state (persisted as `Declined`, never an empty
  schedule that could silently fire, whatever mode/value the bundle
  carried); accepting without a mode — or in interval mode without
  a value — resolves to the weekly default; trigger mode requires
  an explicit condition (no safe default exists). Applying consent
  is a local setup operation (`configure_schedule_from_setup`,
  audited `agent_schedule_updated` / `agent_schedule_declined`); no
  MCP/agent surface can consent to a schedule on the user's behalf.
- **Trigger conditions are typed and probed read-only.** The one
  condition kind is `FreeSpaceBelow { path, threshold_bytes }`: the
  path selects the volume, probed with the safe `sweeper-winfs`
  free-space query (`free_bytes_at_path`, re-exported through
  `sweeper-core`) — no handle is opened and no Link Point is
  followed. An unqueryable volume fails closed (not due).
- **Evaluation is pull-only; disconnected agents are never woken.**
  There is no timer, thread, or push path in this design.
  `sweeper_get_schedule` evaluates the stored spec at query time
  only: interval due-ness is computed deterministically from the
  last due-reporting evaluation stamp (else the configuration
  instant), so non-due queries — however frequent — never postpone
  due-ness, and a due verdict is reported once per interval.
  Trigger conditions hold or not at the queried instant. The single
  permitted side effect of a schedule read is stamping
  `last_evaluated_at_unix_secs` (and `last_due_at_unix_secs` when
  due); evaluations are deliberately not audited (polling hosts may
  query arbitrarily often). A disconnected principal's schedule is
  inert: nothing wakes it, and the MCP surface exposes no
  wake/push operation at all. The trigger probe itself is volume
  I/O and never runs under the pairing store lock: evaluation
  snapshots the schedule under a shared lock, probes unlocked, then
  compare-and-stamps under the exclusive lock, revalidating the
  verdict against current state in that same transaction (so two
  concurrent interval queries still cannot both report due). If the
  schedule was reconfigured to a different trigger mid-probe, the
  stale verdict is discarded and the new condition is re-probed
  unlocked (bounded retries: four stamp attempts, no fifth probe).
  If every attempt mismatches, `evaluate_and_stamp_agent_schedule`
  fails closed with `PairingError::PersistFailed`: the query fails
  and no verdict — stamped or unstamped — is returned, so the caller
  must retry the whole query rather than probing under the lock or
  acting on a verdict for a schedule that may have been reconfigured
  or disabled after its snapshot.

## Consequences

- New pairings carry the `settings` scope; pre-#199 pairings do not
  gain it silently and stay unauthorized for root updates until
  re-paired (the established stored-scopes rule).
- Agent root authority is intentionally narrow: an agent can only
  select within what the user consented at setup. Widening the
  envelope is always a fresh local-user act.
- Schedule consent/evaluation state lives in the pairing record
  beside the grants, so GUI, daemon, and stdio bridge observe one
  truth with no divergent copy; legacy pairing records read as the
  explicit declined state with empty envelopes (no schedule, no
  root authority) — the safe defaults.
- Periodic execution itself (actually starting scans when a queried
  schedule reports due) remains the host's own polling loop calling
  the existing scan tools; Sweeper neither schedules background
  work nor contacts disconnected hosts.
