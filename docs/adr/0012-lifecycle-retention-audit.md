---
status: accepted
---

# Lifecycle, retention, and audit polish (issue #201, spec #191)

The installed daemon now starts with the user session, interrupted
work ends terminally instead of resuming, old reports expire under a
bounded retention policy, and the user can review or clear local
audit history. This extends ADR 0005 (daemon trust boundary), ADR
0007 (decisions/trust/execution), and ADR 0009 (agent settings and
schedules); their pairing, trust, and claim semantics are unchanged.
There is still one daemon, one job store, one pairing store, and one
remover — lifecycle polish adds no parallel surface.

## Decision

- **Autostart is one per-user scheduled task, registered by the
  daemon binary itself.** Installation registers a single Task
  Scheduler task per user (`SweeperDaemon-<SID>`, the SID making the
  machine-wide task namespace collision-free across users) with an
  ONLOGON trigger, LeastPrivilege run level, and an unlimited
  `ExecutionTimeLimit` (`PT0S` — the schema-default 72-hour limit
  must never stop the daemon mid-session) pointing at the installed
  `sweeper-daemon.exe`. Registration goes through an XML task
  definition (the flags cannot express the execution limit) and is
  read back and verified afterwards.
  The Tauri NSIS installer runs at `currentUser` install mode (never
  administrator by default) and its hooks invoke
  `sweeper-daemon --register-autostart` after files land and
  `--unregister-autostart` before uninstall removes anything; the
  daemon and stdio bridge ship as bundle sidecars beside the GUI
  binary so the registration target always exists. Registration
  validates the target identity the way ADR 0010 validates derived
  paths: the scheduler is queried first, the existing task's
  executable is compared (case/separator-insensitively) to the
  expected daemon path, and a task pointing elsewhere is refused —
  never overwritten. Uninstall removes only a task provably ours (or
  reports none present); a foreign same-named task is left untouched
  and surfaced as a fixed failure. `--autostart-status` reports
  `registered` / `not-registered` / `foreign`; `--autostart-plan`
  prints the validated plan without touching the scheduler.
- **After logon the daemon is reachable headlessly.** The autostarted
  `sweeper-daemon` serves the unchanged loopback MCP surface (ADR
  0005 as extended for #200): every request still authenticates
  against stored pairing state, so a paired host reaches the daemon
  after logon without the GUI ever opening, and no new
  unauthenticated surface exists. Pairing creation/revocation stays
  GUI-only.
- **Interruption is terminal, audited, and never resumed.** The
  daemon startup sweep keeps its #193 semantics — jobs left active
  by a previous process move to `Interrupted` — and now records one
  `scan_job_interrupted` audit event per swept job, so the audit
  review shows exactly which work ended unfinished. Nothing resumes
  blindly: resubmission goes through the existing explicit
  profile-scan start (new job) and ADR 0007 claim/replay semantics;
  this ticket adds no resume path.
- **Retention is a settings-bounded purge, run at daemon startup and
  opportunistically on GUI reads.** `report_retention_days` follows
  the `stale_project_days` pattern exactly (default 30 days, valid
  range 1..=3650, independently sanitized on load with a warning on
  out-of-bounds input). The purge removes only: terminal jobs (never
  active) whose last update is older than the window, together with
  their decisions, submissions, executions, plan versions, and
  resolved notifications; per-job items files, retired after the
  metadata commit through the audited winfs maintenance primitive
  via `sweeper-core::journal::retire_job_items_file` (the same
  allow-listed retirement family as log rotation; orphaned items
  files with no metadata job retire too); and audit entries older
  than the window in both stores, plus entries belonging to purged
  jobs. Two blockers always win over age: a job with an unresolved
  pending notification is never purged (pending items never expire,
  ADR 0007/0011), and neither is a job with an in-progress execution
  or an in-memory retained terminal outcome. The purge records one
  `retention_purge` marker event per store, so expiry itself stays
  auditable.
- **Audit review is a sanitized local projection; clearing is an
  explicit local-user act.** The GUI `list_audit_history` command
  merges job-store and pairing-store entries newest-first (capped)
  after running retention maintenance, projecting each entry through
  explicit allow-list sanitizers: event names and outcome labels must
  be values the producers actually record, and identity handles must
  match their minted formats (32-hex job/pairing ids, `item-<32hex>`
  item ids, plus the maintenance sentinels) — anything else collapses
  to `unknown_event` or is withheld, so credentials (including
  token-shaped values that merely look like labels), paths, and
  free-form parameters can never cross into the review even from a
  handcrafted store record (canary-tested, punctuation- and
  token-shaped canaries alike). `clear_audit_history`
  is GUI-only, scoped to audit entries in the two local stores
  (jobs, plans, pairings, and credentials are untouched; retained
  unpersisted denial events drop with the history they belonged
  to — enforced across processes by a persisted clear generation
  checked inside every replay transaction), and leaves exactly one
  `audit_history_cleared` marker per store. No MCP surface lists or
  clears audit history.

## Consequences

- An upgraded install re-registers its autostart task on install
  (the hooks run on every install/update); a user who deleted the
  task manually gets it back on upgrade, which is the documented
  installed-experience behavior. Removing autostart without
  uninstalling remains an OS-level user action on their own task.
- Reports/plans older than the retention window disappear from GUI
  and agent views alike, including their items files; execution
  replay for a purged plan is therefore impossible (the job handle
  is indistinguishable from unknown), which is the intended expiry
  semantics — rescan before deciding again.
- Audit history is intentionally lossy by design: the clear marker
  and purge markers prove *that* history was removed and when, while
  the removed entries themselves are gone by user action or policy.
- The daemon binary gains administration flags; the serving default
  (no flags) is unchanged, so existing manual launches keep working.
